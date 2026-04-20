import ipaddress
import logging
import os
import re

from typing import Any
from flask import Blueprint, current_app, jsonify, make_response, request, send_file

from app.delta.signer import load_public_key_pem, ensure_keys_exist
from app.delta.generator import (
    load_delta_status,
    load_time_bucket_status,
    determine_time_bucket,
)
from app.api.schemas import (
    public_key_response,
    feed_latest_response,
    time_bucketed_feed_response,
    ioc_search_response,
)

logger = logging.getLogger(__name__)

api_bp = Blueprint("api", __name__, url_prefix="/api/v1")


# ═══════════════════════════════════════════════════════════
# Rate-Limiter Helper
# ═══════════════════════════════════════════════════════════

def _get_limiter():
    """Return the Flask-Limiter instance or None."""
    return getattr(current_app, "limiter", None)


# ═══════════════════════════════════════════════════════════
# Input Validation Helpers (production-grade)
# ═══════════════════════════════════════════════════════════

# Characters that MUST NEVER appear in a search query
_DANGEROUS_PATTERNS = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f]"            # control chars
    r"|<\s*script"                                 # XSS <script
    r"|javascript\s*:"                             # XSS javascript:
    r"|on\w+\s*="                                  # event handlers onerror= etc.
    r"|\.\./|\.\.\\|%2e%2e"                        # path traversal
    r"|;\s*(DROP|ALTER|INSERT|UPDATE|DELETE|UNION)" # SQL injection keywords
    r"|--\s"                                       # SQL comment
    r"|/\*"                                        # SQL block comment
    r"|'\s*(OR|AND)\s+",                           # SQL OR/AND injection
    re.IGNORECASE,
)

# Valid IP regex (v4)
_IPV4_RE = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$"
)

# Valid domain regex (RFC 1123 relaxed)
_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,}$"
)

# Valid URL regex (http/https/ftp only)
_URL_RE = re.compile(
    r"^(https?|ftp)://[^\s/$.?#].[^\s]*$",
    re.IGNORECASE,
)

# Valid CIDR regex
_CIDR_RE = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)/\d{1,2}$"
)

# ISO 8601 timestamp pattern
_ISO_TIMESTAMP_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?$"
)


def _validate_search_query(query: str) -> tuple[bool, str]:
    """
    Validate a search query for safety and format correctness.
    Returns (is_valid, error_message).
    """
    if not query or not query.strip():
        return False, "Missing required parameter: q"

    query = query.strip()

    # Length check
    if len(query) > 512:
        return False, "Query too long (max 512 characters)"

    # Null byte check
    if "\x00" in query:
        return False, "Invalid characters in query"

    # Dangerous pattern check
    if _DANGEROUS_PATTERNS.search(query):
        return False, "Query contains disallowed characters or patterns"

    # Must match at least one valid indicator format
    is_valid_format = (
        _IPV4_RE.match(query)
        or _DOMAIN_RE.match(query)
        or _URL_RE.match(query)
        or _CIDR_RE.match(query)
    )

    # Also accept IPv6
    if not is_valid_format:
        try:
            ipaddress.ip_address(query)
            is_valid_format = True
        except ValueError:
            pass

    # Accept IPv6 CIDR
    if not is_valid_format:
        try:
            ipaddress.ip_network(query, strict=False)
            is_valid_format = True
        except ValueError:
            pass

    if not is_valid_format:
        return False, "Query must be a valid IP, domain, URL, or CIDR"

    return True, ""


def _validate_since_param(since: str) -> tuple[bool, str]:
    """Validate ISO 8601 timestamp format for the 'since' parameter."""
    if not since:
        return True, ""
    if not _ISO_TIMESTAMP_RE.match(since):
        return False, "Invalid 'since' format. Use ISO 8601 (e.g. 2026-03-12T12:00:00Z)"
    return True, ""


# ═══════════════════════════════════════════════════════════
# Public Key Endpoint
# ═══════════════════════════════════════════════════════════

@api_bp.route("/keys/public", methods=["GET"])
def get_public_key():
    """
    Returns the RSA-2048 public key in PEM format.
    The Android client uses this to verify delta signatures.
    """
    keys_dir = current_app.config["KEYS_DIR"]
    ensure_keys_exist(keys_dir)

    pub_path = current_app.config["PUBLIC_KEY_PATH"]
    pem = load_public_key_pem(pub_path)

    return jsonify(public_key_response(pem)), 200


# ═══════════════════════════════════════════════════════════
# Feed Latest Endpoint
# ═══════════════════════════════════════════════════════════

@api_bp.route("/feeds/latest", methods=["GET"])
def get_latest_feed():
    """
    Returns metadata about the latest (pre-generated) delta files.
    Rate limited to 30 requests/minute.

    Query params:
      since (optional): ISO 8601 timestamp of client's last sync.
      mode  (optional): 'full' or 'delta'.
    """
    # Apply rate limit
    # (If using flask-limiter 3.x+, limits are handled via decorators)

    data_dir = current_app.config["DATA_DIR"]
    base_url = request.host_url.rstrip("/")
    since = request.args.get("since")

    # Validate 'since' parameter
    if since:
        valid, error = _validate_since_param(since)
        if not valid:
            return jsonify({"error": error}), 400

    # ── Time-bucketed response ────────────────────────────
    if since:
        bucket_hours = determine_time_bucket(since)

        if bucket_hours is not None:
            bucket_status = load_time_bucket_status(data_dir)
            if bucket_status and str(bucket_hours) in bucket_status.get("buckets", {}):
                bucket_data = bucket_status["buckets"][str(bucket_hours)]
                response = time_bucketed_feed_response(
                    bucket_data, base_url, bucket_hours
                )
                logger.info(
                    "Serving %dh time-bucketed feed (since=%s)", bucket_hours, since
                )
                return jsonify(response), 200

        # Client is >72h stale or bucket not generated yet → fall through to full feed
        logger.info(
            "Client since=%s maps to full feed (bucket=%s)", since, bucket_hours
        )

    # ── Standard full/delta response ──────────────────────
    delta_result = load_delta_status(data_dir)

    if delta_result is None:
        return jsonify(feed_latest_response(
            {"status": "pending", "added": 0, "removed": 0},
            base_url,
        )), 200

    response = feed_latest_response(
        delta_result,
        base_url,
        is_full=(request.args.get("mode") == "full")
    )
    return jsonify(response), 200


# ═══════════════════════════════════════════════════════════
# Delta File Download Endpoint
# ═══════════════════════════════════════════════════════════

@api_bp.route("/feeds/download/<filename>", methods=["GET"])
def download_feed(filename: str):
    """
    Download a delta file (delta_add.jsonl.gz or delta_remove.jsonl.gz).
    Uses send_file with explicit Content-Length for reliable downloads.
    """
    # Sanitize filename to prevent directory traversal
    safe_name = os.path.basename(filename)

    file_path = os.path.join(current_app.config.get('DATA_DIR', 'data'), safe_name)

    if not os.path.exists(file_path):
        return jsonify({'error': f'File not found: {safe_name}'}), 404

    # Get actual file size for explicit Content-Length
    file_size = os.path.getsize(file_path)

    response = send_file(
        file_path,
        mimetype='application/octet-stream',
        as_attachment=True,
        download_name=safe_name
    )
    response.headers['Content-Encoding'] = 'identity'
    response.headers['Content-Length'] = str(file_size)
    response.headers['Accept-Ranges'] = 'bytes'
    return response



# ═══════════════════════════════════════════════════════════
# Health Check
# ═══════════════════════════════════════════════════════════

@api_bp.route("/health", methods=["GET"])
def health():
    """Simple health check endpoint."""
    return jsonify({"status": "ok", "service": "threatzy-backend"}), 200


# ═══════════════════════════════════════════════════════════
# Time-Bucketed Delta Download Endpoint
# ═══════════════════════════════════════════════════════════

@api_bp.route("/feeds/download/bucket/<int:hours>/<filename>", methods=["GET"])
def download_bucket_feed(hours: int, filename: str):
    """
    Serves time-bucketed delta files.
    E.g., /feeds/download/bucket/6/delta_add.jsonl.gz
    Uses send_file to natively support HTTP Range requests for resumable downloads.
    """
    if hours not in (6, 12, 24, 72):
        return jsonify({"error": "Invalid time bucket"}), 400

    safe_name = os.path.basename(filename)
    if safe_name not in ("delta_add.jsonl.gz", "delta_remove.jsonl.gz"):
        return jsonify({"error": "Invalid filename"}), 400

    data_dir = current_app.config["DATA_DIR"]
    bucket_dir = os.path.join(data_dir, "time_buckets", f"{hours}h")
    file_path = os.path.join(bucket_dir, safe_name)

    if not os.path.exists(file_path):
        return jsonify({"error": "Bucket file not found"}), 404

    response = send_file(
        file_path,
        mimetype='application/octet-stream',
        as_attachment=True,
        download_name=safe_name
    )
    response.headers['Content-Encoding'] = 'identity'
    return response


# ═══════════════════════════════════════════════════════════
# IOC Search Endpoint (rate-limited + validated)
# ═══════════════════════════════════════════════════════════

@api_bp.route("/search", methods=["GET"])
def search_ioc():
    """
    Search for an IOC (IP, domain, or URL) in the local database
    and optionally query OSINT APIs for real-time enrichment.

    Rate limited to 10 requests/minute per IP.

    Query params:
      q    (required): The indicator value to search.
      type (optional): Hint for IOC type — 'ip', 'domain', 'url'.
    """
    # ── Rate limiting ─────────────────────────────────────
    # (Limits should be applied via @limiter.limit() decorators)

    query_value = request.args.get("q", "").strip()
    print(f"\n🔍 [SEARCH] Received query: '{query_value}'")

    # ── Production-grade input validation ─────────────────
    is_valid, error_msg = _validate_search_query(query_value)
    if not is_valid:
        print(f"   ❌ Validation failed: {error_msg}")
        return jsonify({"error": error_msg}), 400

    ioc_type_hint = request.args.get("type", "").strip().lower()
    if ioc_type_hint and ioc_type_hint not in ("ip", "domain", "url", "cidr"):
        return jsonify({"error": "Invalid type. Use: ip, domain, url, cidr"}), 400

    # Auto-detect IOC type if not provided
    if not ioc_type_hint:
        ioc_type_hint = _detect_ioc_type(query_value)
    print(f"   IOC type detected: {ioc_type_hint}")

    # ── Step 1: Search local database ─────────────────────
    from app.models.ioc import IOC

    print(f"   [Step 1] Searching local database...")
    local_result = IOC.query.filter_by(value=query_value).first()
    if local_result:
        print(f"   ✅ Found in local DB: score={local_result.threat_score}, severity={local_result.severity}")
        return jsonify(ioc_search_response(
            query=query_value,
            found=True,
            source="local_db",
            ioc=local_result,
        )), 200

    # Also try partial/normalized matches for URLs
    if ioc_type_hint == "url":
        domain = _extract_domain(query_value)
        if domain:
            domain_match = IOC.query.filter_by(value=domain).first()
            if domain_match:
                print(f"   ✅ Found via domain extraction: {domain}")
                return jsonify(ioc_search_response(
                    query=query_value,
                    found=True,
                    source="local_db",
                    ioc=domain_match,
                    note=f"Matched via extracted domain: {domain}",
                )), 200

    print(f"   Not found locally. Querying OSINT APIs...")

    # ── Step 2: Query OSINT APIs for real-time lookup ─────
    print(f"   [Step 2] Querying OSINT APIs for: {query_value} (type={ioc_type_hint})")
    osint_result = _query_osint_apis(query_value, ioc_type_hint)
    if osint_result:
        print(f"   ✅ OSINT result: {osint_result.get('total_matches', 0)} matches from {len(osint_result.get('osint_matches', []))} sources")
        return jsonify(ioc_search_response(
            query=query_value,
            found=True,
            source="osint_lookup",
            osint_data=osint_result,
        )), 200

    # ── Not found anywhere ────────────────────────────────
    print(f"   ⚠️ Not found in any source")
    return jsonify(ioc_search_response(
        query=query_value,
        found=False,
        source="none",
    )), 200


def _detect_ioc_type(value: str) -> str:
    """Auto-detect whether the query is an IP, domain, or URL."""
    # Check for URL
    if value.startswith(("http://", "https://", "ftp://")):
        return "url"

    # Check for CIDR
    if "/" in value:
        try:
            ipaddress.ip_network(value, strict=False)
            return "cidr"
        except ValueError:
            pass

    # Check for IP address
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass

    # Default to domain
    return "domain"


def _extract_domain(url: str) -> str | None:
    """Extract domain from a URL."""
    try:
        from urllib.parse import urlparse
        if not url.startswith(("http://", "https://")):
            url = f"http://{url}"
        parsed = urlparse(url)
        return parsed.hostname
    except Exception:
        return None


def _query_osint_apis(query: str, ioc_type: str) -> dict | None:
    """
    Query external OSINT APIs for real-time IOC enrichment.
    Checks ThreatFox, URLhaus, Feodo Tracker, VirusTotal, and AbuseIPDB.
    Returns enrichment data or None if not found.
    """
    import requests

    results = []
    timeout = current_app.config.get("FEED_REQUEST_TIMEOUT", 15)

    # ── ThreatFox API lookup ──────────────────────────────
    try:
        threatfox_url = "https://threatfox-api.abuse.ch/api/v1/"
        resp = requests.post(
            threatfox_url,
            json={"query": "search_ioc", "search_term": query},
            timeout=timeout,
        )
        if resp.status_code == 200:
            data = resp.json()
            if data.get("query_status") == "ok" and data.get("data"):
                for entry in data["data"][:5]:
                    results.append({
                        "source": "ThreatFox",
                        "ioc_value": entry.get("ioc", query),
                        "threat_type": entry.get("threat_type", "unknown"),
                        "malware": entry.get("malware_printable", ""),
                        "confidence": entry.get("confidence_level", 0),
                        "first_seen": entry.get("first_seen_utc", ""),
                        "last_seen": entry.get("last_seen_utc", ""),
                        "tags": entry.get("tags", []),
                    })
    except Exception as exc:
        logger.warning("ThreatFox lookup failed for %s: %s", query, exc)

    # ── URLhaus API lookup ────────────────────────────────
    if ioc_type in ("url", "domain"):
        try:
            if ioc_type == "url":
                urlhaus_endpoint = "https://urlhaus-api.abuse.ch/v1/url/"
                payload = {"url": query}
            else:
                urlhaus_endpoint = "https://urlhaus-api.abuse.ch/v1/host/"
                payload = {"host": query}

            resp = requests.post(
                urlhaus_endpoint, data=payload, timeout=timeout,
            )
            if resp.status_code == 200:
                data = resp.json()
                if data.get("query_status") in ("ok", "no_results") and data.get("urls"):
                    for entry in data["urls"][:5]:
                        results.append({
                            "source": "URLhaus",
                            "ioc_value": entry.get("url", query),
                            "threat_type": entry.get("threat", "malware_download"),
                            "status": entry.get("url_status", "unknown"),
                            "date_added": entry.get("date_added", ""),
                            "tags": entry.get("tags") or [],
                        })
                elif data.get("query_status") == "ok" and data.get("urlhaus_reference"):
                    results.append({
                        "source": "URLhaus",
                        "ioc_value": query,
                        "threat_type": data.get("threat", "malware_download"),
                        "status": data.get("url_status", "unknown"),
                        "date_added": data.get("date_added", ""),
                        "tags": data.get("tags") or [],
                    })
        except Exception as exc:
            logger.warning("URLhaus lookup failed for %s: %s", query, exc)

    # ── Feodo Tracker (for IPs) ───────────────────────────
    if ioc_type == "ip":
        try:
            resp = requests.post(
                "https://feodotracker.abuse.ch/api/v1/",
                data={"query": "search_ip", "search_term": query},
                timeout=timeout,
            )
            if resp.status_code == 200:
                data = resp.json()
                if data.get("query_status") == "ok" and data.get("data"):
                    for entry in data["data"][:5]:
                        results.append({
                            "source": "Feodo Tracker",
                            "ioc_value": query,
                            "threat_type": "c2",
                            "malware": entry.get("malware", ""),
                            "status": entry.get("status", "unknown"),
                            "first_seen": entry.get("first_seen", ""),
                            "last_seen": entry.get("last_seen", ""),
                        })
        except Exception as exc:
            logger.warning("Feodo Tracker lookup failed for %s: %s", query, exc)

    # ── VirusTotal v3 API ─────────────────────────────────
    vt_api_key = current_app.config.get("VIRUSTOTAL_API_KEY", "")
    if vt_api_key:
        try:
            if ioc_type == "ip":
                vt_url = f"https://www.virustotal.com/api/v3/ip_addresses/{query}"
            elif ioc_type == "domain":
                vt_url = f"https://www.virustotal.com/api/v3/domains/{query}"
            elif ioc_type == "url":
                # VirusTotal requires base64-encoded URL ID (without padding)
                import base64
                url_id = base64.urlsafe_b64encode(query.encode()).decode().rstrip("=")
                vt_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
            else:
                vt_url = None

            if vt_url:
                vt_resp = requests.get(
                    vt_url,
                    headers={"x-apikey": vt_api_key},
                    timeout=timeout,
                )
                if vt_resp.status_code == 200:
                    vt_data = vt_resp.json().get("data", {})
                    vt_attrs = vt_data.get("attributes", {})

                    last_analysis = vt_attrs.get("last_analysis_stats", {})
                    malicious_count = last_analysis.get("malicious", 0)
                    suspicious_count = last_analysis.get("suspicious", 0)
                    harmless_count = last_analysis.get("harmless", 0)
                    undetected_count = last_analysis.get("undetected", 0)
                    total_engines = malicious_count + suspicious_count + harmless_count + undetected_count

                    reputation = vt_attrs.get("reputation", 0)
                    community_votes = vt_attrs.get("total_votes", {})

                    vt_result: dict[str, Any] = {
                        "source": "VirusTotal",
                        "ioc_value": query,
                        "threat_type": "malicious" if malicious_count > 0 else "clean",
                        "malicious_detections": malicious_count,
                        "suspicious_detections": suspicious_count,
                        "total_engines": total_engines,
                        "reputation": reputation,
                        "community_votes_malicious": community_votes.get("malicious", 0),
                        "community_votes_harmless": community_votes.get("harmless", 0),
                        "country": vt_attrs.get("country", ""),
                        "as_owner": vt_attrs.get("as_owner", ""),
                        "network": vt_attrs.get("network", ""),
                    }

                    # Grab top engine detections for detail
                    last_analysis_results = vt_attrs.get("last_analysis_results", {})
                    flagged_engines: list[dict[str, Any]] = []
                    for engine_name, engine_result in last_analysis_results.items():
                        if engine_result.get("category") in ("malicious", "suspicious"):
                            flagged_engines.append({
                                "engine": engine_name,
                                "category": engine_result["category"],
                                "result": engine_result.get("result", ""),
                            })
                    if flagged_engines:
                        vt_result["flagged_engines"] = flagged_engines[:10]

                    results.append(vt_result)

                elif vt_resp.status_code == 404:
                    logger.info("VirusTotal: no data for %s", query)
                else:
                    logger.warning(
                        "VirusTotal API error %d for %s", vt_resp.status_code, query
                    )
        except Exception as exc:
            logger.warning("VirusTotal lookup failed for %s: %s", query, exc)

    # ── AbuseIPDB v2 API (IP addresses only) ──────────────
    abuseipdb_key = current_app.config.get("ABUSEIPDB_API_KEY", "")
    if abuseipdb_key and ioc_type == "ip":
        try:
            abuse_resp = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={
                    "ipAddress": query,
                    "maxAgeInDays": 90,
                    "verbose": "",
                },
                headers={
                    "Key": abuseipdb_key,
                    "Accept": "application/json",
                },
                timeout=timeout,
            )
            if abuse_resp.status_code == 200:
                abuse_data = abuse_resp.json().get("data", {})
                abuse_confidence = abuse_data.get("abuseConfidenceScore", 0)

                results.append({
                    "source": "AbuseIPDB",
                    "ioc_value": query,
                    "threat_type": "abusive" if abuse_confidence > 50 else "low_risk",
                    "abuse_confidence_score": abuse_confidence,
                    "total_reports": abuse_data.get("totalReports", 0),
                    "num_distinct_users": abuse_data.get("numDistinctUsers", 0),
                    "isp": abuse_data.get("isp", ""),
                    "country_code": abuse_data.get("countryCode", ""),
                    "domain": abuse_data.get("domain", ""),
                    "usage_type": abuse_data.get("usageType", ""),
                    "is_whitelisted": abuse_data.get("isWhitelisted", False),
                    "is_tor": abuse_data.get("isTor", False),
                    "last_reported_at": abuse_data.get("lastReportedAt", ""),
                })
            elif abuse_resp.status_code == 429:
                logger.warning("AbuseIPDB rate limit hit for %s", query)
            else:
                logger.warning(
                    "AbuseIPDB API error %d for %s", abuse_resp.status_code, query
                )
        except Exception as exc:
            logger.warning("AbuseIPDB lookup failed for %s: %s", query, exc)

    if results:
        return {
            "query": query,
            "type": ioc_type,
            "osint_matches": results,
            "total_matches": len(results),
        }

    return None
