"""
Feed Aggregator — Orchestrates all OSINT feed parsers.

Parses 12 feeds across 3 categories:
  IP feeds  (7): Feodo, Spamhaus DROP, CINS Army, Emerging Threats (x2),
                 TOR Exit Nodes, Blocklist.de
  URL feeds (3): URLhaus CSV, OpenPhish, PhishTank
  Domain feeds (2): URLhaus hostfile, ThreatFox CSV

Responsibilities:
  1. Fetch and parse every registered OSINT feed.
  2. Whitelist RFC1918 and known-safe domains.
  3. Deduplicate IOCs by value, merging sources.
  4. Merge overlapping CIDR blocks.
  5. Upsert results into the database with threat scores.
  6. Deactivate stale IOCs no longer seen in any feed.
"""
import csv
import io
import ipaddress
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

import requests
from netaddr import IPNetwork, cidr_merge

from app.extensions import db
from app.models.ioc import IOC
from app.scoring.engine import calculate_threat_score

logger = logging.getLogger(__name__)

# ═══════════════════════════════════════════════════════════
# Feed Definitions
# ═══════════════════════════════════════════════════════════

IP_FEEDS = [
    {"name": "feodo_tracker", "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "type": "linelist", "category": "c2", "severity": "high", "confidence_weight": 3},
    {"name": "spamhaus_drop", "url": "https://www.spamhaus.org/drop/drop.txt", "type": "cidr_list", "category": "spam", "severity": "high", "confidence_weight": 3},
    {"name": "cins_army", "url": "https://cinsscore.com/list/ci-badguys.txt", "type": "linelist", "category": "scanner", "severity": "medium", "confidence_weight": 2},
    {"name": "emerging_threats_compromised", "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "type": "linelist", "category": "compromised", "severity": "medium", "confidence_weight": 2},
    {"name": "emerging_threats_botnet", "url": "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt", "type": "linelist", "category": "botnet", "severity": "high", "confidence_weight": 2},
    {"name": "tor_exit_nodes", "url": "https://check.torproject.org/torbulkexitlist", "type": "linelist", "category": "anonymizer", "severity": "low", "confidence_weight": 1},
    {"name": "blocklist_de", "url": "https://lists.blocklist.de/lists/all.txt", "type": "linelist", "category": "brute_force", "severity": "medium", "confidence_weight": 2},
]

URL_FEEDS = [
    {"name": "urlhaus_recent", "url": "https://urlhaus.abuse.ch/downloads/csv_recent/", "type": "urlhaus_csv", "category": "malware_distribution", "severity": "high", "confidence_weight": 3},
    {"name": "openphish", "url": "https://openphish.com/feed.txt", "type": "linelist", "category": "phishing", "severity": "medium", "confidence_weight": 2},
    {"name": "phishtank", "url": "https://data.phishtank.com/data/online-valid.csv", "type": "phishtank_csv", "category": "phishing", "severity": "high", "confidence_weight": 3},
]

DOMAIN_FEEDS = [
    {"name": "urlhaus_domains", "url": "https://urlhaus.abuse.ch/downloads/hostfile/", "type": "hostfile", "category": "malware_distribution", "severity": "high", "confidence_weight": 3},
    {"name": "threatfox_domains", "url": "https://threatfox.abuse.ch/export/csv/domains/recent/", "type": "threatfox_csv", "category": "c2", "severity": "high", "confidence_weight": 3},
]


# ═══════════════════════════════════════════════════════════
# Data Structures
# ═══════════════════════════════════════════════════════════

@dataclass
class RawIOC:
    value:             str
    ioc_type:          str       # "ip" | "cidr" | "domain" | "url"
    severity:          str       # "high" | "medium" | "low"
    source:            str       # feed name
    confidence_weight: int = 1
    tags:              list = field(default_factory=list)


# ═══════════════════════════════════════════════════════════
# Whitelists
# ═══════════════════════════════════════════════════════════

_WHITELIST_CIDRS = [
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "127.0.0.0/8", "169.254.0.0/16", "::1/128",
]
_WHITELIST_NETS = [ipaddress.ip_network(c) for c in _WHITELIST_CIDRS]

_WHITELIST_DOMAINS = {
    "google.com", "googleapis.com", "gstatic.com",
    "microsoft.com", "windowsupdate.com", "office.com",
    "cloudflare.com", "akamai.com", "fastly.com",
    "amazon.com", "amazonaws.com", "apple.com",
    "github.com", "githubusercontent.com",
}


# ═══════════════════════════════════════════════════════════
# Helpers
# ═══════════════════════════════════════════════════════════

def _is_whitelisted_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip.strip())
        return any(addr in net for net in _WHITELIST_NETS)
    except ValueError:
        return False


def _is_whitelisted_domain(domain: str) -> bool:
    domain = domain.lower().strip()
    if domain in _WHITELIST_DOMAINS:
        return True
    return any(domain.endswith("." + safe) for safe in _WHITELIST_DOMAINS)


_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)


def _is_valid_domain(value: str) -> bool:
    return bool(_DOMAIN_RE.match(value)) and len(value) <= 253


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_cidr(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return "/" in value
    except ValueError:
        return False


def _extract_host(url: str) -> Optional[str]:
    """Extract host (IP or domain) from a raw URL string."""
    try:
        if not url.startswith(("http://", "https://")):
            url = "http://" + url
        host = urlparse(url).hostname or ""
        host = host.strip("[]")
        if _is_ip(host) or _is_valid_domain(host):
            return host
    except Exception:
        pass
    return None


def _fetch(url: str, timeout: int = 30) -> Optional[str]:
    """Download feed text with retry."""
    try:
        resp = requests.get(
            url, timeout=timeout,
            headers={"User-Agent": "Threatzy/1.0 (security-research)"},
        )
        resp.raise_for_status()
        return resp.text
    except Exception as exc:
        logger.warning("Failed to fetch %s: %s", url, exc)
        return None


# ═══════════════════════════════════════════════════════════
# Feed Parsers
# ═══════════════════════════════════════════════════════════

def _parse_linelist(text: str) -> list[str]:
    """Parse a plain-text list (one entry per line, # or ; comments)."""
    results = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        line = line.split("#")[0].split(";")[0].strip()
        if line:
            results.append(line)
    return results


def _parse_cidr_list(text: str) -> list[str]:
    """Parse Spamhaus-style CIDR list (semicolon-delimited comments)."""
    results = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        cidr = line.split(";")[0].strip()
        if cidr:
            results.append(cidr)
    return results


def _parse_urlhaus_csv(text: str) -> list[dict]:
    """Parse URLhaus CSV export — extract URLs and threat info."""
    results = []
    reader = csv.reader(io.StringIO(text))
    for row in reader:
        if not row or row[0].startswith("#"):
            continue
        try:
            url = row[2].strip()
            status = row[3].strip()
            threat = row[5].strip() if len(row) > 5 else ""
            if url.startswith("http") and status in ("online", ""):
                results.append({"url": url, "notes": threat})
        except IndexError:
            pass
    return results


def _parse_phishtank_csv(text: str) -> list[str]:
    """Parse PhishTank CSV — only verified phishing URLs."""
    results = []
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        url = row.get("url", "").strip()
        verified = row.get("verified", "").strip()
        if url and verified == "yes":
            results.append(url)
    return results


def _parse_hostfile(text: str) -> list[str]:
    """Parse hosts-file format (0.0.0.0 domain or 127.0.0.1 domain)."""
    domains = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) == 2 and parts[0] in ("0.0.0.0", "127.0.0.1"):
            domains.append(parts[1])
        elif len(parts) == 1:
            domains.append(parts[0])
    return domains


def _parse_threatfox_csv(text: str) -> list[str]:
    """Parse ThreatFox CSV domain export."""
    domains = []
    reader = csv.reader(io.StringIO(text))
    for row in reader:
        if not row or row[0].startswith("#"):
            continue
        try:
            ioc = row[2].strip().strip('"')
            ioc_type = row[3].strip()
            if "domain" in ioc_type.lower() and ioc:
                domains.append(ioc)
        except IndexError:
            pass
    return domains


# ═══════════════════════════════════════════════════════════
# Feed Runners
# ═══════════════════════════════════════════════════════════

def _run_ip_feed(feed: dict) -> list[RawIOC]:
    """Fetch and parse a single IP/CIDR feed."""
    text = _fetch(feed["url"])
    if not text:
        return []

    if feed["type"] == "linelist":
        raw_values = _parse_linelist(text)
    elif feed["type"] == "cidr_list":
        raw_values = _parse_cidr_list(text)
    else:
        raw_values = []

    iocs = []
    for val in raw_values:
        val = val.strip()
        if not val:
            continue
        if _is_cidr(val) or "/" in val:
            if not _is_whitelisted_ip(val.split("/")[0]):
                iocs.append(RawIOC(
                    value=val, ioc_type="cidr", severity=feed["severity"],
                    source=feed["name"], confidence_weight=feed["confidence_weight"],
                ))
        elif _is_ip(val):
            if not _is_whitelisted_ip(val):
                iocs.append(RawIOC(
                    value=val, ioc_type="ip", severity=feed["severity"],
                    source=feed["name"], confidence_weight=feed["confidence_weight"],
                ))
    logger.info("%-35s %d IP/CIDR IOCs", feed["name"], len(iocs))
    return iocs


def _run_url_feed(feed: dict) -> list[RawIOC]:
    """Fetch and parse a single URL feed."""
    text = _fetch(feed["url"])
    if not text:
        return []

    if feed["type"] == "urlhaus_csv":
        urls = [i["url"] for i in _parse_urlhaus_csv(text)]
    elif feed["type"] == "phishtank_csv":
        urls = _parse_phishtank_csv(text)
    else:
        urls = _parse_linelist(text)

    iocs = []
    for url in urls:
        url = url.strip()
        if not url:
            continue
        host = _extract_host(url)
        if host and _is_whitelisted_domain(host):
            continue
        iocs.append(RawIOC(
            value=url, ioc_type="url", severity=feed["severity"],
            source=feed["name"], confidence_weight=feed["confidence_weight"],
        ))
        if host:
            ioc_type = "ip" if _is_ip(host) else "domain"
            if ioc_type == "ip" and _is_whitelisted_ip(host):
                continue
            iocs.append(RawIOC(
                value=host, ioc_type=ioc_type, severity=feed["severity"],
                source=feed["name"], confidence_weight=feed["confidence_weight"],
            ))
    logger.info("%-35s %d URL IOCs", feed["name"], len(iocs))
    return iocs


def _run_domain_feed(feed: dict) -> list[RawIOC]:
    """Fetch and parse a single domain feed."""
    text = _fetch(feed["url"])
    if not text:
        return []

    if feed["type"] == "hostfile":
        domains = _parse_hostfile(text)
    elif feed["type"] == "threatfox_csv":
        domains = _parse_threatfox_csv(text)
    else:
        domains = _parse_linelist(text)

    iocs = []
    for domain in domains:
        domain = domain.lower().strip()
        if not domain or not _is_valid_domain(domain) or _is_whitelisted_domain(domain):
            continue
        iocs.append(RawIOC(
            value=domain, ioc_type="domain", severity=feed["severity"],
            source=feed["name"], confidence_weight=feed["confidence_weight"],
        ))
    logger.info("%-35s %d domain IOCs", feed["name"], len(iocs))
    return iocs


# ═══════════════════════════════════════════════════════════
# CIDR Merging
# ═══════════════════════════════════════════════════════════

def _merge_cidr_blocks(iocs: list[RawIOC]) -> list[RawIOC]:
    """Merge overlapping/adjacent CIDR blocks using netaddr."""
    cidr_iocs = [i for i in iocs if i.ioc_type == "cidr"]
    other_iocs = [i for i in iocs if i.ioc_type != "cidr"]

    networks = []
    source_map: dict[str, list[str]] = {}
    for ioc in cidr_iocs:
        try:
            net = IPNetwork(ioc.value)
            networks.append(net)
            source_map.setdefault(str(net.cidr), []).append(ioc.source)
        except Exception:
            pass

    merged_iocs = []
    for net in cidr_merge(networks):
        key = str(net.cidr)
        merged_iocs.append(RawIOC(
            value=key, ioc_type="cidr", severity="high",
            source=",".join(set(source_map.get(key, ["unknown"]))),
            confidence_weight=3,
        ))
    logger.info("CIDR merge: %d → %d blocks", len(cidr_iocs), len(merged_iocs))
    return other_iocs + merged_iocs


# ═══════════════════════════════════════════════════════════
# Aggregation
# ═══════════════════════════════════════════════════════════

def _collect_all_feeds() -> list[RawIOC]:
    """Fetch + parse all registered IP, URL, and domain feeds."""
    raw: list[RawIOC] = []

    for feed in IP_FEEDS:
        try:
            raw += _run_ip_feed(feed)
        except Exception as exc:
            logger.warning("IP feed %s failed: %s", feed["name"], exc)

    for feed in URL_FEEDS:
        try:
            raw += _run_url_feed(feed)
        except Exception as exc:
            logger.warning("URL feed %s failed: %s", feed["name"], exc)

    for feed in DOMAIN_FEEDS:
        try:
            raw += _run_domain_feed(feed)
        except Exception as exc:
            logger.warning("Domain feed %s failed: %s", feed["name"], exc)

    return raw


def _deduplicate(raw: list[RawIOC]) -> list[RawIOC]:
    """Deduplicate by value — accumulate sources and confidence."""
    seen: dict[str, RawIOC] = {}
    for ioc in raw:
        key = ioc.value.lower() if ioc.ioc_type in ("domain", "url") else ioc.value
        if key in seen:
            existing_sources = set(seen[key].source.split(","))
            existing_sources.update(ioc.source.split(","))
            seen[key].source = ",".join(existing_sources)
            seen[key].confidence_weight += ioc.confidence_weight
            if ioc.severity == "high":
                seen[key].severity = "high"
        else:
            seen[key] = ioc
    return list(seen.values())


def _map_severity_to_category(severity: str) -> str:
    """Map severity string to scoring category."""
    sev_map = {
        "high": "c2",
        "medium": "malware_distribution",
        "low": "spam",
    }
    return sev_map.get(severity, "unknown")


def _upsert_to_db(iocs: list[RawIOC]) -> tuple[int, int]:
    """Upsert deduplicated IOCs into the database. Returns (inserted, updated)."""
    now = datetime.now(timezone.utc)
    inserted = 0
    updated = 0

    for raw in iocs:
        key = raw.value.lower() if raw.ioc_type in ("domain", "url") else raw.value
        sources = list(set(filter(None, raw.source.split(","))))
        severity_cat = _map_severity_to_category(raw.severity)

        score = calculate_threat_score(
            source_count=len(sources),
            severity=severity_cat,
            last_seen=now,
        )

        existing: IOC | None = IOC.query.filter_by(value=key).first()

        if existing:
            current_sources = set(existing.sources or [])
            current_sources.update(sources)
            existing.sources = list(current_sources)
            existing.source_count = len(existing.sources)
            existing.last_seen = now
            existing.active = True
            existing.threat_score = score
            existing.severity = severity_cat
            updated += 1
        else:
            new_ioc = IOC(
                ioc_type=raw.ioc_type,
                value=key,
                sources=sources,
                source_count=len(sources),
                severity=severity_cat,
                threat_score=score,
                first_seen=now,
                last_seen=now,
                active=True,
            )
            db.session.add(new_ioc)
            inserted += 1

    db.session.commit()
    return inserted, updated


def _deactivate_stale_iocs(fresh_values: set[str]) -> int:
    """Mark IOCs as inactive if no longer reported by any feed."""
    stale_iocs = IOC.query.filter_by(active=True).all()
    deactivated = 0
    for ioc in stale_iocs:
        if ioc.value not in fresh_values:
            ioc.active = False
            deactivated += 1
    if deactivated:
        db.session.commit()
    logger.info("Deactivated %d stale IOCs", deactivated)
    return deactivated


# ═══════════════════════════════════════════════════════════
# Public API
# ═══════════════════════════════════════════════════════════

def run_aggregation(
    feed_urls: dict | None = None,
    scoring_weights: dict | None = None,
) -> dict:
    """
    Full ingestion pipeline:
      1. Fetch + parse all 12 OSINT feeds
      2. Merge CIDR blocks
      3. Deduplicate
      4. Upsert to DB with scoring
      5. Deactivate stale IOCs

    Returns summary stats dict.
    """
    logger.info("═══ Starting feed aggregation ═══")

    # ── Step 1: Collect from all feeds ────────────────────
    raw = _collect_all_feeds()
    logger.info("Raw IOCs collected: %d", len(raw))

    if not raw:
        logger.warning("No IOCs collected from any feed — skipping DB upsert.")
        return {
            "raw_count": 0,
            "deduplicated_count": 0,
            "inserted": 0,
            "updated": 0,
            "deactivated": 0,
        }

    # ── Step 2: Merge CIDRs ──────────────────────────────
    raw = _merge_cidr_blocks(raw)

    # ── Step 3: Deduplicate ──────────────────────────────
    deduped = _deduplicate(raw)
    logger.info("After deduplication: %d unique IOCs", len(deduped))

    # ── Step 4: Upsert to DB ─────────────────────────────
    inserted, updated = _upsert_to_db(deduped)
    logger.info("DB upsert: %d inserted, %d updated", inserted, updated)

    # ── Step 5: Deactivate stale IOCs ────────────────────
    fresh_values = set()
    for ioc in deduped:
        key = ioc.value.lower() if ioc.ioc_type in ("domain", "url") else ioc.value
        fresh_values.add(key)
    deactivated = _deactivate_stale_iocs(fresh_values)

    result = {
        "raw_count": len(raw),
        "deduplicated_count": len(deduped),
        "inserted": inserted,
        "updated": updated,
        "deactivated": deactivated,
    }
    logger.info("═══ Aggregation complete: %s ═══", result)
    return result
