"""
API response schemas.
Simple dict-based serialization for feed metadata and key export.
"""
import base64
import os
from datetime import datetime, timezone


def public_key_response(public_key_pem: str) -> dict:
    """
    Schema for GET /api/v1/keys/public.

    Returns:
        {
            "algorithm": "RSA-2048",
            "format": "PEM",
            "public_key": "-----BEGIN PUBLIC KEY-----\n..."
        }
    """
    return {
        "algorithm": "RSA-2048",
        "format": "PEM",
        "public_key": public_key_pem.strip(),
    }


def _read_sig_b64(sig_path: str) -> str:
    """Read a signature file and base64-encode it for JSON transport."""
    if sig_path and os.path.exists(sig_path):
        with open(sig_path, "rb") as f:
            return base64.b64encode(f.read()).decode("ascii").strip()
    return ""


def feed_latest_response(
    delta_result: dict,
    base_url: str,
    is_full: bool = False,
) -> dict:
    """
    Schema for GET /api/v1/feeds/latest.

    Args:
        delta_result: Output from generate_deltas() or generate_full_snapshot().
        base_url: Server base URL for constructing download links.
        is_full: True if requesting full snapshot, False for incremental.

    Returns:
        {
            "status": "generated" | "no_changes" | "pending",
            "timestamp": "...",
            "counts": {"added": N, "removed": N},
            "feed_window": "full" | "incremental",
            "files": {
                "delta_add": {"url": "...", "signature_b64": "..."},
                "delta_remove": {"url": "...", "signature_b64": "..."}
            }
        }
    """
    feed_window = "full" if is_full else "incremental"

    if delta_result.get("status") in ("no_changes", "pending"):
        return {
            "status": delta_result.get("status"),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "counts": {"added": 0, "removed": 0},
            "feed_window": feed_window,
            "files": None,
        }

    files_info = delta_result.get("files", {})

    response = {
        "status": "generated",
        "timestamp": delta_result.get("timestamp", ""),
        "counts": {
            "added": delta_result.get("added", 0),
            "removed": delta_result.get("removed", 0),
        },
        "feed_window": feed_window,
        "files": {
            "delta_add": {
                "url": f"{base_url}/api/v1/feeds/download/delta_add.jsonl.gz",
                "signature_b64": _read_sig_b64(
                    files_info.get("delta_add_sig", "")
                ),
            },
            "delta_remove": {
                "url": f"{base_url}/api/v1/feeds/download/delta_remove.jsonl.gz",
                "signature_b64": _read_sig_b64(
                    files_info.get("delta_remove_sig", "")
                ),
            },
        },
    }

    return response


def time_bucketed_feed_response(
    bucket_data: dict,
    base_url: str,
    bucket_hours: int,
) -> dict:
    """
    Schema for time-bucketed feed responses.

    When a client sends `since=<timestamp>`, the backend determines the
    appropriate time bucket and returns only the IOCs added/removed
    within that window.

    Returns:
        {
            "status": "generated",
            "timestamp": "...",
            "feed_window": "6h",
            "counts": {"added": N, "removed": N},
            "files": {
                "delta_add": {"url": ".../bucket/6/delta_add.jsonl.gz", ...},
                "delta_remove": {"url": ".../bucket/6/delta_remove.jsonl.gz", ...}
            },
            "chunks": null
        }
    """
    files_info = bucket_data.get("files", {})

    return {
        "status": "generated",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "feed_window": f"{bucket_hours}h",
        "counts": {
            "added": bucket_data.get("added", 0),
            "removed": bucket_data.get("removed", 0),
        },
        "files": {
            "delta_add": {
                "url": f"{base_url}/api/v1/feeds/download/bucket/{bucket_hours}/delta_add.jsonl.gz",
                "signature_b64": _read_sig_b64(
                    files_info.get("delta_add_sig", "")
                ),
            },
            "delta_remove": {
                "url": f"{base_url}/api/v1/feeds/download/bucket/{bucket_hours}/delta_remove.jsonl.gz",
                "signature_b64": _read_sig_b64(
                    files_info.get("delta_remove_sig", "")
                ),
            },
        },
    }


def ioc_search_response(
    query: str,
    found: bool,
    source: str,
    ioc=None,
    osint_data: dict | None = None,
    note: str | None = None,
) -> dict:
    """
    Schema for GET /api/v1/search.

    Returns:
        {
            "query": "192.0.2.1",
            "found": true,
            "source": "local_db" | "osint_lookup" | "none",
            "result": { ... },
            "note": "..."
        }
    """
    response = {
        "query": query,
        "found": found,
        "source": source,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    if ioc is not None:
        response["result"] = {
            "type": ioc.ioc_type,
            "value": ioc.value,
            "threat_score": round(ioc.threat_score, 2),
            "severity": ioc.severity,
            "sources": ioc.sources if isinstance(ioc.sources, list) else [],
            "source_count": ioc.source_count,
            "first_seen": ioc.first_seen.isoformat() if ioc.first_seen else None,
            "last_seen": ioc.last_seen.isoformat() if ioc.last_seen else None,
            "active": ioc.active,
            "query_type": None,
            "osint_matches": None,
            "total_matches": None,
        }
    elif osint_data is not None:
        response["result"] = {
            "type": osint_data.get("type"),
            "value": osint_data.get("query"),
            "query_type": osint_data.get("type"),
            "osint_matches": osint_data.get("osint_matches", []),
            "total_matches": osint_data.get("total_matches", 0),
            "threat_score": None,
            "severity": None,
            "sources": None,
            "source_count": None,
            "first_seen": None,
            "last_seen": None,
            "active": None,
        }
    else:
        response["result"] = None

    if note:
        response["note"] = note

    return response
