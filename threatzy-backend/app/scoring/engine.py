"""
Threat Score Engine.

Calculates a 0-100 score for each IOC based on:
  1. Multi-source confidence (how many feeds report it)
  2. Severity classification (C2 > malware > phishing > spam)
  3. Time decay (penalty if not seen recently)
"""
from datetime import datetime

from app.utils.time_utils import time_decay_penalty


# ── Default weights (can be overridden via app config) ────
DEFAULT_WEIGHTS = {
    "multi_source_weight": 20,
    "multi_source_cap": 60,
    "severity_bonus": {
        "c2": 30,
        "malware_distribution": 20,
        "phishing": 15,
        "spam": 10,
        "unknown": 5,
    },
    "time_decay_days": 30,
    "max_score": 100,
}


def calculate_threat_score(
    source_count: int,
    severity: str,
    last_seen: datetime,
    weights: dict | None = None,
) -> float:
    """
    Compute a threat score for a single IOC.

    Formula:
        base    = min(source_count × multi_source_weight, multi_source_cap)
        bonus   = severity_bonus[severity]
        decay   = time_decay_penalty(last_seen, decay_days)
        score   = min((base + bonus) × decay, max_score)

    Args:
        source_count: Number of distinct OSINT feeds that flagged this IOC.
        severity: One of c2, malware_distribution, phishing, spam, unknown.
        last_seen: Timestamp when the IOC was last observed in any feed.
        weights: Optional dict overriding DEFAULT_WEIGHTS.

    Returns:
        Float, 0.0 – 100.0.
    """
    w = weights or DEFAULT_WEIGHTS

    # ── Multi-source confidence ───────────────────────────
    base = min(
        source_count * w["multi_source_weight"],
        w["multi_source_cap"],
    )

    # ── Severity bonus ────────────────────────────────────
    severity_map = w["severity_bonus"]
    bonus = severity_map.get(severity.lower(), severity_map["unknown"])

    # ── Time decay ────────────────────────────────────────
    decay = time_decay_penalty(last_seen, decay_days=w["time_decay_days"])

    # ── Final score ───────────────────────────────────────
    raw = (base + bonus) * decay
    return round(min(raw, w["max_score"]), 2)


def classify_severity(feed_name: str, raw_tags: list[str] | None = None) -> str:
    """
    Derive a severity classification from the feed name and any
    tags/labels provided by the source.

    Returns one of: c2, malware_distribution, phishing, spam, unknown.
    """
    feed_lower = feed_name.lower()
    tags_lower = [t.lower() for t in (raw_tags or [])]

    # C2 indicators
    if any(kw in feed_lower for kw in ("feodo", "c2", "botnet")):
        return "c2"
    if any(kw in tags_lower for kw in ("c2", "botnet", "command-and-control")):
        return "c2"

    # Malware distribution
    if any(kw in feed_lower for kw in ("malware", "bazaar", "urlhaus")):
        return "malware_distribution"
    if any(kw in tags_lower for kw in ("malware", "trojan", "ransomware")):
        return "malware_distribution"

    # Phishing
    if any(kw in feed_lower for kw in ("phish",)):
        return "phishing"
    if any(kw in tags_lower for kw in ("phishing", "phish")):
        return "phishing"

    # Spam / DROP lists
    if any(kw in feed_lower for kw in ("spam", "drop")):
        return "spam"

    return "unknown"
