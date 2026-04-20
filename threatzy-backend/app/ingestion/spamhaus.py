"""
Spamhaus DROP / EDROP / DROPv6 feed parser.
Extracts IPv4 and IPv6 CIDR blocks from plain-text lists.
"""
import re

from app.ingestion.base_feed import BaseFeedParser
from app.scoring.engine import classify_severity

# Lines look like:  "1.10.16.0/20 ; SBL123456"
_CIDR_RE = re.compile(
    r"^\s*("
    r"(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}"   # IPv4 CIDR
    r"|"
    r"[0-9a-fA-F:]+/\d{1,3}"              # IPv6 CIDR
    r")\s*;",
)


class SpamhausDropParser(BaseFeedParser):
    """Parses Spamhaus DROP / EDROP / DROPv6 plain-text feeds."""

    @property
    def feed_name(self) -> str:
        return "spamhaus_drop"

    def parse(self, raw_data: str) -> list[dict]:
        results = []
        for line in raw_data.splitlines():
            line = line.strip()
            if not line or line.startswith(";"):
                continue
            match = _CIDR_RE.match(line)
            if match:
                cidr = match.group(1).strip()
                results.append({
                    "type": "cidr",
                    "value": cidr,
                    "severity": classify_severity(self.feed_name),
                    "source": self.feed_name,
                })
        return results
