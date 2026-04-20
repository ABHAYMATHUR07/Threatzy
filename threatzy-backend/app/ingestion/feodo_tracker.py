"""
Feodo Tracker (abuse.ch) feed parser.
Extracts C2 server IPs from the recommended IP blocklist.
"""
import re

from app.ingestion.base_feed import BaseFeedParser
from app.scoring.engine import classify_severity

_IPV4_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")


class FeodoTrackerParser(BaseFeedParser):
    """Parses the Feodo Tracker plain-text IP blocklist."""

    @property
    def feed_name(self) -> str:
        return "feodo_tracker"

    def parse(self, raw_data: str) -> list[dict]:
        results = []
        seen = set()

        for line in raw_data.splitlines():
            line = line.strip()
            # Skip comments and blank lines
            if not line or line.startswith("#"):
                continue

            if _IPV4_RE.match(line):
                if line in seen:
                    continue
                seen.add(line)
                results.append({
                    "type": "ip",
                    "value": line,
                    "severity": classify_severity(self.feed_name),
                    "source": self.feed_name,
                })

        return results
