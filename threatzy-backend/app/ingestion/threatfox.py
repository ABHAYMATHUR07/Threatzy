"""
ThreatFox (abuse.ch) JSON API feed parser.
Filters for ip:port and domain IOC types.
"""
import logging
import re

import requests

from app.ingestion.base_feed import BaseFeedParser
from app.scoring.engine import classify_severity

logger = logging.getLogger(__name__)

_IP_PORT_RE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):\d+$")


class ThreatFoxParser(BaseFeedParser):
    """Fetches recent IOCs from the ThreatFox API (POST-based)."""

    @property
    def feed_name(self) -> str:
        return "threatfox"

    def fetch(self) -> dict | None:
        """ThreatFox requires a POST with JSON body."""
        for attempt in range(1, self.MAX_RETRIES + 1):
            try:
                resp = requests.post(
                    self.url,
                    json={"query": "get_iocs", "days": 7},
                    timeout=self.TIMEOUT,
                    headers={"User-Agent": "Threatzy/1.0"},
                )
                resp.raise_for_status()
                data = resp.json()
                if data.get("query_status") == "ok":
                    return data
                logger.warning(
                    "[%s] API returned status: %s",
                    self.feed_name, data.get("query_status"),
                )
                return data  # let parse handle partial results
            except requests.RequestException as exc:
                logger.warning(
                    "[%s] Fetch attempt %d/%d failed: %s",
                    self.feed_name, attempt, self.MAX_RETRIES, exc,
                )
        return None

    def parse(self, raw_data: dict) -> list[dict]:
        results = []
        seen = set()

        iocs = raw_data.get("data", [])
        if not isinstance(iocs, list):
            return results

        for entry in iocs:
            ioc_type_raw = entry.get("ioc_type", "")
            ioc_value = entry.get("ioc", "").strip()
            tags = entry.get("tags", []) or []

            if not ioc_value:
                continue

            if ioc_type_raw == "ip:port":
                # Extract just the IP, discard the port
                match = _IP_PORT_RE.match(ioc_value)
                if match:
                    ip = match.group(1)
                    if ip in seen:
                        continue
                    seen.add(ip)
                    results.append({
                        "type": "ip",
                        "value": ip,
                        "severity": classify_severity(
                            self.feed_name, raw_tags=tags
                        ),
                        "source": self.feed_name,
                    })

            elif ioc_type_raw == "domain":
                domain = ioc_value.lower()
                if domain in seen:
                    continue
                seen.add(domain)
                results.append({
                    "type": "domain",
                    "value": domain,
                    "severity": classify_severity(
                        self.feed_name, raw_tags=tags
                    ),
                    "source": self.feed_name,
                })

        return results
