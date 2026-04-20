"""
URLhaus (abuse.ch) CSV feed parser.
Extracts domains and IPs from malicious URLs.
"""
import csv
import io
import re
from urllib.parse import urlparse

from app.ingestion.base_feed import BaseFeedParser
from app.scoring.engine import classify_severity

_IP_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")


class UrlhausParser(BaseFeedParser):
    """Parses the URLhaus CSV recent-URLs feed."""

    @property
    def feed_name(self) -> str:
        return "urlhaus"

    def parse(self, raw_data: str) -> list[dict]:
        results = []
        seen = set()

        # URLhaus CSV has comment lines starting with '#'
        lines = [
            line for line in raw_data.splitlines()
            if line.strip() and not line.startswith("#")
        ]

        reader = csv.reader(io.StringIO("\n".join(lines)))
        for row in reader:
            # CSV columns: id, dateadded, url, url_status, last_online,
            # threat, tags, urlhaus_link, reporter
            if len(row) < 3:
                continue

            url = row[2].strip()
            try:
                parsed = urlparse(url)
                host = parsed.hostname
            except Exception:
                continue

            if not host or host in seen:
                continue
            seen.add(host)

            # Determine if host is an IP or a domain
            if _IP_RE.match(host):
                ioc_type = "ip"
            else:
                ioc_type = "domain"

            results.append({
                "type": ioc_type,
                "value": host,
                "severity": classify_severity(self.feed_name),
                "source": self.feed_name,
            })

        return results
