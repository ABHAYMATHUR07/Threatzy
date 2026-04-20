"""
Abstract base class for all OSINT feed parsers.
Each feed must implement `parse(raw_data)` to return normalized IOC dicts.
"""
import abc
import logging
from typing import Any

import requests

logger = logging.getLogger(__name__)


class BaseFeedParser(abc.ABC):
    """
    Abstract OSINT feed parser.

    Subclasses must implement:
        - feed_name (property)
        - parse(raw_data) → list of normalized IOC dicts
    """

    TIMEOUT = 30  # seconds
    MAX_RETRIES = 3

    def __init__(self, url: str):
        self.url = url

    @property
    @abc.abstractmethod
    def feed_name(self) -> str:
        """Unique identifier for this feed (e.g. 'spamhaus_drop')."""
        ...

    @abc.abstractmethod
    def parse(self, raw_data: Any) -> list[dict]:
        """
        Parse raw feed data into a list of normalized IOC dicts.

        Each dict must have:
            {
                "type": "ip" | "domain" | "cidr",
                "value": str,
                "severity": str,       # from classify_severity
                "source": str,         # feed_name
            }
        """
        ...

    def fetch(self) -> Any:
        """
        Download the feed data with retries.
        Override for feeds that require POST requests (e.g. ThreatFox).
        """
        for attempt in range(1, self.MAX_RETRIES + 1):
            try:
                resp = requests.get(
                    self.url, timeout=self.TIMEOUT,
                    headers={"User-Agent": "Threatzy/1.0"},
                )
                resp.raise_for_status()
                return resp.text
            except requests.RequestException as exc:
                logger.warning(
                    "[%s] Fetch attempt %d/%d failed: %s",
                    self.feed_name, attempt, self.MAX_RETRIES, exc,
                )
        logger.error("[%s] All fetch attempts exhausted.", self.feed_name)
        return None

    def run(self) -> list[dict]:
        """Fetch + parse pipeline. Returns list of IOC dicts."""
        raw = self.fetch()
        if raw is None:
            return []
        try:
            results = self.parse(raw)
            logger.info(
                "[%s] Parsed %d IOCs.", self.feed_name, len(results),
            )
            return results
        except Exception as exc:
            logger.exception(
                "[%s] Parse error: %s", self.feed_name, exc,
            )
            return []
