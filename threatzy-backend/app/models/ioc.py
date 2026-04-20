"""
IOC (Indicator of Compromise) database model.
Stores deduplicated IPs, domains, and CIDR blocks with threat scores.
"""
from datetime import datetime, timezone

from app.extensions import db


class IOC(db.Model):
    """Single Indicator of Compromise record."""

    __tablename__ = "iocs"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)

    # ── IOC Identity ──────────────────────────────────────
    ioc_type = db.Column(
        db.String(16), nullable=False, index=True,
        comment="One of: ip, domain, cidr"
    )
    value = db.Column(
        db.String(256), nullable=False, unique=True, index=True,
        comment="IP address, domain name, or CIDR block"
    )

    # ── Source Tracking ───────────────────────────────────
    sources = db.Column(
        db.JSON, nullable=False, default=list,
        comment="List of feed names that reported this IOC"
    )
    source_count = db.Column(
        db.Integer, nullable=False, default=1,
        comment="Number of distinct feeds reporting this IOC"
    )

    # ── Classification ────────────────────────────────────
    severity = db.Column(
        db.String(32), nullable=False, default="unknown",
        comment="c2, malware_distribution, phishing, spam, unknown"
    )
    threat_score = db.Column(
        db.Float, nullable=False, default=0.0,
        comment="Computed score 0-100"
    )

    # ── Timestamps ────────────────────────────────────────
    first_seen = db.Column(
        db.DateTime, nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    last_seen = db.Column(
        db.DateTime, nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    # ── State ─────────────────────────────────────────────
    active = db.Column(
        db.Boolean, nullable=False, default=True, index=True,
        comment="False when the IOC is removed in a delta cycle"
    )

    def __repr__(self) -> str:
        return (
            f"<IOC {self.ioc_type}:{self.value} "
            f"score={self.threat_score:.1f} active={self.active}>"
        )

    def to_dict(self) -> dict:
        """Serialize for JSONL delta files."""
        return {
            "type": self.ioc_type,
            "value": self.value,
            "sources": self.sources,
            "severity": self.severity,
            "score": round(self.threat_score, 2),
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
        }
