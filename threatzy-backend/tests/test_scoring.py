"""
Tests for the Threat Scoring Engine.
"""
from datetime import datetime, timedelta, timezone

import pytest

from app.scoring.engine import (
    calculate_threat_score,
    classify_severity,
    DEFAULT_WEIGHTS,
)
from app.utils.time_utils import time_decay_penalty


# ═══════════════════════════════════════════════════════════
# Time Decay
# ═══════════════════════════════════════════════════════════
class TestTimeDecay:
    def test_within_grace_period(self):
        now = datetime(2025, 6, 15, tzinfo=timezone.utc)
        last_seen = now - timedelta(days=10)
        assert time_decay_penalty(last_seen, decay_days=30, now=now) == 1.0

    def test_exactly_at_boundary(self):
        now = datetime(2025, 6, 15, tzinfo=timezone.utc)
        last_seen = now - timedelta(days=30)
        assert time_decay_penalty(last_seen, decay_days=30, now=now) == 1.0

    def test_overdue_decay(self):
        now = datetime(2025, 6, 15, tzinfo=timezone.utc)
        last_seen = now - timedelta(days=60)  # 30 days overdue
        penalty = time_decay_penalty(last_seen, decay_days=30, now=now)
        assert 0.2 < penalty < 0.25  # ~e^(-1.5) ≈ 0.223

    def test_very_old_floors_at_1_percent(self):
        now = datetime(2025, 6, 15, tzinfo=timezone.utc)
        last_seen = now - timedelta(days=500)
        penalty = time_decay_penalty(last_seen, decay_days=30, now=now)
        assert penalty == 0.01

    def test_naive_datetime_treated_as_utc(self):
        now = datetime(2025, 6, 15, tzinfo=timezone.utc)
        last_seen = datetime(2025, 6, 10)  # naive
        penalty = time_decay_penalty(last_seen, decay_days=30, now=now)
        assert penalty == 1.0


# ═══════════════════════════════════════════════════════════
# Scoring Engine
# ═══════════════════════════════════════════════════════════
class TestScoring:
    def test_single_source_c2_recent(self):
        """1 source + C2 severity + recent → 20 + 30 = 50"""
        now = datetime.now(timezone.utc)
        score = calculate_threat_score(
            source_count=1, severity="c2", last_seen=now,
        )
        assert score == 50.0

    def test_multi_source_boost(self):
        """3 sources + C2 → min(60, 60) + 30 = 90"""
        now = datetime.now(timezone.utc)
        score = calculate_threat_score(
            source_count=3, severity="c2", last_seen=now,
        )
        assert score == 90.0

    def test_multi_source_cap(self):
        """10 sources should cap at 60, not 200"""
        now = datetime.now(timezone.utc)
        score = calculate_threat_score(
            source_count=10, severity="unknown", last_seen=now,
        )
        # 60 (capped) + 5 (unknown) = 65
        assert score == 65.0

    def test_max_score_cap(self):
        """Even with high inputs, score cannot exceed 100"""
        now = datetime.now(timezone.utc)
        score = calculate_threat_score(
            source_count=10, severity="c2", last_seen=now,
        )
        # 60 + 30 = 90, within limit
        assert score <= 100.0

    def test_decay_reduces_score(self):
        """Old IOC should have lower score"""
        old_date = datetime.now(timezone.utc) - timedelta(days=60)
        score = calculate_threat_score(
            source_count=3, severity="c2", last_seen=old_date,
        )
        # (60 + 30) * ~0.22 ≈ 19.8
        assert score < 25.0

    def test_spam_severity(self):
        now = datetime.now(timezone.utc)
        score = calculate_threat_score(
            source_count=1, severity="spam", last_seen=now,
        )
        # 20 + 10 = 30
        assert score == 30.0


# ═══════════════════════════════════════════════════════════
# Severity Classification
# ═══════════════════════════════════════════════════════════
class TestSeverityClassification:
    def test_feodo_is_c2(self):
        assert classify_severity("feodo_tracker") == "c2"

    def test_urlhaus_is_malware(self):
        assert classify_severity("urlhaus") == "malware_distribution"

    def test_spamhaus_is_spam(self):
        assert classify_severity("spamhaus_drop") == "spam"

    def test_tag_override(self):
        assert classify_severity("some_feed", ["botnet"]) == "c2"

    def test_unknown_default(self):
        assert classify_severity("mystery_feed") == "unknown"
