"""
Time-based decay utilities for threat scoring.
"""
import math
from datetime import datetime, timezone


def time_decay_penalty(
    last_seen: datetime,
    decay_days: int = 30,
    now: datetime | None = None,
) -> float:
    """
    Calculate a decay multiplier between 0.0 and 1.0.

    - If the IOC was seen within `decay_days`, returns 1.0 (no penalty).
    - After `decay_days`, applies an exponential decay so the score
      gradually drops toward 0 over time.

    Formula (after grace period):
        multiplier = e^(-0.05 * days_overdue)

    This gives roughly:
        30 days overdue → 0.22
        60 days overdue → 0.05
        90 days overdue → 0.01

    Args:
        last_seen: When the IOC was last reported by any feed.
        decay_days: Grace period before decay kicks in.
        now: Override for current time (useful in tests).

    Returns:
        Float between 0.0 and 1.0.
    """
    if now is None:
        now = datetime.now(timezone.utc)

    # Ensure timezone awareness
    if last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=timezone.utc)

    elapsed = (now - last_seen).total_seconds() / 86400  # days

    if elapsed <= decay_days:
        return 1.0

    days_overdue = elapsed - decay_days
    return max(math.exp(-0.05 * days_overdue), 0.01)  # floor at 1%
