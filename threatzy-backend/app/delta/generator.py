"""
Delta Generator — Produces signed incremental IOC updates.

Compares the current active IOC set against the previous snapshot
to generate two JSONL.gz files:
  - delta_add.jsonl.gz    → new or updated IOCs
  - delta_remove.jsonl.gz → deactivated IOCs

Each file is then signed with the RSA private key.

For full snapshots (first-time sync), all IOCs are written to a single
delta_add.jsonl.gz file. The Android client streams the file line-by-line
via DeltaApplier, so memory usage stays low regardless of file size.

Time-bucketed deltas are also generated so clients can request only the
IOCs added/removed within a specific time window (6h, 12h, 24h, 72h)
based on when they last synced.
"""
import gzip
import hashlib
import json
import logging
import os
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

from app.extensions import db
from app.models.ioc import IOC
from app.delta.signer import sign_file, ensure_keys_exist

logger = logging.getLogger(__name__)

# File where we store the hash of the previous snapshot
_SNAPSHOT_HASH_FILE = "last_snapshot.sha256"

# File where we store the latest generation result for the API to serve
_DELTA_STATUS_FILE = "delta_status.json"



# Time buckets (in hours) for incremental feed distribution
TIME_BUCKETS = [6, 12, 24, 72]

# Lock to prevent concurrent delta generation
_generation_lock = threading.Lock()


def _save_delta_status(result: dict, data_dir: str) -> None:
    """Persist the delta generation result so the API can serve it."""
    path = os.path.join(data_dir, _DELTA_STATUS_FILE)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    logger.info("Delta status saved to %s", path)


def load_delta_status(data_dir: str) -> dict | None:
    """Load the last delta generation result (used by the API route)."""
    path = os.path.join(data_dir, _DELTA_STATUS_FILE)
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as exc:
        logger.warning("Could not load delta status: %s", exc)
        return None


# ═══════════════════════════════════════════════════════════
# Snapshot Helpers
# ═══════════════════════════════════════════════════════════

def _compute_snapshot_hash(iocs: list[dict]) -> str:
    """
    Deterministic SHA-256 hash of the current IOC set.
    Used to detect changes between runs.
    """
    # Sort by value for determinism
    sorted_iocs = sorted(iocs, key=lambda x: x["value"])
    raw = json.dumps(sorted_iocs, sort_keys=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _load_previous_snapshot(data_dir: str) -> dict[str, dict]:
    """
    Load the previous IOC snapshot from the last delta_add file.
    Returns a dict keyed by IOC value.
    """
    snapshot_path = os.path.join(data_dir, "snapshot.jsonl.gz")
    if not os.path.exists(snapshot_path):
        return {}

    previous = {}
    try:
        with gzip.open(snapshot_path, "rt", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    entry = json.loads(line)
                    previous[entry["value"]] = entry
    except Exception as exc:
        logger.warning("Could not load previous snapshot: %s", exc)
        return {}

    return previous


def _save_current_snapshot(iocs: list[dict], data_dir: str) -> None:
    """Save the current IOC set as the new snapshot for next comparison."""
    snapshot_path = os.path.join(data_dir, "snapshot.jsonl.gz")
    with gzip.open(snapshot_path, "wt", encoding="utf-8") as f:
        for ioc in sorted(iocs, key=lambda x: x["value"]):
            f.write(json.dumps(ioc, sort_keys=True) + "\n")


def _save_snapshot_hash(hash_value: str, data_dir: str) -> None:
    """Persist the snapshot hash for quick change detection."""
    path = os.path.join(data_dir, _SNAPSHOT_HASH_FILE)
    with open(path, "w", encoding="utf-8") as f:
        f.write(hash_value)


def _load_snapshot_hash(data_dir: str) -> str | None:
    """Load the previous snapshot hash."""
    path = os.path.join(data_dir, _SNAPSHOT_HASH_FILE)
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        return f.read().strip()


# ═══════════════════════════════════════════════════════════
# JSONL.gz Writing
# ═══════════════════════════════════════════════════════════

def _write_jsonl_gz(records: list[dict], path: str) -> int:
    """
    Write a list of dicts as gzipped JSONL.
    Returns the number of records written.
    """
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with gzip.open(path, "wt", encoding="utf-8") as f:
        for record in records:
            f.write(json.dumps(record, sort_keys=True) + "\n")
    return len(records)


# ═══════════════════════════════════════════════════════════
# Delta Generation Pipeline
# ═══════════════════════════════════════════════════════════

def generate_deltas(
    data_dir: str,
    keys_dir: str,
    sig_dir: str,
) -> dict[str, Any]:
    """
    Full delta generation pipeline:
      1. Query all active IOCs from the DB.
      2. Compare against previous snapshot.
      3. Produce delta_add.jsonl.gz and delta_remove.jsonl.gz.
      4. Sign both files.
      5. Save the new snapshot.

    Args:
        data_dir: Directory for output files.
        keys_dir: Directory containing RSA keys.
        sig_dir: Directory for .sig signature files.

    Returns:
        Summary dict with counts and file paths.
    """
    print("\n" + "═" * 60)
    print("  🔄 INCREMENTAL DELTA GENERATION STARTED")
    print("═" * 60)
    logger.info("═══ Starting delta generation ═══")

    with _generation_lock:
        return _generate_deltas_locked(data_dir, keys_dir, sig_dir)


def _generate_deltas_locked(
    data_dir: str,
    keys_dir: str,
    sig_dir: str,
) -> dict[str, Any]:
    """Internal: runs under _generation_lock."""
    # ── Ensure RSA keys exist ─────────────────────────────
    print("  [Step 0] Ensuring RSA keys exist...")
    ensure_keys_exist(keys_dir)
    private_key_path = os.path.join(keys_dir, "private_key.pem")
    print(f"           Private key: {private_key_path}")

    # ── Ensure output dirs exist ──────────────────────────
    os.makedirs(data_dir, exist_ok=True)
    os.makedirs(sig_dir, exist_ok=True)

    # ── Step 1: Get current active IOCs ───────────────────
    print("  [Step 1] Querying all active IOCs from database...")
    current_iocs_raw = IOC.query.filter_by(active=True).all()
    current = {ioc.value: ioc.to_dict() for ioc in current_iocs_raw}
    current_list = list(current.values())
    print(f"           Found {len(current)} active IOCs in database")
    logger.info("Current active IOCs: %d", len(current))

    # ── Step 2: Load previous snapshot ────────────────────
    print("  [Step 2] Loading previous snapshot for comparison...")
    previous = _load_previous_snapshot(data_dir)
    print(f"           Previous snapshot contains {len(previous)} IOCs")
    logger.info("Previous snapshot IOCs: %d", len(previous))

    # ── Quick check: has anything changed? ────────────────
    print("  [Step 3] Computing snapshot hash to detect changes...")
    current_hash = _compute_snapshot_hash(current_list)
    previous_hash = _load_snapshot_hash(data_dir)

    if current_hash == previous_hash:
        print("           ✅ No changes detected — skipping delta generation.")
        logger.info("No changes detected — skipping delta generation.")
        return {
            "status": "no_changes",
            "added": 0,
            "removed": 0,
        }

    print(f"           Hash changed: {previous_hash[:12] if previous_hash else 'None'}... → {current_hash[:12]}...")

    # ── Step 3: Compute diffs ─────────────────────────────
    print("  [Step 4] Computing diffs (adds + removes)...")
    adds = []
    removes = []

    # New or updated IOCs
    for value, ioc_dict in current.items():
        if value not in previous:
            adds.append(ioc_dict)
        elif ioc_dict != previous[value]:
            # Value exists but data changed (score, severity, sources, etc.)
            adds.append(ioc_dict)

    # Removed IOCs (were in previous, not in current)
    for value, ioc_dict in previous.items():
        if value not in current:
            removes.append(ioc_dict)

    print(f"           +{len(adds)} new/updated IOCs to ADD")
    print(f"           -{len(removes)} deactivated IOCs to REMOVE")
    logger.info("Delta: +%d adds, -%d removes", len(adds), len(removes))

    # ── Step 4: Write JSONL.gz files ──────────────────────
    add_path = os.path.join(data_dir, "delta_add.jsonl.gz")
    remove_path = os.path.join(data_dir, "delta_remove.jsonl.gz")

    print(f"  [Step 5] Writing delta files...")
    print(f"           delta_add   → {add_path}")
    add_count = _write_jsonl_gz(adds, add_path)
    print(f"           delta_remove → {remove_path}")
    remove_count = _write_jsonl_gz(removes, remove_path)

    # ── Step 5: Sign both files ───────────────────────────
    print("  [Step 6] Signing delta files with RSA private key...")
    add_sig_path = sign_file(add_path, private_key_path, sig_dir)
    remove_sig_path = sign_file(remove_path, private_key_path, sig_dir)
    print(f"           delta_add.sig   → {add_sig_path}")
    print(f"           delta_remove.sig → {remove_sig_path}")

    # Get file sizes for Content-Length validation
    add_size = os.path.getsize(add_path) if os.path.exists(add_path) else 0
    remove_size = os.path.getsize(remove_path) if os.path.exists(remove_path) else 0
    print(f"           File sizes: add={add_size} bytes, remove={remove_size} bytes")

    # ── Step 6: Save new snapshot ─────────────────────────
    print("  [Step 7] Saving new snapshot for next comparison...")
    _save_current_snapshot(current_list, data_dir)
    _save_snapshot_hash(current_hash, data_dir)

    timestamp = datetime.now(timezone.utc).isoformat()

    result = {
        "status": "generated",
        "timestamp": timestamp,
        "added": add_count,
        "removed": remove_count,
        "files": {
            "delta_add": add_path,
            "delta_remove": remove_path,
            "delta_add_sig": add_sig_path,
            "delta_remove_sig": remove_sig_path,
        },
        "file_sizes": {
            "delta_add": add_size,
            "delta_remove": remove_size,
        },
    }

    print(f"  ✅ Incremental delta generation complete: +{add_count} adds, -{remove_count} removes")
    print("═" * 60 + "\n")
    logger.info("Delta generation complete: %s", result)
    _save_delta_status(result, data_dir)
    return result


# ═══════════════════════════════════════════════════════════
# Full Snapshot Generation — Single File
# ═══════════════════════════════════════════════════════════

def generate_full_snapshot(
    data_dir: str,
    keys_dir: str,
    sig_dir: str,
) -> dict[str, Any]:
    """
    Generate a FULL snapshot containing ALL active IOCs as a single
    signed delta_add.jsonl.gz file.

    The Android client streams this file line-by-line via DeltaApplier,
    so memory usage stays low regardless of file size. No chunking needed.
    """
    print("\n" + "═" * 60)
    print("  📦 FULL SNAPSHOT GENERATION STARTED")
    print("═" * 60)
    logger.info("═══ Starting FULL snapshot generation ═══")

    with _generation_lock:
        return _generate_full_snapshot_locked(data_dir, keys_dir, sig_dir)


def _generate_full_snapshot_locked(
    data_dir: str,
    keys_dir: str,
    sig_dir: str,
) -> dict[str, Any]:
    """Internal: runs under _generation_lock."""
    # ── Ensure RSA keys exist ─────────────────────────────
    print("  [Step 0] Ensuring RSA keys exist...")
    ensure_keys_exist(keys_dir)
    private_key_path = os.path.join(keys_dir, "private_key.pem")

    # ── Ensure output dirs exist ──────────────────────────
    os.makedirs(data_dir, exist_ok=True)
    os.makedirs(sig_dir, exist_ok=True)

    # ── Get ALL active IOCs ───────────────────────────────
    print("  [Step 1] Querying ALL active IOCs for full snapshot...")
    current_iocs_raw = IOC.query.filter_by(active=True).all()
    current_list = [ioc.to_dict() for ioc in current_iocs_raw]

    total_iocs = len(current_list)
    print(f"           Found {total_iocs} active IOCs")
    logger.info("Full snapshot: %d active IOCs", total_iocs)

    # ── Write single delta_add file + empty delta_remove ──
    add_path = os.path.join(data_dir, "delta_add.jsonl.gz")
    remove_path = os.path.join(data_dir, "delta_remove.jsonl.gz")

    print(f"  [Step 2] Writing full snapshot files...")
    print(f"           delta_add (all IOCs)   → {add_path}")
    add_count = _write_jsonl_gz(current_list, add_path)
    print(f"           delta_remove (empty)   → {remove_path}")
    remove_count = _write_jsonl_gz([], remove_path)

    print("  [Step 3] Signing snapshot files with RSA private key...")
    add_sig_path = sign_file(add_path, private_key_path, sig_dir)
    remove_sig_path = sign_file(remove_path, private_key_path, sig_dir)

    # Get file sizes for Content-Length validation
    add_size = os.path.getsize(add_path) if os.path.exists(add_path) else 0
    remove_size = os.path.getsize(remove_path) if os.path.exists(remove_path) else 0
    print(f"           File sizes: add={add_size} bytes, remove={remove_size} bytes")

    timestamp = datetime.now(timezone.utc).isoformat()

    result = {
        "status": "generated",
        "timestamp": timestamp,
        "added": add_count,
        "removed": remove_count,
        "files": {
            "delta_add": add_path,
            "delta_remove": remove_path,
            "delta_add_sig": add_sig_path,
            "delta_remove_sig": remove_sig_path,
        },
        "file_sizes": {
            "delta_add": add_size,
            "delta_remove": remove_size,
        },
    }

    # Also save the new snapshot for incremental delta comparison
    print("  [Step 4] Saving snapshot for future incremental comparison...")
    _save_current_snapshot(current_list, data_dir)
    current_hash = _compute_snapshot_hash(current_list)
    _save_snapshot_hash(current_hash, data_dir)

    print(f"  ✅ Full snapshot complete: {total_iocs} IOCs, delta_add={add_size} bytes")
    print("═" * 60 + "\n")
    logger.info(
        "Full snapshot generation complete: %d IOCs, delta_add=%d bytes",
        total_iocs, add_size,
    )
    _save_delta_status(result, data_dir)
    return result


# ═══════════════════════════════════════════════════════════
# Time-Bucketed Delta Generation
# ═══════════════════════════════════════════════════════════

def determine_time_bucket(since_iso: str | None) -> int | None:
    """
    Given a client's `since` ISO timestamp, determine which
    pre-generated time bucket to serve.

    Returns:
        Hours bucket (6, 12, 24, 72) or None for full feed.
    """
    if not since_iso:
        return None

    try:
        since_dt = datetime.fromisoformat(since_iso.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        logger.warning("Invalid since timestamp: %s", since_iso)
        return None

    now = datetime.now(timezone.utc)
    hours_ago = (now - since_dt).total_seconds() / 3600

    for bucket in TIME_BUCKETS:
        if hours_ago <= bucket:
            return bucket

    # Client is more than 72 hours stale → needs the full feed
    return None


def generate_time_bucketed_deltas(
    data_dir: str,
    keys_dir: str,
    sig_dir: str,
) -> dict[str, Any]:
    """
    Generate time-windowed delta files for each bucket (6h, 12h, 24h, 72h).

    Each bucket contains IOCs that were added/updated within that time window.
    Files are stored under data/time_buckets/<hours>h/delta_add.jsonl.gz.

    Called during each ingestion cycle alongside the standard delta generation.
    """
    print("\n" + "═" * 60)
    print("  ⏱️  TIME-BUCKETED DELTA GENERATION (6h, 12h, 24h, 72h)")
    print("═" * 60)
    logger.info("═══ Generating time-bucketed deltas ═══")

    with _generation_lock:
        return _generate_time_buckets_locked(data_dir, keys_dir, sig_dir)


def _generate_time_buckets_locked(
    data_dir: str,
    keys_dir: str,
    sig_dir: str,
) -> dict[str, Any]:
    """Internal: generates time-windowed deltas under lock."""
    ensure_keys_exist(keys_dir)
    private_key_path = os.path.join(keys_dir, "private_key.pem")

    now = datetime.now(timezone.utc)
    bucket_results = {}

    for hours in TIME_BUCKETS:
        cutoff = now - timedelta(hours=hours)
        bucket_dir = os.path.join(data_dir, "time_buckets", f"{hours}h")
        bucket_sig_dir = os.path.join(sig_dir, "time_buckets", f"{hours}h")
        os.makedirs(bucket_dir, exist_ok=True)
        os.makedirs(bucket_sig_dir, exist_ok=True)

        print(f"  [{hours}h bucket] Querying IOCs from last {hours} hours...")

        # Query IOCs added or updated within this time window
        recent_iocs = IOC.query.filter(
            IOC.active == True,  # noqa: E712
            IOC.last_seen >= cutoff,
        ).all()

        # Query IOCs deactivated within this time window
        removed_iocs = IOC.query.filter(
            IOC.active == False,  # noqa: E712
            IOC.last_seen >= cutoff,
        ).all()

        adds = [ioc.to_dict() for ioc in recent_iocs]
        removes = [ioc.to_dict() for ioc in removed_iocs]

        add_path = os.path.join(bucket_dir, "delta_add.jsonl.gz")
        remove_path = os.path.join(bucket_dir, "delta_remove.jsonl.gz")

        add_count = _write_jsonl_gz(adds, add_path)
        remove_count = _write_jsonl_gz(removes, remove_path)

        add_sig_path = sign_file(add_path, private_key_path, bucket_sig_dir)
        remove_sig_path = sign_file(remove_path, private_key_path, bucket_sig_dir)

        bucket_results[hours] = {
            "hours": hours,
            "added": add_count,
            "removed": remove_count,
            "files": {
                "delta_add": add_path,
                "delta_remove": remove_path,
                "delta_add_sig": add_sig_path,
                "delta_remove_sig": remove_sig_path,
            },
        }

        print(f"           +{add_count} adds, -{remove_count} removes → {bucket_dir}")
        logger.info(
            "Bucket %dh: +%d adds, -%d removes",
            hours, add_count, remove_count,
        )

    # Save bucket metadata alongside the main delta status
    bucket_status_path = os.path.join(data_dir, "time_bucket_status.json")
    bucket_status = {
        "generated_at": now.isoformat(),
        "buckets": bucket_results,
    }
    with open(bucket_status_path, "w", encoding="utf-8") as f:
        json.dump(bucket_status, f, indent=2, default=str)

    print(f"  ✅ Time-bucketed deltas complete for: {list(bucket_results.keys())}")
    print("═" * 60 + "\n")
    logger.info("Time-bucketed deltas generated for %s", list(bucket_results.keys()))
    return bucket_status


def load_time_bucket_status(data_dir: str) -> dict | None:
    """Load the time-bucketed delta status."""
    path = os.path.join(data_dir, "time_bucket_status.json")
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as exc:
        logger.warning("Could not load time bucket status: %s", exc)
        return None
