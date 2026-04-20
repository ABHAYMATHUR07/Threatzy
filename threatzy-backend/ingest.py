import os
import sys

# Ensure this path is in sys.path
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from app import create_app
from datetime import datetime, timezone
import logging

if __name__ == "__main__":
    app = create_app("development")
    
    with app.app_context():
        from app.ingestion.aggregator import run_aggregation
        from app.delta.generator import (
            generate_deltas,
            generate_full_snapshot,
            generate_time_bucketed_deltas,
        )

        print("\n" + "=" * 60)
        print("  [START] THREATZY INGESTION PIPELINE MANUAL TRIGGER")
        print("  [TIME]  Time: " + datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"))
        print("=" * 60 + "\n")

        print("  --- Step 1/4: Ingesting OSINT feeds ---")
        try:
            # agg_result = run_aggregation()
            print(f"  [OK] Aggregation bypassed for testing\n")
        except Exception as e:
            print(f"  [FAIL] Aggregation failed: {e}\n")

        print("  --- Step 2/4: Generating full snapshot ---")
        full_result = generate_full_snapshot(
            data_dir=app.config["DATA_DIR"],
            keys_dir=app.config["KEYS_DIR"],
            sig_dir=app.config["SIG_DIR"],
        )
        print(f"  [OK] Full snapshot complete.\n")

        print("  --- Step 3/4: Generating incremental deltas ---")
        delta_result = generate_deltas(
            data_dir=app.config["DATA_DIR"],
            keys_dir=app.config["KEYS_DIR"],
            sig_dir=app.config["SIG_DIR"],
        )
        print(f"  [OK] Incremental deltas complete.\n")

        print("  --- Step 4/4: Generating time-bucketed deltas ---")
        bucket_result = generate_time_bucketed_deltas(
            data_dir=app.config["DATA_DIR"],
            keys_dir=app.config["KEYS_DIR"],
            sig_dir=app.config["SIG_DIR"],
        )
        print(f"  [OK] Time buckets complete.\n")

        print("\n" + "=" * 60)
        print("  [OK]   THREATZY INGESTION PIPELINE COMPLETE")
        print("=" * 60 + "\n")
