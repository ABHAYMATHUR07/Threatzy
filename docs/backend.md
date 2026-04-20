# Backend Documentation

## Overview

The Threatzy backend is a **Python Flask** application that acts as the intelligence centre. It periodically fetches threat data from multiple OSINT sources, normalises and deduplicates IOCs, scores them, a` nd serves signed incremental updates to the Android client.

---

## Directory Structure

```
threatzy-backend/
├── run.py                  # Entry point — starts Flask dev server
├── config.py               # Configuration (DB, feeds, scoring weights, keys)
├── requirements.txt        # Python dependencies
├── .env / .env.example     # Environment variables
├── keys/                   # RSA-2048 keypair (auto-generated)
├── data/                   # SQLite DB, delta files, snapshots, signatures
├── tests/                  # Unit tests
└── app/
    ├── __init__.py          # Flask app factory + scheduler setup
    ├── extensions.py        # Flask-SQLAlchemy instance
    ├── api/
    │   ├── routes.py        # REST API endpoints (blueprint)
    │   └── schemas.py       # Response serialisation helpers
    ├── models/
    │   └── ioc.py           # IOC database model (SQLAlchemy)
    ├── ingestion/
    │   ├── base_feed.py     # Abstract base class for feed parsers
    │   ├── aggregator.py    # Orchestrates all parsers + dedup + upsert
    │   ├── spamhaus.py      # Spamhaus DROP/EDROP parser
    │   ├── urlhaus.py       # URLhaus CSV parser
    │   ├── threatfox.py     # ThreatFox JSON API parser
    │   └── feodo_tracker.py # Feodo Tracker IP blocklist parser
    ├── scoring/
    │   └── engine.py        # Threat score calculation (0–100)
    ├── delta/
    │   ├── generator.py     # Delta diff + JSONL.gz writer
    │   └── signer.py        # RSA-2048 signing & verification
    └── utils/
        ├── cidr_utils.py    # CIDR merging (netaddr)
        └── time_utils.py    # Exponential time decay function
```

---

## File-by-File Explanation

### `run.py`
Entry point. Reads `FLASK_ENV` from environment (default `development`), calls the app factory, and starts the server on `0.0.0.0:5000`.

### `config.py`
Central configuration class hierarchy:
- **`Config`** (base): Database URI, Redis URL, RSA key paths, OSINT feed URLs, scoring weights, ingestion interval.
- **`DevelopmentConfig`**: `DEBUG=True`.
- **`ProductionConfig`**: `DEBUG=False`.
- Five OSINT feed URLs are preconfigured: Spamhaus DROP/DROPv6/EDROP, URLhaus, ThreatFox, Feodo Tracker, Malware Bazaar.
- Scoring weights: `multi_source_weight=20`, `multi_source_cap=60`, severity bonuses (C2=30, malware=20, phishing=15, spam=10, unknown=5), `time_decay_days=30`.

### `app/__init__.py` — Application Factory
- Creates the Flask app, loads config, initialises SQLAlchemy.
- Creates database tables on startup.
- Registers the API blueprint (`/api/v1`).
- Optionally sets up APScheduler for background ingestion every N hours.
- The scheduler runs `run_aggregation()` then `generate_deltas()` in sequence.

### `app/extensions.py`
Single-line module that creates the shared `SQLAlchemy()` instance to avoid circular imports.

### `app/models/ioc.py` — IOC Model
SQLAlchemy model stored in the `iocs` table:

| Column        | Type      | Description                                  |
|---------------|-----------|----------------------------------------------|
| `id`          | Integer   | Auto-increment primary key                   |
| `ioc_type`    | String    | `ip`, `domain`, or `cidr`                    |
| `value`       | String    | The IOC value (unique, indexed)              |
| `sources`     | JSON      | List of feed names that reported this IOC    |
| `source_count`| Integer   | Number of distinct sources                   |
| `severity`    | String    | `c2`, `malware_distribution`, `phishing`, `spam`, `unknown` |
| `threat_score`| Float     | Computed score 0–100                         |
| `first_seen`  | DateTime  | When first ingested                          |
| `last_seen`   | DateTime  | When last updated                            |
| `active`      | Boolean   | False when removed in a delta cycle          |

### `app/api/routes.py` — API Endpoints

| Method | Endpoint                         | Description                                |
|--------|----------------------------------|--------------------------------------------|
| GET    | `/api/v1/keys/public`            | Returns the RSA public key in PEM format   |
| GET    | `/api/v1/feeds/latest`           | Returns delta metadata + download URLs + base64 signatures |
| GET    | `/api/v1/feeds/download/<file>`  | Serves `delta_add.jsonl.gz` or `delta_remove.jsonl.gz` |
| GET    | `/api/v1/health`                 | Health check (`{"status":"ok"}`)           |

### `app/api/schemas.py`
Helper functions that build the JSON response dictionaries:
- `public_key_response()` — formats the PEM key
- `feed_latest_response()` — builds the full delta metadata object with base64-encoded signatures

### `app/ingestion/base_feed.py` — Abstract Feed Parser
Abstract base class that all feed parsers extend:
- `feed_name` (property) — unique feed identifier.
- `fetch()` — HTTP GET with retries (overridden by ThreatFox for POST).
- `parse(raw_data)` — implemented by each subclass; returns normalised IOC dicts.
- `run()` — calls `fetch()` then `parse()`.

### `app/ingestion/aggregator.py` — Feed Aggregation Pipeline
Orchestrates the full ingestion pipeline:
1. **Build parsers** from configured feed URLs.
2. **Run all parsers** and collect raw IOCs.
3. **Deduplicate** by value — merge source lists, keep highest severity.
4. **Merge CIDR blocks** — use `netaddr.cidr_merge()` to collapse overlapping ranges.
5. **Upsert to DB** — insert new IOCs or update existing ones with re-calculated scores.

### `app/ingestion/spamhaus.py`
Parses Spamhaus DROP/EDROP/DROPv6 plain-text feeds. Extracts IPv4 and IPv6 CIDR blocks using a regex (`1.10.16.0/20 ; SBL123456`).

### `app/ingestion/urlhaus.py`
Parses the URLhaus CSV feed. Extracts the `url` column, uses `urlparse` to get the host, and classifies it as either `ip` or `domain`.

### `app/ingestion/threatfox.py`
Uses ThreatFox's POST-based JSON API. Fetches IOCs from the last 7 days and filters for `ip:port` (extracts just the IP) and `domain` types.

### `app/ingestion/feodo_tracker.py`
Parses the Feodo Tracker recommended IP blocklist (plain text, one IP per line). These are C2 server IPs.

### `app/scoring/engine.py` — Threat Score Engine
See [Threat Score Engine Documentation](threat_score_engine.md) for full details.

### `app/delta/generator.py` — Delta Generation
See the delta pipeline section below.

### `app/delta/signer.py` — RSA Signing
- Generates RSA-2048 keypairs on first run.
- Signs files with SHA-256 + PKCS#1 v1.5.
- Provides verification function (used in tests).
- Exports public key PEM for the API.

### `app/utils/cidr_utils.py`
- `merge_cidr_blocks()` — Merges overlapping CIDR blocks using `netaddr.cidr_merge`.
- `is_ip_in_cidrs()` — Checks if a single IP falls within any CIDR range.
- `normalize_cidr()` — Normalises a CIDR to network address form.

### `app/utils/time_utils.py`
- `time_decay_penalty()` — Returns a multiplier between 0.0 and 1.0.
  - If IOC was seen within `decay_days` (default 30): returns 1.0 (no penalty).
  - After that: exponential decay `e^(-0.05 × days_overdue)`.
  - Floor at 1% to never fully zero out.

---

## Delta Generation Pipeline

```
1. Query all active IOCs from DB
2. Load previous snapshot (snapshot.jsonl.gz)
3. Quick-check: compute SHA-256 hash → skip if unchanged
4. Compute diff:
   • delta_add  = new IOCs + IOCs whose data changed
   • delta_remove = IOCs in previous but not in current
5. Write delta_add.jsonl.gz and delta_remove.jsonl.gz
6. Sign both files with RSA private key → .sig files
7. Save new snapshot + hash
```

---

## How to Run

```bash
cd threatzy-backend
pip install -r requirements.txt
python run.py
# Server starts on http://0.0.0.0:5000
```

Environment variables (`.env`):
- `FLASK_ENV` — `development` or `production`
- `DATABASE_URL` — SQLAlchemy URI (default: SQLite)
- `SECRET_KEY` — Flask secret key
- `PORT` — server port (default: 5000)
