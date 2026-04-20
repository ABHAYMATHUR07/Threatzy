# Add-On Features — Implementation Details

## ✅ Feature 1: Time-Based Incremental Feed Sync

### Overview
Instead of always sending the full feed, the backend checks when the mobile app last synced and serves only the IOCs added/removed within the appropriate time window.

### Time Buckets
| Bucket | Served When Client Last Synced |
|--------|-------------------------------|
| **6h** | ≤ 6 hours ago |
| **12h** | ≤ 12 hours ago |
| **24h** | ≤ 24 hours ago |
| **72h** | ≤ 72 hours ago |
| **Full** | > 72 hours ago (or first sync) |

### How It Works
1. **Backend** (every 6h ingestion cycle): Generates time-bucketed delta files for each window alongside the standard deltas. Files stored in `data/time_buckets/{6,12,24,72}h/delta_{add,remove}.jsonl.gz`.
2. **Android** sends `?since=<ISO_timestamp>` with its last sync time when calling `/api/v1/feeds/latest`.
3. **Backend** determines the appropriate bucket via `determine_time_bucket()` and returns only the time-windowed delta — significantly reducing bandwidth for clients that sync frequently.

### API Changes
```
GET /api/v1/feeds/latest?since=2026-03-12T12:00:00Z
→ Response includes "feed_window": "6h" and bucket-specific download URLs

GET /api/v1/feeds/download/bucket/6/delta_add.jsonl.gz
→ Serves the 6h time-bucketed delta file
```

### Files Modified
- `threatzy-backend/app/delta/generator.py` — Added `generate_time_bucketed_deltas()`, `determine_time_bucket()`, `load_time_bucket_status()`
- `threatzy-backend/app/__init__.py` — Added Step 4 to scheduler pipeline
- `threatzy-backend/app/api/routes.py` — Updated `/feeds/latest` + added `/feeds/download/bucket/<hours>/<filename>`
- `threatzy-backend/app/api/schemas.py` — Added `time_bucketed_feed_response()`
- `threatzy-android/.../sync/FeedSyncWorker.kt` — Sends `since` ISO timestamp
- `threatzy-android/.../data/remote/ThreatzyApiService.kt` — Updated DTOs for new response format

---

## ✅ Feature 2: IOC Search on Dashboard

### Overview
Users can search any IP, domain, or URL from the dashboard. The backend first checks its local IOC database, then queries real-time OSINT APIs (ThreatFox, URLhaus, Feodo Tracker) for unknown indicators.

### How It Works
1. User types an IP/domain/URL in the search bar on the dashboard.
2. Android first checks the local Room DB for an instant match.
3. If not found locally, calls `GET /api/v1/search?q=<value>`.
4. Backend searches its IOC database, then queries OSINT APIs:
   - **ThreatFox** — C2, malware, botnets
   - **URLhaus** — Malware distribution URLs
   - **Feodo Tracker** — Botnet C2 IPs
5. Returns structured result with threat score, severity, sources, and OSINT matches.

### API
```
GET /api/v1/search?q=192.0.2.1&type=ip

Response:
{
  "query": "192.0.2.1",
  "found": true,
  "source": "local_db",
  "result": {
    "type": "ip",
    "value": "192.0.2.1",
    "threat_score": 85.5,
    "severity": "c2",
    "sources": ["feodo", "threatfox"],
    "active": true
  }
}
```

### Files Modified
- `threatzy-backend/app/api/routes.py` — Added `/api/v1/search` endpoint with OSINT lookup
- `threatzy-backend/app/api/schemas.py` — Added `ioc_search_response()`
- `threatzy-android/.../data/remote/ThreatzyApiService.kt` — Added `searchIoc()` + DTOs
- `threatzy-android/.../ui/dashboard/DashboardViewModel.kt` — Added search state + `searchIoc()`
- `threatzy-android/.../ui/dashboard/DashboardScreen.kt` — Added `SearchBar`, `SearchResultCard`, `SearchErrorCard` composables