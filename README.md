# Mobile Threat Defender (MTD)

Zero-trust, privacy-first Android firewall with a Python/Flask OSINT backend.
**Zero user traffic ever leaves the device for inspection.**

---

## Repository Structure

```
mobile-threat-defender/
├── backend/                   ← Python/Flask server
│   ├── app.py                 ← Flask entry point + APScheduler
│   ├── config.py              ← All configuration (URLs, paths, intervals)
│   ├── models.py              ← SQLAlchemy models (IOC, FeedRun)
│   ├── ingestion.py           ← OSINT feed parsers (Spamhaus, URLhaus, ThreatFox, Feodo)
│   ├── threat_scoring.py      ← Threat score engine (confidence + severity + recency decay)
│   ├── delta_generator.py     ← Delta computation + JSONL.gz writer
│   ├── crypto_utils.py        ← RSA-2048 keypair + PKCS#1v15 signing/verification
│   └── requirements.txt
│
└── android/
    └── app/
        ├── build.gradle                           ← Dependencies + BACKEND_BASE_URL
        └── src/main/
            ├── AndroidManifest.xml
            ├── kotlin/com/mtd/
            │   ├── MtdApplication.kt              ← App class (Timber init)
            │   ├── BootReceiver.kt                ← Reschedule WorkManager on boot
            │   ├── PacketParser.kt                ← IPv4/IPv6 + TCP/UDP + DNS + TLS SNI
            │   ├── ThreatMatcher.kt               ← Bloom Filter + Radix Trie + Domain Trie
            │   ├── TcpRstForger.kt                ← TCP RST packet synthesis
            │   ├── MtdVpnService.kt               ← VpnService + packet interception loop
            │   ├── FeedUpdater.kt                 ← WorkManager: download + verify + apply
            │   └── ui/MainActivity.kt             ← Control panel + live stats
            └── res/layout/activity_main.xml
```

---

## Backend Setup (Local Machine)

### Prerequisites
- Python 3.10+
- (Optional) Redis — if not running, the Flask app still works using SQLite + file storage

### 1. Install dependencies
```bash
cd backend
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Run
```bash

```

The server starts on `http://0.0.0.0:5000`.

On first launch it will:
- Create `mtd.db` (SQLite)
- Generate RSA-2048 keypair in `keys/private.pem` + `keys/public.pem`
- Immediately run the first ingestion cycle (fetches live OSINT feeds)
- Schedule subsequent runs every 6 hours

### 3. Verify
```bash
curl http://localhost:5000/api/v1/stats
curl http://localhost:5000/api/v1/keys/public
curl "http://localhost:5000/api/v1/feeds/latest"
```

---

## Android Setup (Android Studio)

### Prerequisites
- Android Studio Hedgehog or newer
- Android device or emulator running API 26+ (Android 8.0)
- Backend running on your local machine

### 1. Import the project
Open Android Studio → **Open** → select the `android/` folder.

### 2. Set the backend URL
Edit `app/build.gradle`:
```groovy
buildConfigField "String", "BACKEND_BASE_URL", "\"http://<YOUR_LAN_IP>:5000\""
```
- For the **Android emulator** use `10.0.2.2` (maps to your localhost).
- For a **physical device** on the same Wi-Fi, use your machine's LAN IP (e.g. `192.168.1.10`).

### 3. Add placeholder drawables
Android Studio will flag missing drawables. Create two simple vector assets:
- `res/drawable/ic_shield.xml` — shield icon (use Material icon `security`)
- `res/drawable/ic_stop.xml`  — stop icon (use Material icon `stop`)

Quick workaround: right-click `res` → **New → Vector Asset** → select icons.

### 4. Add string resource
In `res/values/strings.xml`:
```xml
<resources>
    <string name="app_name">Mobile Threat Defender</string>
</resources>
```

### 5. Add a Material3 theme
In `res/values/themes.xml`:
```xml
<resources>
    <style name="Theme.MTD" parent="Theme.Material3.DayNight.NoActionBar" />
</resources>
```

### 6. Build and run
Click **Run** (▶). On first launch:
- Grant VPN permission when prompted
- Tap **Start Protection** → the TUN interface will capture all device traffic
- WorkManager runs a feed sync immediately, then every 6 hours
- Live stats update every second on the main screen

---

## API Reference

| Endpoint | Method | Description |
|---|---|---|
| `/api/v1/keys/public` | GET | RSA-2048 public key (PEM) for signature verification |
| `/api/v1/feeds/latest?since=<ISO-ts>` | GET | Latest delta metadata + download URLs + signatures |
| `/api/v1/deltas/<filename>` | GET | Download a signed `delta_add_*.jsonl.gz` or `delta_remove_*.jsonl.gz` |
| `/api/v1/stats` | GET | Active IOC counts by type + last run summary |

---

## Architecture Notes

### Backend flow
```
APScheduler (every 6h)
  → ingestion.py: fetch Spamhaus + URLhaus + ThreatFox + Feodo
  → CIDR merge + deduplication
  → threat_scoring.py: confidence × severity × recency decay → score [0-100]
  → delta_generator.py: diff vs DB → delta_add + delta_remove JSONL.gz
  → crypto_utils.py: SHA-256 → RSA-PKCS1v15 sign → hex signature
  → FeedRun recorded in SQLite
  → Files served via Flask
```

### Android flow
```
VpnService (TUN 0.0.0.0/0)
  → read raw IP packets from TUN FileInputStream
  → PacketParser: IPv4/IPv6 header → TCP/UDP → DNS QNAME / TLS SNI
  → ThreatMatcher:
      Bloom Filter (O(1) fast-path negative)
        → false → forward packet (safe)
        → true  → Radix Trie / Domain Trie (precise confirmation)
                    → match → blackhole + forge TCP RST
                    → no match → forward packet
  
WorkManager (every 6h, on network available)
  → FeedUpdater: GET /feeds/latest → download deltas
  → verifySignature: SHA-256 + NONEwithRSA + RSA public key
  → parse JSONL → ThreatMatcher.applyDelta(add, remove)
```

### Threat scoring formula
```
Score (0–100) =
  Confidence  (0–30)  = min(distinct_feeds / 4, 1.0) × 30
  + Severity  (0–40)  = {high: 1.0, medium: 0.55, low: 0.20} × 40
  + Recency   (0–30)  = max(0, 1 − age_days / 30) × 30
```

---

## Security Properties

| Property | Implementation |
|---|---|
| No traffic leaves device | All inspection is in-process inside VpnService |
| Tamper-proof feed updates | RSA-2048 PKCS#1v15 signature on SHA-256 of each delta |
| Fast negative lookups | Bloom filter (FPR < 0.1%) before expensive trie traversal |
| Battery-efficient blocking | TCP RST forging prevents infinite SYN retries |
| CIDR containment matching | Radix trie with bit-by-bit IP traversal |
| Domain suffix matching | Reverse-label trie (`evil.example.com` matches `example.com`) |

---

## Extending

**Add a new feed:**
1. Write a `parse_<feedname>() → list[RawIOC]` function in `ingestion.py`
2. Call it inside `aggregate_all_feeds()`

**Block by app (package) instead of globally:**
- Use `VpnService.Builder().addAllowedApplication(pkg)` / `addDisallowedApplication(pkg)`

**Persist the trie to disk:**
- Serialize `ThreatMatcher` state to a binary file using `ObjectOutputStream`
- Load on `MtdVpnService.onStartCommand` to skip the first network sync
