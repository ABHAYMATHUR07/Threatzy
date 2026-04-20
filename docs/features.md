# Threatzy — Features

## Core Features

### 1. Real-Time DNS Threat Blocking
- Intercepts DNS queries at the OS level using Android's `VpnService` API.
- Blocks malicious domains instantly by returning a sinkhole response (`0.0.0.0`).
- Also checks resolved IPs in DNS responses — catches threats even when the domain itself isn't in the database.

### 2. Multi-Source OSINT Threat Intelligence
The backend aggregates threat data from **5 independent OSINT sources**:

| Feed            | Type              | Data Provided                        |
|-----------------|-------------------|--------------------------------------|
| Spamhaus DROP   | CIDR blocklist    | Known botnet and spam network ranges |
| Spamhaus EDROP  | CIDR blocklist    | Extended DROP list                   |
| URLhaus         | Malware URLs      | Active malware distribution URLs     |
| ThreatFox       | IOCs (IP/Domain)  | Community-sourced C2/malware IOCs    |
| Feodo Tracker   | C2 server IPs     | Known botnet C2 infrastructure       |

### 3. Intelligent Threat Scoring (0–100)
Every IOC is scored using a multi-factor algorithm:
- **Multi-source confidence**: More feeds reporting = higher confidence.
- **Severity classification**: C2 (30pts) > malware (20pts) > phishing (15pts) > spam (10pts).
- **Time decay**: Old, unseen threats gradually lose relevance.

### 4. Ultra-Fast On-Device Lookups
- **Bloom Filter**: O(1) probabilistic check — instantly rejects 99.99% of clean traffic.
- **Radix Tree**: Exact verification for IP, CIDR range, and domain matching.
- Combined latency: sub-millisecond per lookup.

### 5. Cryptographic Delta Sync
- The backend generates **incremental updates** (only IOCs that changed since last sync).
- Delta files are **gzip-compressed** (saves mobile data).
- Both delta files are **RSA-2048 signed** (SHA-256 + PKCS#1 v1.5) — prevents tampering.
- Sync runs every 6 hours via **WorkManager** (battery-friendly).

### 6. Privacy-First Design
- **DNS-only interception** — only reads DNS queries (domain names), never inspects HTTP/HTTPS payload data.
- **No traffic logging to external servers** — all threat matching happens on-device.
- **No user data collected** — the app doesn't require login or send analytics.

### 7. TCP RST Forging
When a TCP connection to a malicious server is blocked, the app forges a TCP RST (Reset) packet:
- Tells the local app (e.g., Chrome) that the connection was rejected.
- Prevents endless retry loops that drain battery.
- Supports both IPv4 and IPv6.

### 8. Comprehensive Packet Parsing
Full-stack packet parser supporting:
- **IPv4 and IPv6** header parsing (with extension header chaining for v6).
- **TCP and UDP** transport layer parsing.
- **DNS QNAME** extraction (with pointer compression support).
- **TLS SNI** extraction (reveals hostname from HTTPS connections without decryption).

### 9. Real-Time Dashboard
- Live counters: DNS queries scanned, blocked, and forwarded.
- VPN status toggle (start/stop).
- IOC database size and last sync timestamp.

### 10. DNS Event Logs
- Scrollable list of recent DNS events (up to 500).
- Shows: domain name, resolved IPs, blocked/allowed status, match type, timestamp.
- Useful for debugging and monitoring.

### 11. Configurable Settings
- Backend URL (supports local and remote servers).
- Sync interval (adjustable hours).
- Manual sync trigger.

### 12. Offline Protection
- Threat database is cached locally in Room (SQLite).
- Bloom Filter and Radix Tree are loaded into RAM on startup.
- Blocking works even without internet — no backend calls needed for real-time decisions.

### 13. CIDR Range Support
- The backend merges overlapping CIDR blocks using `netaddr.cidr_merge()`.
- The Radix Tree natively supports CIDR prefix matching — a single `/8` entry efficiently blocks millions of IPs.

### 14. Background Scheduling
- **Backend**: APScheduler runs the ingestion pipeline every N hours (configurable).
- **Android**: WorkManager handles periodic sync with exponential backoff on failures.
- Both support constraints (network connectivity required for mobile sync).

---

## Feature Summary Table

| Feature                        | Backend | Android |
|--------------------------------|---------|---------|
| OSINT feed ingestion           | ✅      |         |
| Threat score calculation       | ✅      |         |
| Delta generation + signing     | ✅      |         |
| REST API                       | ✅      |         |
| Periodic background sync       | ✅      | ✅      |
| DNS interception               |         | ✅      |
| Bloom Filter lookups           |         | ✅      |
| Radix Tree matching            |         | ✅      |
| TCP RST forging                |         | ✅      |
| TLS SNI extraction             |         | ✅      |
| Signature verification         |         | ✅      |
| Real-time dashboard            |         | ✅      |
| DNS event logs                 |         | ✅      |
| Offline protection             |         | ✅      |
| Hilt dependency injection      |         | ✅      |
| Room database                  |         | ✅      |
| Jetpack Compose UI             |         | ✅      |
