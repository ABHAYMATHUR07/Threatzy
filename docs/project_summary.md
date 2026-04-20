# Threatzy — Complete Project Summary

## What Is This Project?

**Threatzy** is a real-time network threat detection system built as a Final Year Project. It combines a Python backend for threat intelligence aggregation with an Android app that blocks malicious DNS queries on-device — without compromising user privacy or internet speed.

---

## The Big Picture

Threatzy answers one question: **"Is the website/server my phone is trying to connect to known to be malicious?"**

It does this by:
1. **Collecting** threat data from 5 public OSINT sources (Spamhaus, URLhaus, ThreatFox, Feodo Tracker, Malware Bazaar).
2. **Scoring** each threat indicator (0–100) based on how many sources report it, how severe it is, and how recently it was seen.
3. **Delivering** only the changes (deltas) to the phone, signed with RSA-2048 to prevent tampering.
4. **Blocking** malicious DNS queries on-device using an ultra-fast Bloom Filter + Radix Tree combination, with zero added latency for clean traffic.

---

## System Components

### Backend (Python/Flask)
- **5 OSINT feed parsers** that download and normalise threat data
- **Scoring engine** that calculates a 0–100 confidence score for each indicator
- **Delta generator** that produces compressed, signed incremental updates
- **REST API** that serves updates to connected Android clients
- **Background scheduler** (APScheduler) that runs the pipeline every 6 hours

### Android App (Kotlin/Jetpack Compose)
- **VPN Service** that intercepts DNS queries (DNS-only routing — internet always works)
- **Bloom Filter** for O(1) probabilistic lookups (sub-millisecond)
- **Radix Tree** (Patricia Trie) for exact IP/CIDR/domain matching
- **ThreatMatcher** — the core decision engine (parse → Bloom → Radix → verdict)
- **Packet parsers** for IPv4/IPv6, TCP, UDP, DNS QNAME, and TLS SNI
- **TCP RST Forger** for cleanly rejecting blocked TCP connections
- **FeedSyncWorker** for periodic background sync via WorkManager
- **Room database** for local IOC persistence
- **Dashboard + Logs UI** for real-time statistics and event history

---

## Key Technical Highlights

### 1. Bloom Filter + Radix Tree Combination
- **Bloom Filter**: O(1) lookup with 0.01% false positive rate. If it says "no" — the domain/IP is definitely safe. If it says "maybe" — verify with Radix Tree.
- **Radix Tree**: Supports exact IP matching, CIDR range matching (`10.0.0.0/8` blocks 16M IPs with one entry), and reversed-label domain matching (blocking `example.com` also blocks `sub.example.com`).

### 2. DNS-Only VPN Architecture
- Only routes DNS queries (UDP port 53) through the TUN interface.
- All other traffic bypasses the VPN completely — no speed impact.
- No TCP state machine needed — dramatically simpler than a full VPN.

### 3. Threat Scoring Algorithm
```
score = min((base + severity_bonus) × time_decay, 100)
```
- Multi-source confidence (20pts per source, capped at 60)
- Severity classification (C2=30, malware=20, phishing=15, spam=10)
- Exponential time decay after 30-day grace period

### 4. Cryptographic Delta Sync
- Backend generates `delta_add.jsonl.gz` and `delta_remove.jsonl.gz`
- Both files are signed with RSA-2048 (SHA-256 + PKCS#1 v1.5)
- Android verifies signatures before applying any data
- Only changes are transferred — saves mobile bandwidth

### 5. Full-Stack Packet Parsing
- IPv4/IPv6 header parsing (with IPv6 extension header chaining)
- TCP/UDP transport layer parsing
- DNS QNAME extraction (length-prefixed labels + pointer compression)
- TLS SNI extraction (from ClientHello without decryption)
- DNS response A-record IP extraction

---

## File Count Summary

| Component | Files | Lines of Code (approx) |
|-----------|-------|----------------------|
| Backend Python | 20 | ~1,500 |
| Android Kotlin | 34 | ~4,000 |
| **Total** | **54** | **~5,500** |

---

## Data Flow (End to End)

```
OSINT Feeds (Internet)
       │
       ▼
[Backend: Fetch + Parse + Dedup + Score]
       │
       ▼
[Backend: Generate delta_add.jsonl.gz + delta_remove.jsonl.gz]
       │
       ▼
[Backend: Sign with RSA private key → .sig files]
       │
       ▼
[REST API: GET /api/v1/feeds/latest]
       │
       ▼ (every 6 hours via WorkManager)
[Android: FeedSyncWorker downloads + verifies signature]
       │
       ▼
[Android: DeltaApplier decompresses + parses JSONL]
       │
       ├──▶ [Room DB: persist IOCs locally]
       ├──▶ [Bloom Filter: add all IOC values]
       └──▶ [Radix Tree: insert IPs/CIDRs/domains]
       │
       ▼ (real-time, on every DNS query)
[VPN Service: intercept DNS query from TUN]
       │
       ▼
[ThreatMatcher: Bloom Filter → Radix Tree → BLOCK/ALLOW]
       │
       ├──▶ BLOCK: return 0.0.0.0 sinkhole response
       └──▶ ALLOW: forward to real DNS, check resolved IPs
```

---

## Documentation Index

| Document | Description |
|----------|-------------|
| [overview.md](overview.md) | High-level architecture and technology stack |
| [backend.md](backend.md) | Backend file-by-file explanation |
| [frontend.md](frontend.md) | Android app file-by-file explanation |
| [threat_score_engine.md](threat_score_engine.md) | Scoring algorithm, Bloom Filter, Radix Tree deep-dive |
| [vpn_service.md](vpn_service.md) | VPN service architecture and DNS interception |
| [packet_parsing.md](packet_parsing.md) | How packets are parsed and data extracted |
| [features.md](features.md) | Complete feature list |
| [pros_cons.md](pros_cons.md) | Strengths and weaknesses analysis |
| [project_summary.md](project_summary.md) | This file — complete project overview |

---

## Conclusion

Threatzy demonstrates the feasibility of **on-device, privacy-preserving threat detection** using efficient data structures and a lightweight VPN architecture. The combination of a Python backend for intelligence gathering and an Android client for real-time DNS-level blocking provides a complete, end-to-end security solution that is:

- **Fast** — sub-millisecond threat lookups
- **Private** — no user data leaves the device
- **Efficient** — minimal battery and bandwidth impact
- **Secure** — cryptographically signed updates prevent tampering
- **Extensible** — modular parser architecture makes adding new feeds trivial

For a Final Year Project, it showcases advanced knowledge in **networking (packet parsing, DNS, TLS)**, **data structures (Bloom filters, Patricia tries)**, **security (RSA signing, threat scoring)**, and **mobile development (VpnService, Hilt, Compose, WorkManager)**.
