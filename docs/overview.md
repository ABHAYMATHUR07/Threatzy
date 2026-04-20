# Threatzy — Project Overview

## What is Threatzy?

**Threatzy** is a real-time network threat detection system designed as a **Final Year Project**. It consists of two components:

1. **Python Backend** — A Flask-based server that aggregates Open-Source Intelligence (OSINT) threat feeds, scores Indicators of Compromise (IOCs), and serves cryptographically signed delta updates to connected devices.
2. **Android App** — A Kotlin-based mobile client that runs a local VPN service to intercept DNS queries, checks them against an on-device threat database (Bloom Filter + Radix Tree), and blocks connections to malicious domains and IPs — all without sending user traffic to any external server.

---

## High-Level Architecture

```
┌─────────────────────────────────────────────────────┐
│                 PYTHON BACKEND                      │
│                                                     │
│  ┌───────────┐   ┌──────────┐   ┌───────────────┐  │
│  │  OSINT    │──▶│ Scoring  │──▶│ Delta         │  │
│  │  Feeds    │   │ Engine   │   │ Generator     │  │
│  │  (5 feeds)│   │ (0-100)  │   │ (JSONL.gz)    │  │
│  └───────────┘   └──────────┘   └───────┬───────┘  │
│                                         │  RSA Sign │
│  ┌───────────────────────────────────────▼───────┐  │
│  │          Flask REST API (/api/v1)             │  │
│  │  • /keys/public   • /feeds/latest             │  │
│  │  • /feeds/download • /health                  │  │
│  └───────────────────────────────────────────────┘  │
└─────────────────────────┬───────────────────────────┘
                          │  HTTPS (every 6 hours)
┌─────────────────────────▼───────────────────────────┐
│               ANDROID APPLICATION                   │
│                                                     │
│  ┌──────────────┐   ┌────────────────────────────┐  │
│  │ FeedSync     │──▶│ Room DB (SQLite)           │  │
│  │ Worker       │   │ ┌────────┐  ┌───────────┐  │  │
│  │ (WorkManager)│   │ │ Bloom  │  │ Radix     │  │  │
│  └──────────────┘   │ │ Filter │  │ Tree      │  │  │
│                     │ └────┬───┘  └─────┬─────┘  │  │
│  ┌──────────────┐   │      │            │        │  │
│  │ VPN Service  │◀──┼──────┴────────────┘        │  │
│  │ (DNS-only)   │   └────────────────────────────┘  │
│  │  ┌────────┐  │                                   │
│  │  │ DNS    │  │   ┌────────────────────────────┐  │
│  │  │ Proxy  │  │──▶│  Dashboard / Logs UI       │  │
│  │  └────────┘  │   │  (Jetpack Compose)         │  │
│  └──────────────┘   └────────────────────────────┘  │
└─────────────────────────────────────────────────────┘
```

---

## How It Works (In a Nutshell)

1. **Backend ingests threat data** from 5+ OSINT feeds (Spamhaus, URLhaus, ThreatFox, Feodo Tracker, Malware Bazaar).
2. **Scores each IOC** using a multi-factor algorithm (source count × severity × time decay) producing a 0–100 threat score.
3. **Generates signed delta files** (only changes since the last run) to minimize bandwidth.
4. **Android app syncs** every 6 hours using WorkManager, downloads and verifies signatures, and loads IOCs into an in-memory **Bloom Filter** (for O(1) lookups) and **Radix Tree** (for exact matching and CIDR range support).
5. **VPN Service intercepts DNS queries** only — all other traffic flows normally. For each DNS query, it:
   - Extracts the queried domain name
   - Checks against the Bloom Filter → if positive, verifies with Radix Tree
   - If malicious: returns a sinkhole response (0.0.0.0)
   - If allowed: forwards to real DNS, then checks the resolved IP against the threat database
6. **Dashboard and Logs** show real-time statistics and a scrollable event history.

---

## Technology Stack

| Layer     | Technology                                               |
|-----------|----------------------------------------------------------|
| Backend   | Python 3.11+, Flask, SQLAlchemy, APScheduler, Cryptography |
| Database  | SQLite (backend), Room/SQLite (Android)                  |
| API       | REST (JSON), gzipped JSONL for delta files               |
| Android   | Kotlin, Jetpack Compose, Hilt (DI), WorkManager, Retrofit |
| Security  | RSA-2048 (SHA-256 + PKCS#1 v1.5) for signature verification |
| VPN       | Android VpnService API (DNS-only routing)                |
| Data Structures | Bloom Filter (O(1) lookup), Radix/Patricia Trie (CIDR matching) |

---
