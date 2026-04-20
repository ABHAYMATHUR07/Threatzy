# Frontend (Android) Documentation

## Overview

The Threatzy Android app is a **Kotlin** application built with **Jetpack Compose**, **Hilt** (dependency injection), **Room** (local database), **Retrofit** (networking), and **WorkManager** (background sync). It implements a lightweight **VPN Service** that intercepts only DNS traffic to detect and block malicious domains/IPs.

---

## Directory Structure

```
threatzy-android/app/src/main/java/com/threatzy/app/
├── ThreatzyApp.kt                    # Application class (Hilt entry point)
├── ui/
│   ├── MainActivity.kt               # Single-activity host (Compose navigation)
│   ├── dashboard/
│   │   ├── DashboardScreen.kt         # Dashboard UI (stats, VPN toggle)
│   │   └── DashboardViewModel.kt      # ViewModel for dashboard
│   ├── logs/
│   │   ├── LogsScreen.kt              # DNS event log list
│   │   └── LogsViewModel.kt           # ViewModel for logs
│   ├── settings/
│   │   └── SettingsScreen.kt          # Settings UI (backend URL, sync interval)
│   └── theme/
│       ├── Color.kt                   # Color palette
│       ├── Theme.kt                   # Material theme definition
│       └── ThemeManager.kt            # Theme state management
├── vpn/
│   ├── ThreatzyVpnService.kt         # Core VPN service (DNS interception)
│   ├── VpnStats.kt                   # Thread-safe stats singleton
│   ├── PacketReader.kt               # TUN input stream wrapper
│   └── PacketWriter.kt               # TUN output stream wrapper
├── engine/
│   ├── BloomFilterManager.kt          # In-memory Bloom filter
│   ├── RadixTree.kt                   # Patricia Trie for CIDR + domain matching
│   ├── ThreatMatcher.kt              # Core decision engine (parse → check → verdict)
│   └── TcpRstForger.kt               # Forges TCP RST packets for blocking
├── packet/
│   ├── IpHeader.kt                   # IPv4/IPv6 header parser
│   ├── TcpHeader.kt                  # TCP header parser
│   ├── UdpHeader.kt                  # UDP header parser
│   ├── DnsParser.kt                  # DNS QNAME extractor
│   ├── TlsSniParser.kt              # TLS SNI hostname extractor
│   └── ChecksumUtil.kt              # IP/TCP checksum calculator
├── sync/
│   ├── FeedSyncWorker.kt            # Periodic background sync (WorkManager)
│   ├── DeltaApplier.kt              # Decompresses and applies delta updates
│   └── SignatureVerifier.kt         # RSA signature verification
├── data/
│   ├── local/
│   │   ├── ThreatDatabase.kt        # Room database definition
│   │   ├── IocDao.kt                # Data access object (queries)
│   │   └── IocEntity.kt             # Room entity (table schema)
│   ├── remote/
│   │   └── ThreatzyApiService.kt    # Retrofit API interface + DTOs
│   └── repository/
│       └── ThreatRepository.kt      # Repository pattern (single source of truth)
└── di/
    ├── AppModule.kt                  # Hilt dependency provider
    └── WorkerModule.kt               # Hilt worker injection
```

---

## File-by-File Explanation

### Application Layer

#### `ThreatzyApp.kt`
The `@HiltAndroidApp` annotated Application class. Serves as the Hilt entry point for dependency injection across the entire app.

#### `ui/MainActivity.kt`
Single-activity architecture using Jetpack Compose. Hosts navigation between Dashboard, Logs, and Settings screens.

---

### VPN Package (`vpn/`)

#### `ThreatzyVpnService.kt`
The heart of the app. See [VPN Service Documentation](vpn_service.md) for full details. Key points:
- Extends Android's `VpnService`.
- Routes **only DNS traffic** (UDP port 53 to 8.8.8.8 / 8.8.4.4) through the TUN interface.
- All non-DNS traffic bypasses the VPN entirely — internet works normally.
- Runs a single-threaded DNS intercept loop.

#### `VpnStats.kt`
Thread-safe singleton (using `AtomicLong`, `AtomicBoolean`, `CopyOnWriteArrayList`) that acts as a bridge between the VPN service (background thread) and UI ViewModels (main thread). Stores:
- `isActive` — VPN running state
- `dnsQueriesScanned` / `dnsQueriesBlocked` / `dnsQueriesForwarded` — counters
- `dnsEvents` — list of up to 500 recent `DnsEvent` objects

#### `PacketReader.kt`
Wraps the TUN `FileInputStream` with a 32KB buffer. Provides a blocking `readPacket()` method that returns raw IP packet bytes.

#### `PacketWriter.kt`
Wraps the TUN `FileOutputStream`. Provides `writeToTun()` for single packets and `writeBatchToTun()` for batch writes.

---

### Engine Package (`engine/`)

#### `BloomFilterManager.kt`
Custom Bloom filter implementation for O(1) negative lookups. See [Threat Score Engine](threat_score_engine.md) for integration details.
- Uses MD5-based double hashing.
- Optimal sizing: `m = -(n × ln(p)) / (ln(2)²)`, `k = (m/n) × ln(2)`.
- Default: 100,000 expected insertions, 0.01% false-positive rate.
- Thread-safe rebuild via `@Synchronized`.

#### `RadixTree.kt`
Dual-purpose Patricia Trie. See [Threat Score Engine](threat_score_engine.md) for details.
- **IP/CIDR matching**: Bit-prefix trie. CIDRs are inserted as bit paths; IP lookup walks the tree bit-by-bit.
- **Domain matching**: Reversed-label trie. `evil.example.com` → `[com, example, evil]`. Supports wildcard/subdomain matching.

#### `ThreatMatcher.kt`
The core decision engine. See [Threat Score Engine](threat_score_engine.md) for the full pipeline.

#### `TcpRstForger.kt`
Forges TCP RST packets to cleanly reject blocked TCP connections. See [Packet Parsing](packet_parsing.md) for details.

---

### Packet Package (`packet/`)

See [Packet Parsing Documentation](packet_parsing.md) for in-depth explanation.

#### `IpHeader.kt` — IPv4/IPv6 parser
#### `TcpHeader.kt` — TCP header parser (20+ bytes)
#### `UdpHeader.kt` — UDP header parser (8 bytes)
#### `DnsParser.kt` — DNS QNAME extractor
#### `TlsSniParser.kt` — TLS ClientHello SNI extractor
#### `ChecksumUtil.kt` — Internet checksum (one's complement)

---

### Sync Package (`sync/`)

#### `FeedSyncWorker.kt`
`CoroutineWorker` scheduled via WorkManager to run every 6 hours:
1. Fetches `/api/v1/feeds/latest` for delta metadata.
2. Fetches `/api/v1/keys/public` for RSA public key.
3. Downloads `delta_add.jsonl.gz` and `delta_remove.jsonl.gz`.
4. Verifies RSA signatures using `SignatureVerifier`.
5. Applies deltas to Room DB via `DeltaApplier`.
6. Updates SharedPreferences with last sync timestamp.

#### `DeltaApplier.kt`
Processes gzipped JSONL delta files:
- `applyAdds()` — Decompresses → parses each JSON line → adds to BloomFilter + RadixTree + Room DB.
- `applyRemoves()` — Decompresses → parses → removes from Room DB.
- `fullRebuild()` — Clears and recreates both Bloom Filter and Radix Tree from all active IOCs.

#### `SignatureVerifier.kt`
RSA-2048 signature verification:
- `verify()` — SHA256withRSA verification.
- `verifyBase64()` — Decodes base64 signature first, then verifies.
- `parsePublicKeyPem()` — Parses PEM string to Java `PublicKey`.

---

### Data Package (`data/`)

#### `data/local/ThreatDatabase.kt`
Room database singleton with `IocEntity` table.

#### `data/local/IocDao.kt`
Data Access Object with queries: `getAllActive()`, `getActiveCount()`, `upsert()`, `deleteByValue()`.

#### `data/local/IocEntity.kt`
Room entity mapping to the local IOC table: `value`, `type`, `score`, `severity`, `sources`.

#### `data/remote/ThreatzyApiService.kt`
Retrofit interface:
- `getPublicKey()` → `PublicKeyResponse`
- `getLatestFeed()` → `FeedLatestResponse`
- `healthCheck()` → `HealthResponse`

#### `data/repository/ThreatRepository.kt`
Single source of truth coordinating between Room DB, Retrofit API, and in-memory structures:
- `loadIntoMemory()` — Loads all active IOCs from DB into Bloom Filter and Radix Tree.
- `observeActiveIocs()` — LiveData for UI observation.
- `saveBackendUrl()` / `getBackendUrl()` — Backend URL persistence.

---

### Dependency Injection (`di/`)

#### `AppModule.kt`
Hilt `@Module` providing singletons:
- `OkHttpClient` (15s connect, 30s read timeout)
- `Retrofit` (configured with backend URL from SharedPreferences)
- `ThreatzyApiService`
- `ThreatDatabase` and `IocDao`
- `BloomFilterManager` (100K capacity)
- `RadixTree`
- `SharedPreferences`
- `ThreatRepository`

#### `WorkerModule.kt`
Hilt worker injection support for `FeedSyncWorker`.

---

### UI Package (`ui/`)

#### `dashboard/DashboardScreen.kt`
Jetpack Compose UI showing:
- VPN status toggle
- Real-time counters (scanned, blocked, forwarded)
- IOC database count and last sync time

#### `dashboard/DashboardViewModel.kt`
Polls `VpnStats` periodically and exposes state to the UI. Manages VPN start/stop intents.

#### `logs/LogsScreen.kt`
Scrollable list of DNS events showing domain, resolved IPs, blocked/allowed status, and timestamp.

#### `logs/LogsViewModel.kt`
Reads from `VpnStats.dnsEvents` and exposes them as Compose state.

#### `settings/SettingsScreen.kt`
Configuration UI for backend URL, sync interval, and manual sync trigger.

#### `theme/`
Material 3 theme files: `Color.kt`, `Theme.kt`, `ThemeManager.kt` for consistent styling.
