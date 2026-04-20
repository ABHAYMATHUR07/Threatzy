# VPN Service — Deep Dive

## Overview

`ThreatzyVpnService` is an Android `VpnService` subclass that provides **DNS-only traffic interception**. Unlike traditional VPNs that tunnel all traffic, Threatzy routes **only DNS queries** (UDP port 53) through the TUN interface, allowing all other traffic to flow directly to the real network.

---

## Architecture

```
┌──────────────────────────────────────────────────────────┐
│                  ANDROID DEVICE                          │
│                                                          │
│  ┌────────┐    DNS query     ┌────────────────────────┐  │
│  │ Chrome │ ────────────────▶│  TUN Interface         │  │
│  │ / Apps │                  │  (10.0.0.2/32)          │  │
│  └────────┘  non-DNS traffic │                        │  │
│      │      ─────────────────┼──▶ Real Network (bypass)│  │
│      │                       └──────────┬─────────────┘  │
│      │                                  │                │
│      │          ┌───────────────────────▼──────────┐     │
│      │          │     ThreatzyVpnService           │     │
│      │          │                                   │     │
│      │          │  1. Read packet from TUN           │     │
│      │          │  2. Parse IP + UDP headers         │     │
│      │          │  3. Extract DNS QNAME (domain)     │     │
│      │          │  4. Check Bloom Filter + Radix Tree│     │
│      │          │                                   │     │
│      │          │  ┌─────────┐    ┌───────────────┐ │     │
│      │          │  │ BLOCKED │    │   ALLOWED     │ │     │
│      │          │  │ → Send  │    │ → Forward to  │ │     │
│      │          │  │ 0.0.0.0 │    │   real DNS    │ │     │
│      │          │  │ response│    │ → Check IPs   │ │     │
│      │          │  └────┬────┘    │ → Return resp │ │     │
│      │          │       │         └───────┬───────┘ │     │
│      │          └───────┼─────────────────┼────────┘     │
│      │                  │                 │              │
│      ◀──────────────────┴─────────────────┘              │
│   DNS response written back to TUN                       │
└──────────────────────────────────────────────────────────┘
```

---

## How It Works — Step by Step

### 1. TUN Interface Setup (`createTunInterface()`)
```kotlin
Builder()
    .setSession("Threatzy")
    .setMtu(1500)
    .addAddress("10.0.0.2", 32)         // VPN gets its own IP
    .addRoute("8.8.8.8", 32)            // Route ONLY Google DNS #1
    .addRoute("8.8.4.4", 32)            // Route ONLY Google DNS #2
    .addDnsServer("8.8.8.8")
    .addDnsServer("8.8.4.4")
    .addDisallowedApplication(packageName) // Exclude self to avoid loops
    .establish()
```

**Key design decisions**:
- **DNS-only routing**: By only adding `/32` routes for `8.8.8.8` and `8.8.4.4`, all non-DNS traffic completely bypasses the VPN.
- **Self-exclusion**: The app excludes itself via `addDisallowedApplication()` to prevent DNS loops when it forwards queries.
- **MTU 1500**: Standard Ethernet MTU for maximum compatibility.

### 2. DNS Intercept Loop (`dnsInterceptLoop()`)

The main loop runs on a dedicated thread (`Threatzy-DNS-Loop`):

```
while (isRunning) {
    1. Read raw packet from TUN (blocking)
    2. Parse IP header → skip if not UDP
    3. Parse UDP header → skip if not port 53
    4. Extract DNS payload
    5. Extract domain name from DNS QNAME
    6. Run ThreatMatcher.evaluate() → get verdict (BLOCK/ALLOW)
    7. If BLOCKED:
       a. Build DNS response with 0.0.0.0 (sinkhole)
       b. Build IP+UDP wrapper packet
       c. Write back to TUN
    8. If ALLOWED:
       a. Forward DNS query to real DNS via protected socket
       b. Receive real DNS response
       c. Check resolved IPs against Bloom Filter + Radix Tree
       d. If IP is malicious → send sinkhole response
       e. If IP is clean → forward real response to TUN
}
```

### 3. DNS Forwarding (`forwardDnsQuery()`)

For allowed queries:
1. Creates a `DatagramSocket` and calls `protect(socket)` — **critical** to bypass the VPN and reach the real DNS server.
2. Sends the DNS payload to the real DNS server.
3. Receives the DNS response.
4. **Extracts resolved IPs** from A records using `extractResolvedIps()`.
5. Checks each resolved IP against Bloom Filter + Radix Tree.
6. If any IP is malicious → sends a sinkhole response instead.
7. If all IPs are clean → forwards the real DNS response.

### 4. DNS Sinkhole (`buildBlockedDnsResponse()`)

When blocking a domain, the VPN builds a forged DNS response:
- Copies the original query (preserving Transaction ID and QNAME).
- Sets the QR bit (response), RCODE=0, ANCOUNT=1.
- Appends a single A record: `0.0.0.0` with TTL=60 seconds.
- The calling app receives `0.0.0.0` as the IP → connection attempt fails.

### 5. Packet Construction (`buildUdpResponse()`)

To write a response back to TUN, the VPN must construct a full IP+UDP packet:
- **IPv4 header** (20 bytes): Version=4, IHL=5, TTL=64, Protocol=UDP(17).
- **UDP header** (8 bytes): Source port=53, destination port=original query port.
- **Payload**: DNS response data.
- **IP checksum**: Computed using one's complement of one's complement sum.

---

## Statistics Tracking

`VpnStats` singleton tracks all activity in real-time:

| Counter                | Description                              |
|------------------------|------------------------------------------|
| `dnsQueriesScanned`    | Total DNS queries passing through TUN    |
| `dnsQueriesBlocked`    | Queries blocked (domain match or IP match)|
| `dnsQueriesForwarded`  | Queries forwarded to real DNS            |
| `dnsEvents`            | Last 500 DNS events (domain, IPs, status)|

---

## Why DNS-Only?

| Approach            | Pros                                      | Cons                                      |
|---------------------|-------------------------------------------|-------------------------------------------|
| **Full VPN** (all traffic) | Can inspect all connections           | Complex TCP state machine, battery drain, latency |
| **DNS-only** (Threatzy) | Simple, fast, no latency, battery-efficient | Can't block by IP without DNS (direct IP connections) |

Threatzy chose DNS-only because:
1. **Simplicity**: Only UDP packets, no TCP state machine needed.
2. **Performance**: No latency added to normal traffic.
3. **Battery**: Minimal CPU usage — only processes DNS packets.
4. **Privacy**: Only reads DNS queries (domain names), never inspects payload data.
5. **Reliability**: Internet always works normally for non-DNS traffic.

---

## Thread Safety

- VPN state: `AtomicBoolean` (`isRunning`)
- Counters: `AtomicLong` (`packetsScanned`, `packetsBlocked`, `packetsForwarded`)
- TUN write: `synchronized(this)` block around `tunOutput?.write()`
- Stats: `CopyOnWriteArrayList` for event list, `AtomicLong` for counters
