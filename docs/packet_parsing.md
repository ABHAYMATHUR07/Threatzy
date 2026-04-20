# Packet Parsing — How Domain, IP, and URL Extraction Works

## Overview

Threatzy's Android app includes a full-stack packet parser that operates at OSI Layers 3–4 (Network and Transport) and partially at Layer 5+ (DNS and TLS handshake). This document explains how each layer is parsed and how domains, IPs, and URLs are extracted from both TCP and UDP packets.

---

## The Parsing Pipeline

```
Raw bytes from TUN
      │
      ▼
┌──────────────┐
│  IP Header   │  ← Layer 3 (IpHeader.kt)
│  Parse       │  → version, protocol, src/dst IP, header length
└──────┬───────┘
       │
       ├── protocol = 17 (UDP) ───▶ UdpHeader.kt ───▶ DnsParser.kt
       │                           (Layer 4)          (Layer 5+)
       │
       └── protocol = 6 (TCP) ────▶ TcpHeader.kt ───▶ TlsSniParser.kt
                                   (Layer 4)          (Layer 5+)
```

---

## Layer 3: IP Header Parsing (`IpHeader.kt`)

### IPv4 (RFC 791)
```
Byte 0:    [Version (4-bit) | IHL (4-bit)]
Bytes 2-3: Total Length
Byte 8:    TTL
Byte 9:    Protocol (6=TCP, 17=UDP, 1=ICMP)
Bytes 10-11: Header Checksum
Bytes 12-15: Source IP (4 bytes)
Bytes 16-19: Destination IP (4 bytes)
```

**How it works:**
1. Read byte 0 → extract version (upper 4 bits) and IHL (lower 4 bits).
2. Header length = IHL × 4 bytes (minimum 20, maximum 60 with options).
3. Read protocol byte (offset 9) → determines whether to parse TCP or UDP next.
4. Read source/destination IP (offsets 12–19) → convert to `InetAddress`.

### IPv6 (RFC 2460)
```
Bytes 0-3:   [Version (4-bit) | Traffic Class | Flow Label]
Bytes 4-5:   Payload Length
Byte 6:      Next Header (protocol)
Byte 7:      Hop Limit (TTL equivalent)
Bytes 8-23:  Source Address (16 bytes)
Bytes 24-39: Destination Address (16 bytes)
```

**Extension header handling**: IPv6 can have chained extension headers (Hop-by-Hop=0, Routing=43, Fragment=44, etc.). The parser walks the chain until it finds a non-extension "Next Header" value (TCP=6, UDP=17).

### Extracted Information
- `sourceIp` / `destinationIp` — Human-readable IP strings
- `isTcp` / `isUdp` — Protocol type booleans
- `headerLength` — Byte offset where the transport layer begins
- `version` — 4 or 6
- `ttl` — Time-to-live / Hop limit

---

## Layer 4: UDP Header Parsing (`UdpHeader.kt`)

### UDP Header (RFC 768) — Always 8 Bytes
```
Bytes 0-1:  Source Port
Bytes 2-3:  Destination Port
Bytes 4-5:  Length (header + payload)
Bytes 6-7:  Checksum
```

**How it works:**
1. Parse starts at `ipHeader.headerLength` offset.
2. Read 4 fields as big-endian unsigned 16-bit integers.
3. `isDns` convenience property checks if `destinationPort == 53`.

### DNS Extraction from UDP

When `udp.destinationPort == 53`, the DNS payload starts at:
```
offset = ipHeader.headerLength + 8  (8 = UDP header size)
```

---

## Layer 4: TCP Header Parsing (`TcpHeader.kt`)

### TCP Header (RFC 793) — Minimum 20 Bytes
```
Bytes 0-1:   Source Port
Bytes 2-3:   Destination Port
Bytes 4-7:   Sequence Number
Bytes 8-11:  Acknowledgment Number
Byte 12:     Data Offset (upper 4 bits) → header length = data_offset × 4
Byte 13:     Flags (lower 6 bits): FIN|SYN|RST|PSH|ACK|URG
Bytes 14-15: Window Size
Bytes 16-17: Checksum
Bytes 18-19: Urgent Pointer
```

**How it works:**
1. Parse starts at `ipHeader.headerLength` offset.
2. Data offset (upper nibble of byte 12) tells us the TCP header length.
3. TCP payload starts at `ipHeader.headerLength + tcpHeader.headerLength`.
4. Flag bits checked: `isSyn`, `isAck`, `isRst`, `isFin`, `isPsh`.

### TLS SNI Extraction from TCP

When `tcp.destinationPort == 443` (HTTPS), the TCP payload may contain a **TLS ClientHello** message with an SNI (Server Name Indication) extension that reveals the requested hostname.

---

## Layer 5+: DNS Domain Extraction (`DnsParser.kt`)

### DNS Message Format
```
+---------------------+ ← offset 0
|    Header (12B)     |   Transaction ID, Flags, QDCount, ANCount...
+---------------------+ ← offset 12
|    QNAME            |   Length-prefixed labels: 3www6google3com0
|    QTYPE (2B)       |   A=1, AAAA=28, CNAME=5, etc.
|    QCLASS (2B)      |   IN=1
+---------------------+
```

### QNAME Encoding
Domain names in DNS use **length-prefixed labels** terminated by a null byte (0x00):

```
Example: www.google.com

Hex:  03 77 77 77 06 67 6F 6F 67 6C 65 03 63 6F 6D 00
      ↑ 3bytes    ↑ 6bytes              ↑ 3bytes    ↑ end

Decoded: [3]"www" [6]"google" [3]"com" [0]end
Result:  "www.google.com"
```

### How `DnsParser.extractQName()` Works

```
1. Skip 12-byte DNS header
2. Read label length byte
   → If 0: end of domain
   → If top 2 bits = 11 (0xC0): this is a POINTER (compression)
     → Follow the pointer (one level only to avoid infinite loops)
   → Otherwise: read `length` bytes as ASCII characters
3. Join labels with "." → "www.google.com"
4. Convert to lowercase
```

### Pointer Compression
DNS responses may use pointers (2-byte references starting with `0xC0`) to avoid repeating domain names. The parser follows one level of pointers using `extractLabelsAt()`, with a 64-iteration safety limit to prevent infinite loops.

---

## Layer 5+: TLS SNI Extraction (`TlsSniParser.kt`)

### When Is SNI Available?
SNI is only present in the **TLS ClientHello** message — the very first message sent by the client when establishing an HTTPS connection. After the handshake, all data is encrypted.

### TLS Record Layer
```
ContentType (1B): 0x16 = Handshake
Version (2B)
Length (2B)
```

### ClientHello Structure
```
HandshakeType (1B): 0x01 = ClientHello
Length (3B)
ClientVersion (2B)
ClientRandom (32B)
SessionID (variable: 1B length + data)
CipherSuites (variable: 2B length + data)
CompressionMethods (variable: 1B length + data)
Extensions (variable: 2B total length + extension list)
```

### SNI Extension (Type 0x0000)
```
ExtensionType (2B): 0x0000 = server_name
ExtensionLength (2B)
SNIListLength (2B)
NameType (1B): 0x00 = hostname
NameLength (2B)
ServerName (variable): ASCII hostname bytes
```

### How `TlsSniParser.extractSni()` Works

```
1. Check ContentType = 0x16 (Handshake)
2. Check HandshakeType = 0x01 (ClientHello)
3. Skip: Client Version (2B) + Random (32B)
4. Skip: Session ID (1B length + data)
5. Skip: Cipher Suites (2B length + data)
6. Skip: Compression Methods (1B length + data)
7. Read Extensions total length (2B)
8. Walk extensions:
   → Read ExtType (2B) + ExtLength (2B)
   → If ExtType == 0x0000 (SNI):
      → Read SNI List Length (2B)
      → Read NameType (1B) → must be 0x00 (hostname)
      → Read NameLength (2B)
      → Read Name bytes → convert to ASCII string
      → Return lowercase hostname
   → Otherwise: skip ExtLength bytes and continue
```

---

## DNS Response IP Extraction (`extractResolvedIps()`)

After forwarding a DNS query to the real DNS server, the VPN service parses the response to extract resolved IP addresses from A records:

### How It Works

```
1. Read QDCount (offset 4-5) and ANCount (offset 6-7) from DNS header
2. Skip header (12 bytes)
3. Skip all Question entries:
   → Walk QNAME labels until null terminator or pointer
   → Skip QTYPE (2B) + QCLASS (2B)
4. For each Answer record:
   → Skip Name (pointer or labels)
   → Read TYPE (2B) and RDLENGTH (2B)
   → If TYPE=1 (A record) and RDLENGTH=4:
      → Read 4 bytes → format as "a.b.c.d"
      → Add to resolved IPs list
   → Skip to next record
```

---

## TCP RST Forging (`TcpRstForger.kt`)

When a TCP connection to a malicious IP is blocked, simply dropping the packet causes the app to retry endlessly, draining battery. The `TcpRstForger` creates a fake TCP RST packet:

### Forged RST Packet Structure (IPv4, 40 bytes)

```
IPv4 Header (20B):
  Source IP      = original Destination IP (swapped)
  Destination IP = original Source IP (swapped)
  Protocol       = TCP (6)
  TTL            = 64

TCP Header (20B):
  Source Port    = original Destination Port (swapped)
  Dest Port      = original Source Port (swapped)
  Sequence #     = original ACK number
  ACK #          = original SEQ + payload length
  Flags          = RST + ACK (0x14)
  Window         = 0

Checksums:
  IP checksum    = recalculated over IP header
  TCP checksum   = recalculated with pseudo-header
```

### Checksum Calculation (`ChecksumUtil.kt`)

Both IP and TCP use the **Internet checksum** algorithm (RFC 1071):
1. Sum all 16-bit words in the data.
2. Add any carry bits back (fold 32-bit → 16-bit).
3. Take the one's complement (bitwise NOT).

For **TCP checksum**, a pseudo-header is prepended:
- IPv4: Source IP (4B) + Dest IP (4B) + Zero (1B) + Protocol (1B) + TCP Length (2B) = 12 bytes
- IPv6: Source IP (16B) + Dest IP (16B) + TCP Length (4B) + Zeros (3B) + Next Header (1B) = 40 bytes

---

## Summary Table: What Is Extracted and Where

| Layer | Protocol | Parser File         | Extracted Data            | Method                     |
|-------|----------|---------------------|---------------------------|----------------------------|
| L3    | IPv4     | `IpHeader.kt`       | Source/Dest IP, Protocol  | Byte offset parsing        |
| L3    | IPv6     | `IpHeader.kt`       | Source/Dest IP, Next Hdr  | Extension header walking   |
| L4    | UDP      | `UdpHeader.kt`      | Source/Dest Port          | Fixed 8-byte header        |
| L4    | TCP      | `TcpHeader.kt`      | Source/Dest Port, Flags   | Variable header (20-60B)   |
| L5+   | DNS      | `DnsParser.kt`      | Domain name (QNAME)       | Length-prefixed label walk  |
| L5+   | DNS resp | `ThreatzyVpnService` | Resolved IPs (A records) | Answer section parsing     |
| L5+   | TLS      | `TlsSniParser.kt`   | Hostname (SNI)            | ClientHello extension walk |
