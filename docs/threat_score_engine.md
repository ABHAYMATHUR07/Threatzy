# Threat Score Engine — Deep Dive

## Overview

The Threat Score Engine is the intelligence core of Threatzy. It assigns a **confidence score from 0 to 100** to every Indicator of Compromise (IOC), enabling the system to prioritize threats rather than treating all malicious entries equally.

---

## Where It Lives

| Component | File | Role |
|-----------|------|------|
| Backend (scoring) | `app/scoring/engine.py` | Calculates scores during ingestion |
| Backend (time decay) | `app/utils/time_utils.py` | Exponential decay penalty |
| Backend (classification) | `app/scoring/engine.py` → `classify_severity()` | Categorises threats |
| Android (matching) | `engine/ThreatMatcher.kt` | Uses Bloom Filter + Radix Tree to make block/allow decisions |
| Android (Bloom Filter) | `engine/BloomFilterManager.kt` | O(1) probabilistic negative lookup |
| Android (Radix Tree) | `engine/RadixTree.kt` | Exact match + CIDR range verification |

---

## Scoring Algorithm

### Formula

```
base    = min(source_count × multi_source_weight, multi_source_cap)
bonus   = severity_bonus[severity]
decay   = time_decay_penalty(last_seen, decay_days)
score   = min((base + bonus) × decay, max_score)
```

### Step-by-Step

#### 1. Multi-Source Confidence (`base`)
If multiple independent feeds flag the same IOC, it's more likely to be genuinely malicious.

- Each additional source adds 20 points (`multi_source_weight = 20`).
- Capped at 60 points (`multi_source_cap = 60`).

| Sources | Base Score |
|---------|-----------|
| 1       | 20        |
| 2       | 40        |
| 3       | 60 (cap)  |
| 5       | 60 (cap)  |

#### 2. Severity Bonus (`bonus`)
Different threat types get different severity bonuses:

| Severity             | Bonus | Example Sources           |
|----------------------|-------|---------------------------|
| `c2`                 | +30   | Feodo Tracker, botnet feeds |
| `malware_distribution`| +20  | URLhaus, Malware Bazaar    |
| `phishing`           | +15   | Phishing feeds             |
| `spam`               | +10   | Spamhaus DROP              |
| `unknown`            | +5    | Uncategorised              |

#### 3. Severity Classification
The `classify_severity()` function determines severity from feed name and raw tags:

```python
# Priority order:
if "feodo" or "c2" or "botnet" in feed_name/tags → "c2"
if "malware" or "urlhaus" or "bazaar" in feed_name/tags → "malware_distribution"
if "phish" in feed_name/tags → "phishing"
if "spam" or "drop" in feed_name → "spam"
else → "unknown"
```

#### 4. Time Decay (`decay`)
IOCs that haven't been seen recently lose relevance:

- **Within grace period** (30 days): multiplier = 1.0 (no penalty)
- **After grace period**: exponential decay `e^(-0.05 × days_overdue)`
- **Floor**: minimum 1% (0.01) — never fully zeroes out

| Days Since Last Seen | Multiplier |
|---------------------|-----------|
| 0–30                | 1.00      |
| 60                  | 0.22      |
| 90                  | 0.05      |
| 120                 | 0.01 (floor) |

### Example Calculations

**Example 1**: C2 IP flagged by 3 feeds, seen today:
```
base  = min(3 × 20, 60) = 60
bonus = 30 (c2)
decay = 1.0
score = min((60 + 30) × 1.0, 100) = 90.0
```

**Example 2**: Spam IP from 1 feed, last seen 45 days ago:
```
base  = min(1 × 20, 60) = 20
bonus = 10 (spam)
decay = e^(-0.05 × 15) = 0.47
score = min((20 + 10) × 0.47, 100) = 14.1
```

**Example 3**: Malware domain from 4 feeds, seen yesterday:
```
base  = min(4 × 20, 60) = 60
bonus = 20 (malware_distribution)
decay = 1.0
score = min((60 + 20) × 1.0, 100) = 80.0
```

---

## On-Device Threat Matching Pipeline

On the Android device, the `ThreatMatcher` doesn't recalculate scores — it makes a binary **BLOCK or ALLOW** decision using the pre-scored threat database.

### Pipeline Flow

```
Raw Packet
    │
    ▼
┌──────────────┐
│ Parse IP hdr │ → Extract destination IP
└──────┬───────┘
       │
       ▼
┌──────────────┐     ┌──────────────┐
│ Parse UDP    │────▶│ DNS QNAME    │ → Extract domain
│ (port 53)    │     │ Parser       │
└──────────────┘     └──────────────┘
       │ OR
       ▼
┌──────────────┐     ┌──────────────┐
│ Parse TCP    │────▶│ TLS SNI      │ → Extract domain
│ (port 443)   │     │ Parser       │
└──────────────┘     └──────────────┘
       │
       ▼
┌──────────────────────────────────────────┐
│         BLOOM FILTER (O(1) check)        │
│   "Might this domain/IP be malicious?"   │
│                                           │
│   false → DEFINITELY SAFE → ALLOW         │
│   true  → MAYBE malicious → continue ↓   │
└──────────────────┬───────────────────────┘
                   │
                   ▼
┌──────────────────────────────────────────┐
│         RADIX TREE (exact verify)        │
│   "Is this domain/IP/CIDR confirmed?"    │
│                                           │
│   false → false positive → ALLOW          │
│   true  → CONFIRMED THREAT → BLOCK       │
└──────────────────────────────────────────┘
```

### Why Two Data Structures?

| Structure    | Speed  | Accuracy    | Memory   | Supports Removal |
|-------------|--------|-------------|----------|-----------------|
| Bloom Filter | O(1)   | Probabilistic (may have false positives) | Very low | No |
| Radix Tree   | O(k)   | Exact match  | Higher   | Yes |

The Bloom Filter acts as a **fast gatekeeper** — 99.99% of clean traffic is immediately allowed without touching the Radix Tree. Only the 0.01% of potential matches need the slower (but exact) Radix Tree verification.

---

## Bloom Filter Internals

### Sizing
- **Expected insertions**: 100,000 IOCs
- **False positive rate**: 0.01% (0.0001)
- **Optimal bits**: `m = -(n × ln(p)) / (ln(2)²)` ≈ 1,917,011 bits (~234 KB)
- **Optimal hashes**: `k = (m/n) × ln(2)` ≈ 13

### Hash Function
Uses **MD5 double-hashing**: extracts two 32-bit hash values from the 128-bit MD5 digest, then generates `k` independent hashes using `h_i = h1 + i × h2`.

---

## Radix Tree Internals

### IP/CIDR Matching (Bit-Prefix Trie)
- Each CIDR block is converted to a bit path of length equal to the prefix length.
- Example: `10.0.0.0/8` → insert the first 8 bits of `10.0.0.0` into the trie.
- Lookup: walk the tree bit-by-bit. If a terminal node is hit at any point, the IP falls within a blocked CIDR.

### Domain Matching (Reversed-Label Trie)
- Domains are reversed: `evil.example.com` → `[com, example, evil]`.
- This allows automatic wildcard matching: if `example.com` is blocked, any subdomain like `sub.evil.example.com` is also blocked.
- Lookup checks for terminal nodes at every level during traversal.
