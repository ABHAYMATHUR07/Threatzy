package com.threatzy.app.engine

/**
 * Radix Tree (Patricia Trie) for efficient CIDR block matching
 * and exact/suffix domain matching.
 *
 * ## IP/CIDR Matching
 * CIDR blocks are inserted as bit-prefix paths. For example:
 *   10.0.0.0/8 → the first 8 bits of the 32-bit address
 *   An IP lookup walks the tree bit-by-bit; if it hits a "terminal" node
 *   at any point, the IP falls within a blocked CIDR.
 *
 * ## Domain Matching
 * Domains are stored in reversed-label form for suffix matching:
 *   "evil.example.com" → ["com", "example", "evil"]
 *   This allows matching all subdomains: *.example.com
 */
class RadixTree {

    // ═══════════════════════════════════════════════════════
    // CIDR / IP Matching (Bit-Prefix Trie)
    // ═══════════════════════════════════════════════════════

    private class BitNode {
        var children = arrayOfNulls<BitNode>(2) // 0-branch and 1-branch
        var isTerminal = false                  // marks end of a CIDR prefix
    }

    private val ipRoot = BitNode()

    /**
     * Insert a CIDR block into the bit-prefix trie.
     *
     * @param cidr CIDR notation string, e.g. "10.0.0.0/8" or "192.168.1.0/24"
     */
    fun insertCidr(cidr: String) {
        val parts = cidr.split("/")
        if (parts.size != 2) return

        val ipStr = parts[0]
        val prefixLen = parts[1].toIntOrNull() ?: return

        val ipBytes = ipToBytes(ipStr) ?: return
        val bits = bytesToBits(ipBytes)

        var node = ipRoot
        val walkLen = prefixLen.coerceAtMost(bits.size)

        for (i in 0 until walkLen) {
            val bit = bits[i]
            if (node.children[bit] == null) {
                node.children[bit] = BitNode()
            }
            node = node.children[bit]!!
        }
        node.isTerminal = true
    }

    /**
     * Insert a single IP (treated as /32 for IPv4, /128 for IPv6).
     */
    fun insertIp(ip: String) {
        val bytes = ipToBytes(ip) ?: return
        val prefixLen = if (bytes.size == 4) 32 else 128
        insertCidr("$ip/$prefixLen")
    }

    /**
     * Check if an IP address falls within any inserted CIDR block.
     *
     * @param ip IP address string (IPv4 or IPv6).
     * @return `true` if the IP matches a blocked CIDR or exact IP.
     */
    fun lookupIp(ip: String): Boolean {
        val bytes = ipToBytes(ip) ?: return false
        val bits = bytesToBits(bytes)

        var node = ipRoot
        for (bit in bits) {
            if (node.isTerminal) return true  // hit a CIDR prefix match
            node = node.children[bit] ?: return false
        }
        return node.isTerminal
    }

    // ═══════════════════════════════════════════════════════
    // Domain Matching (Reversed-Label Trie)
    // ═══════════════════════════════════════════════════════

    private class DomainNode {
        val children = mutableMapOf<String, DomainNode>()
        var isTerminal = false  // marks a blocked domain
    }

    private val domainRoot = DomainNode()

    /**
     * Insert a domain into the reversed-label trie.
     *
     * Inserting "evil.example.com" will also match:
     *   - evil.example.com (exact)
     *   - sub.evil.example.com (subdomain, because we can optionally
     *     configure wildcard matching)
     *
     * @param domain Domain name string.
     */
    fun insertDomain(domain: String) {
        val labels = domain.lowercase().split(".").reversed()
        var node = domainRoot

        for (label in labels) {
            if (label.isEmpty()) continue
            node = node.children.getOrPut(label) { DomainNode() }
        }
        node.isTerminal = true
    }

    /**
     * Check if a domain (or any of its parent domains) is blocked.
     *
     * "sub.evil.example.com" will match if "evil.example.com" was inserted,
     * because we check for terminal nodes at every level.
     *
     * @param domain Domain name string.
     * @return `true` if the domain matches any blocked entry.
     */
    fun lookupDomain(domain: String): Boolean {
        val labels = domain.lowercase().split(".").reversed()
        var node = domainRoot

        for (label in labels) {
            if (label.isEmpty()) continue
            node = node.children[label] ?: return false
            if (node.isTerminal) return true  // parent domain match
        }

        return node.isTerminal
    }

    // ═══════════════════════════════════════════════════════
    // Bulk Operations
    // ═══════════════════════════════════════════════════════

    /**
     * Clear all entries (both IP and domain).
     */
    fun clear() {
        ipRoot.children = arrayOfNulls(2)
        ipRoot.isTerminal = false
        domainRoot.children.clear()
        domainRoot.isTerminal = false
    }

    // ═══════════════════════════════════════════════════════
    // Utilities
    // ═══════════════════════════════════════════════════════

    /**
     * Convert an IP address string to a byte array.
     * Supports both IPv4 (4 bytes) and IPv6 (16 bytes).
     */
    private fun ipToBytes(ip: String): ByteArray? {
        return try {
            java.net.InetAddress.getByName(ip).address
        } catch (e: Exception) {
            null
        }
    }

    /**
     * Convert a byte array to an array of individual bits (0 or 1).
     */
    private fun bytesToBits(bytes: ByteArray): IntArray {
        val bits = IntArray(bytes.size * 8)
        for (i in bytes.indices) {
            for (j in 7 downTo 0) {
                bits[i * 8 + (7 - j)] = (bytes[i].toInt() ushr j) and 1
            }
        }
        return bits
    }
}
