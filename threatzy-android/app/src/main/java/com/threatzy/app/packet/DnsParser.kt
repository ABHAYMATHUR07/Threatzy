package com.threatzy.app.packet

/**
 * DNS Query Parser — Extracts the queried domain name (QNAME) from
 * DNS request packets without inspecting any response payloads.
 *
 * DNS Message Format (simplified):
 * ```
 * +---------------------+
 * |      Header (12B)   |  ID, Flags, QDCount, ANCount, NSCount, ARCount
 * +---------------------+
 * |      Question        |  QNAME + QTYPE + QCLASS
 * +---------------------+
 * |      Answer          |  (ignored — we only parse queries)
 * +---------------------+
 * ```
 *
 * QNAME is a sequence of length-prefixed labels:
 *   3 w w w 6 g o o g l e 3 c o m 0
 *   → "www.google.com"
 */
object DnsParser {

    /**
     * Extract the queried domain name from a DNS packet.
     *
     * @param packet Full raw packet bytes.
     * @param dnsPayloadOffset Byte offset where the DNS payload starts
     *        (after IP + UDP headers).
     * @return The domain name string, or `null` if parsing fails.
     */
    fun extractQName(packet: ByteArray, dnsPayloadOffset: Int): String? {
        // DNS header is 12 bytes, we need at least that
        if (packet.size < dnsPayloadOffset + 12) return null

        // Check QDCount >= 1 (bytes 4-5 of DNS header)
        val qdCount = ((packet[dnsPayloadOffset + 4].toInt() and 0xFF) shl 8) or
                (packet[dnsPayloadOffset + 5].toInt() and 0xFF)
        if (qdCount < 1) return null

        // QNAME starts right after the 12-byte DNS header
        var offset = dnsPayloadOffset + 12
        val labels = mutableListOf<String>()

        while (offset < packet.size) {
            val labelLength = packet[offset].toInt() and 0xFF

            // Null terminator — end of QNAME
            if (labelLength == 0) break

            // Pointer (compression) — top 2 bits set: 0xC0
            if ((labelLength and 0xC0) == 0xC0) {
                // Follow the pointer
                if (offset + 1 >= packet.size) return null
                val pointerOffset = ((labelLength and 0x3F) shl 8) or
                        (packet[offset + 1].toInt() and 0xFF)
                // Resolve the pointer (one level only to avoid loops)
                val pointed = extractLabelsAt(packet, dnsPayloadOffset + pointerOffset)
                if (pointed != null) labels.addAll(pointed)
                break
            }

            // Guard against out-of-bounds
            if (offset + 1 + labelLength > packet.size) return null

            // Read the label
            val label = String(packet, offset + 1, labelLength, Charsets.US_ASCII)
            labels.add(label)
            offset += 1 + labelLength
        }

        if (labels.isEmpty()) return null
        return labels.joinToString(".").lowercase()
    }

    /**
     * Extract labels starting at a specific offset (for pointer resolution).
     */
    private fun extractLabelsAt(packet: ByteArray, offset: Int): List<String>? {
        val labels = mutableListOf<String>()
        var pos = offset

        // Safety: limit iterations to prevent infinite loops
        var iterations = 0
        while (pos < packet.size && iterations < 64) {
            val labelLength = packet[pos].toInt() and 0xFF
            if (labelLength == 0) break
            if ((labelLength and 0xC0) == 0xC0) break // don't double-follow pointers
            if (pos + 1 + labelLength > packet.size) return null

            labels.add(String(packet, pos + 1, labelLength, Charsets.US_ASCII))
            pos += 1 + labelLength
            iterations++
        }

        return if (labels.isEmpty()) null else labels
    }
}
