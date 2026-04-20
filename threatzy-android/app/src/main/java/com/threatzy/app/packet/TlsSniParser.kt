package com.threatzy.app.packet

/**
 * TLS Server Name Indication (SNI) Parser.
 *
 * Extracts the requested hostname from TLS ClientHello messages
 * without decrypting or inspecting any encrypted payload.
 *
 * TLS Record Layer:
 * ```
 * ContentType (1B) | Version (2B) | Length (2B) | Fragment...
 * 0x16 = Handshake
 * ```
 *
 * Handshake:
 * ```
 * HandshakeType (1B) | Length (3B) | Body...
 * 0x01 = ClientHello
 * ```
 *
 * ClientHello extensions contain SNI (extension type 0x0000):
 * ```
 * ExtType (2B) | ExtLen (2B) | SNI List Len (2B) |
 * NameType (1B) | NameLen (2B) | Name (variable)
 * ```
 */
object TlsSniParser {

    /**
     * Extract the SNI hostname from a TLS ClientHello.
     *
     * @param packet Full raw packet bytes.
     * @param tlsPayloadOffset Byte offset where the TLS record starts
     *        (after IP + TCP headers).
     * @return The SNI hostname, or `null` if not a ClientHello or no SNI present.
     */
    fun extractSni(packet: ByteArray, tlsPayloadOffset: Int): String? {
        val remaining = packet.size - tlsPayloadOffset

        // Need at least 5 bytes for TLS record header
        if (remaining < 5) return null

        var pos = tlsPayloadOffset

        // ── TLS Record Header ────────────────────────────
        val contentType = packet[pos].toInt() and 0xFF
        if (contentType != 0x16) return null  // Not a Handshake record

        // Skip TLS version (2 bytes) and record length (2 bytes)
        // val tlsVersion = readUint16(packet, pos + 1)
        val recordLength = readUint16(packet, pos + 3)
        pos += 5

        if (packet.size < pos + recordLength) return null

        // ── Handshake Header ─────────────────────────────
        if (packet.size < pos + 4) return null
        val handshakeType = packet[pos].toInt() and 0xFF
        if (handshakeType != 0x01) return null  // Not ClientHello

        // Handshake length (3 bytes) — skip
        // val handshakeLength = readUint24(packet, pos + 1)
        pos += 4

        // ── ClientHello Body ─────────────────────────────
        // Client version (2B)
        if (packet.size < pos + 2) return null
        pos += 2

        // Client random (32B)
        if (packet.size < pos + 32) return null
        pos += 32

        // Session ID (variable)
        if (packet.size < pos + 1) return null
        val sessionIdLen = packet[pos].toInt() and 0xFF
        pos += 1 + sessionIdLen

        // Cipher suites (variable)
        if (packet.size < pos + 2) return null
        val cipherSuitesLen = readUint16(packet, pos)
        pos += 2 + cipherSuitesLen

        // Compression methods (variable)
        if (packet.size < pos + 1) return null
        val compressionLen = packet[pos].toInt() and 0xFF
        pos += 1 + compressionLen

        // ── Extensions ──────────────────────────────────
        if (packet.size < pos + 2) return null
        val extensionsLength = readUint16(packet, pos)
        pos += 2

        val extensionsEnd = pos + extensionsLength

        while (pos + 4 <= extensionsEnd && pos + 4 <= packet.size) {
            val extType = readUint16(packet, pos)
            val extLength = readUint16(packet, pos + 2)
            pos += 4

            if (extType == 0x0000) {
                // ── SNI Extension ────────────────────────
                return parseSniExtension(packet, pos, extLength)
            }

            pos += extLength
        }

        return null
    }

    /**
     * Parse the SNI extension payload.
     *
     * Format:
     * ```
     * SNI List Length (2B)
     * [
     *   Name Type (1B)  — 0x00 = hostname
     *   Name Length (2B)
     *   Name (variable)
     * ]*
     * ```
     */
    private fun parseSniExtension(
        packet: ByteArray,
        offset: Int,
        extLength: Int,
    ): String? {
        if (packet.size < offset + 2) return null

        // val sniListLength = readUint16(packet, offset)
        var pos = offset + 2

        val end = offset + extLength

        while (pos + 3 <= end && pos + 3 <= packet.size) {
            val nameType = packet[pos].toInt() and 0xFF
            val nameLength = readUint16(packet, pos + 1)
            pos += 3

            if (nameType == 0x00 && nameLength > 0) {
                // Host name type
                if (pos + nameLength > packet.size) return null
                return String(packet, pos, nameLength, Charsets.US_ASCII).lowercase()
            }

            pos += nameLength
        }

        return null
    }

    /** Read a big-endian unsigned 16-bit integer. */
    private fun readUint16(data: ByteArray, offset: Int): Int {
        return ((data[offset].toInt() and 0xFF) shl 8) or
                (data[offset + 1].toInt() and 0xFF)
    }
}
