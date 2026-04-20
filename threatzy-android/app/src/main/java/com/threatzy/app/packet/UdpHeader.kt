package com.threatzy.app.packet

import java.nio.ByteBuffer

/**
 * Parsed UDP header fields.
 *
 * UDP Header Format (RFC 768):
 * ```
 * 0                   1                   2                   3
 * 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |          Source Port          |       Destination Port        |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |            Length             |           Checksum            |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * ```
 */
data class UdpHeader(
    val sourcePort: Int,
    val destinationPort: Int,
    /** Total UDP datagram length (header + payload) in bytes */
    val length: Int,
    val checksum: Int,
) {
    companion object {
        /** UDP header is always 8 bytes */
        const val HEADER_SIZE = 8

        /**
         * Parse a UDP header from a raw packet, starting at the given offset.
         *
         * @param packet Full raw packet bytes.
         * @param offset Byte offset where the UDP header starts (after IP header).
         * @return Parsed [UdpHeader], or `null` if insufficient data.
         */
        fun parse(packet: ByteArray, offset: Int): UdpHeader? {
            if (packet.size < offset + HEADER_SIZE) return null

            val buf = ByteBuffer.wrap(packet, offset, packet.size - offset)

            val srcPort = buf.short.toInt() and 0xFFFF
            val dstPort = buf.short.toInt() and 0xFFFF
            val length = buf.short.toInt() and 0xFFFF
            val checksum = buf.short.toInt() and 0xFFFF

            return UdpHeader(
                sourcePort = srcPort,
                destinationPort = dstPort,
                length = length,
                checksum = checksum,
            )
        }
    }

    /** Is this a DNS query (destination port 53)? */
    val isDns: Boolean get() = destinationPort == 53
}
