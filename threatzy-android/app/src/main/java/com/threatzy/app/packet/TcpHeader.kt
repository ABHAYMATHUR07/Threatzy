package com.threatzy.app.packet

import java.nio.ByteBuffer

/**
 * Parsed TCP header fields.
 *
 * TCP Header Format (RFC 793):
 * ```
 * 0                   1                   2                   3
 * 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |          Source Port          |       Destination Port        |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |                        Sequence Number                        |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |                    Acknowledgment Number                      |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |  Data |       |C|E|U|A|P|R|S|F|                               |
 * | Offset| Rsrvd |W|C|R|C|S|S|Y|I|            Window             |
 * |       |       |R|E|G|K|H|T|N|N|                               |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |           Checksum            |         Urgent Pointer        |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * ```
 */
data class TcpHeader(
    val sourcePort: Int,
    val destinationPort: Int,
    val sequenceNumber: Long,
    val acknowledgmentNumber: Long,
    /** TCP header length in bytes (data offset × 4) */
    val headerLength: Int,
    /** Raw flags byte */
    val flags: Int,
    val windowSize: Int,
    val checksum: Int,
    val urgentPointer: Int,
) {
    companion object {
        // Flag bit masks
        const val FLAG_FIN = 0x01
        const val FLAG_SYN = 0x02
        const val FLAG_RST = 0x04
        const val FLAG_PSH = 0x08
        const val FLAG_ACK = 0x10
        const val FLAG_URG = 0x20

        /**
         * Parse a TCP header from a raw packet, starting at the given offset.
         *
         * @param packet Full raw packet bytes.
         * @param offset Byte offset where the TCP header starts (after IP header).
         * @return Parsed [TcpHeader], or `null` if insufficient data.
         */
        fun parse(packet: ByteArray, offset: Int): TcpHeader? {
            // Minimum TCP header is 20 bytes
            if (packet.size < offset + 20) return null

            val buf = ByteBuffer.wrap(packet, offset, packet.size - offset)

            val srcPort = buf.short.toInt() and 0xFFFF
            val dstPort = buf.short.toInt() and 0xFFFF
            val seqNum = buf.int.toLong() and 0xFFFFFFFFL
            val ackNum = buf.int.toLong() and 0xFFFFFFFFL

            val dataOffsetAndFlags = buf.short.toInt() and 0xFFFF
            val dataOffset = (dataOffsetAndFlags ushr 12) and 0x0F
            val headerLen = dataOffset * 4
            val flags = dataOffsetAndFlags and 0x3F

            val window = buf.short.toInt() and 0xFFFF
            val checksum = buf.short.toInt() and 0xFFFF
            val urgentPointer = buf.short.toInt() and 0xFFFF

            return TcpHeader(
                sourcePort = srcPort,
                destinationPort = dstPort,
                sequenceNumber = seqNum,
                acknowledgmentNumber = ackNum,
                headerLength = headerLen,
                flags = flags,
                windowSize = window,
                checksum = checksum,
                urgentPointer = urgentPointer,
            )
        }
    }

    /** Is the SYN flag set? */
    val isSyn: Boolean get() = (flags and FLAG_SYN) != 0

    /** Is the ACK flag set? */
    val isAck: Boolean get() = (flags and FLAG_ACK) != 0

    /** Is the RST flag set? */
    val isRst: Boolean get() = (flags and FLAG_RST) != 0

    /** Is the FIN flag set? */
    val isFin: Boolean get() = (flags and FLAG_FIN) != 0

    /** Is the PSH flag set? */
    val isPsh: Boolean get() = (flags and FLAG_PSH) != 0
}
