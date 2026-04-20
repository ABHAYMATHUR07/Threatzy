package com.threatzy.app.packet

import java.net.InetAddress
import java.nio.ByteBuffer

/**
 * Parsed representation of an IPv4 or IPv6 header.
 *
 * This parser reads only L3 metadata — no payload inspection.
 */
data class IpHeader(
    /** 4 or 6 */
    val version: Int,
    /** Total packet length in bytes (including header) */
    val totalLength: Int,
    /** Next-layer protocol: TCP=6, UDP=17, ICMPv4=1, ICMPv6=58 */
    val protocol: Int,
    /** Source IP address */
    val sourceAddress: InetAddress,
    /** Destination IP address */
    val destinationAddress: InetAddress,
    /** Byte offset where the transport-layer payload begins */
    val headerLength: Int,
    /** Time-To-Live (IPv4) or Hop Limit (IPv6) */
    val ttl: Int,
) {
    companion object {
        const val PROTOCOL_TCP = 6
        const val PROTOCOL_UDP = 17
        const val PROTOCOL_ICMP = 1
        const val PROTOCOL_ICMPV6 = 58

        // IPv6 extension header "Next Header" values that need chaining
        private val IPV6_EXTENSION_HEADERS = setOf(0, 43, 44, 51, 50, 60, 135)

        /**
         * Parse an IP header from a raw packet byte array.
         *
         * @param packet Raw packet bytes read from TUN interface.
         * @return Parsed [IpHeader], or `null` if the packet is malformed.
         */
        fun parse(packet: ByteArray): IpHeader? {
            if (packet.size < 20) return null

            val version = (packet[0].toInt() and 0xF0) ushr 4

            return when (version) {
                4 -> parseIPv4(packet)
                6 -> parseIPv6(packet)
                else -> null
            }
        }

        // ── IPv4 ─────────────────────────────────────────

        /**
         * IPv4 Header Format (RFC 791):
         * ```
         * 0                   1                   2                   3
         * 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
         * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         * |Version|  IHL  |    TOS        |         Total Length          |
         * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         * |         Identification        |Flags|     Fragment Offset     |
         * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         * |   TTL         |   Protocol    |       Header Checksum         |
         * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         * |                       Source Address                          |
         * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         * |                    Destination Address                        |
         * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         * ```
         */
        private fun parseIPv4(packet: ByteArray): IpHeader? {
            val ihl = packet[0].toInt() and 0x0F
            val headerLen = ihl * 4
            if (packet.size < headerLen) return null

            val buf = ByteBuffer.wrap(packet)

            val totalLength = buf.getShort(2).toInt() and 0xFFFF
            val ttl = buf.get(8).toInt() and 0xFF
            val protocol = buf.get(9).toInt() and 0xFF

            val srcBytes = ByteArray(4)
            System.arraycopy(packet, 12, srcBytes, 0, 4)
            val dstBytes = ByteArray(4)
            System.arraycopy(packet, 16, dstBytes, 0, 4)

            return IpHeader(
                version = 4,
                totalLength = totalLength,
                protocol = protocol,
                sourceAddress = InetAddress.getByAddress(srcBytes),
                destinationAddress = InetAddress.getByAddress(dstBytes),
                headerLength = headerLen,
                ttl = ttl,
            )
        }

        // ── IPv6 ─────────────────────────────────────────

        /**
         * IPv6 Fixed Header (40 bytes, RFC 2460):
         * ```
         * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         * |Version| Traffic Class |           Flow Label                  |
         * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         * |         Payload Length        |  Next Header  |   Hop Limit   |
         * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         * |                         Source Address (128 bits)             |
         * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         * |                      Destination Address (128 bits)           |
         * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         * ```
         */
        private fun parseIPv6(packet: ByteArray): IpHeader? {
            if (packet.size < 40) return null

            val buf = ByteBuffer.wrap(packet)
            val payloadLength = buf.getShort(4).toInt() and 0xFFFF
            var nextHeader = buf.get(6).toInt() and 0xFF
            val hopLimit = buf.get(7).toInt() and 0xFF

            val srcBytes = ByteArray(16)
            System.arraycopy(packet, 8, srcBytes, 0, 16)
            val dstBytes = ByteArray(16)
            System.arraycopy(packet, 24, dstBytes, 0, 16)

            // Walk extension headers to find the actual transport protocol
            var offset = 40
            while (nextHeader in IPV6_EXTENSION_HEADERS && offset + 2 <= packet.size) {
                val extNextHeader = packet[offset].toInt() and 0xFF
                val extLength = (packet[offset + 1].toInt() and 0xFF + 1) * 8
                offset += extLength
                nextHeader = extNextHeader
            }

            return IpHeader(
                version = 6,
                totalLength = 40 + payloadLength,
                protocol = nextHeader,
                sourceAddress = InetAddress.getByAddress(srcBytes),
                destinationAddress = InetAddress.getByAddress(dstBytes),
                headerLength = offset,
                ttl = hopLimit,
            )
        }
    }

    /** Convenience: is this a TCP packet? */
    val isTcp: Boolean get() = protocol == PROTOCOL_TCP

    /** Convenience: is this a UDP packet? */
    val isUdp: Boolean get() = protocol == PROTOCOL_UDP

    /** Source IP as a human-readable string */
    val sourceIp: String get() = sourceAddress.hostAddress ?: ""

    /** Destination IP as a human-readable string */
    val destinationIp: String get() = destinationAddress.hostAddress ?: ""
}
