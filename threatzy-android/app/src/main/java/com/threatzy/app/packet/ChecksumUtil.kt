package com.threatzy.app.packet

import java.nio.ByteBuffer

/**
 * IP and TCP checksum calculation utilities.
 *
 * Used for:
 *   - Validating incoming packet checksums
 *   - Recalculating checksums for forged TCP RST packets
 *
 * Both IPv4 and TCP use the same one's complement checksum algorithm.
 */
object ChecksumUtil {

    /**
     * Compute the standard Internet checksum (one's complement of the
     * one's complement sum of 16-bit words) over a byte range.
     *
     * @param data The byte array to checksum.
     * @param offset Start offset within [data].
     * @param length Number of bytes to include.
     * @return 16-bit checksum value.
     */
    fun computeChecksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length

        // Sum 16-bit words
        while (i + 1 < end) {
            val word = ((data[i].toInt() and 0xFF) shl 8) or
                    (data[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }

        // If odd number of bytes, pad the last byte with zero
        if (i < end) {
            sum += (data[i].toInt() and 0xFF) shl 8
        }

        // Fold 32-bit sum to 16 bits
        while ((sum shr 16) > 0) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }

        return (sum.toInt().inv()) and 0xFFFF
    }

    /**
     * Recalculate the IPv4 header checksum in-place.
     *
     * @param packet Full packet byte array.
     * @param ipHeaderLength Length of the IPv4 header in bytes.
     */
    fun updateIpChecksum(packet: ByteArray, ipHeaderLength: Int) {
        // Zero out the existing checksum field (bytes 10-11)
        packet[10] = 0
        packet[11] = 0

        val checksum = computeChecksum(packet, 0, ipHeaderLength)

        // Write the new checksum (big-endian)
        packet[10] = ((checksum shr 8) and 0xFF).toByte()
        packet[11] = (checksum and 0xFF).toByte()
    }

    /**
     * Recalculate the TCP checksum in-place using the pseudo-header.
     *
     * The TCP checksum covers:
     *   1. A pseudo-header (src IP, dst IP, zero, protocol, TCP length)
     *   2. The entire TCP segment (header + payload)
     *
     * @param packet Full packet byte array.
     * @param ipHeaderLength Length of the IP header in bytes.
     * @param isIpv6 Whether this is an IPv6 packet.
     */
    fun updateTcpChecksum(packet: ByteArray, ipHeaderLength: Int, isIpv6: Boolean = false) {
        val tcpOffset = ipHeaderLength
        val tcpLength = packet.size - tcpOffset

        // Zero out existing TCP checksum (bytes 16-17 of TCP header)
        if (packet.size < tcpOffset + 18) return
        packet[tcpOffset + 16] = 0
        packet[tcpOffset + 17] = 0

        // Build pseudo-header + TCP segment for checksum calculation
        val pseudoHeader: ByteArray

        if (isIpv6) {
            // IPv6 pseudo-header: src (16B) + dst (16B) + TCP length (4B) + zeros (3B) + next header (1B)
            pseudoHeader = ByteArray(40)
            // Source address (bytes 8-23 of IPv6 header)
            System.arraycopy(packet, 8, pseudoHeader, 0, 16)
            // Destination address (bytes 24-39 of IPv6 header)
            System.arraycopy(packet, 24, pseudoHeader, 16, 16)
            // TCP length (4 bytes, big-endian)
            val lenBuf = ByteBuffer.allocate(4).putInt(tcpLength)
            System.arraycopy(lenBuf.array(), 0, pseudoHeader, 32, 4)
            // Next header = TCP (6)
            pseudoHeader[39] = 6
        } else {
            // IPv4 pseudo-header: src (4B) + dst (4B) + zero (1B) + protocol (1B) + TCP length (2B)
            pseudoHeader = ByteArray(12)
            // Source address (bytes 12-15)
            System.arraycopy(packet, 12, pseudoHeader, 0, 4)
            // Destination address (bytes 16-19)
            System.arraycopy(packet, 16, pseudoHeader, 4, 4)
            // Zero
            pseudoHeader[8] = 0
            // Protocol = TCP (6)
            pseudoHeader[9] = 6
            // TCP length (2 bytes, big-endian)
            pseudoHeader[10] = ((tcpLength shr 8) and 0xFF).toByte()
            pseudoHeader[11] = (tcpLength and 0xFF).toByte()
        }

        // Combine pseudo-header + TCP segment
        val combined = ByteArray(pseudoHeader.size + tcpLength)
        System.arraycopy(pseudoHeader, 0, combined, 0, pseudoHeader.size)
        System.arraycopy(packet, tcpOffset, combined, pseudoHeader.size, tcpLength)

        val checksum = computeChecksum(combined, 0, combined.size)

        // Write checksum back into the packet
        packet[tcpOffset + 16] = ((checksum shr 8) and 0xFF).toByte()
        packet[tcpOffset + 17] = (checksum and 0xFF).toByte()
    }
}
