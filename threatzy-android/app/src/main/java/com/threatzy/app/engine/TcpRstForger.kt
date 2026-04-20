package com.threatzy.app.engine

import com.threatzy.app.packet.ChecksumUtil
import com.threatzy.app.packet.IpHeader
import com.threatzy.app.packet.TcpHeader
import java.nio.ByteBuffer

/**
 * TCP RST Packet Forger.
 *
 * When a malicious TCP connection is blocked, simply dropping
 * the packet causes the local app (e.g. Chrome) to endlessly
 * retry, draining battery. A forged TCP RST tells the app
 * that the connection was rejected, so it stops immediately.
 *
 * The forged RST packet has:
 *   - Source ↔ Destination IPs swapped
 *   - Source ↔ Destination ports swapped
 *   - SEQ = original ACK number (so the local stack accepts it)
 *   - ACK = original SEQ + payload length
 *   - RST flag = 1, window = 0
 *   - Recalculated IP and TCP checksums
 *
 * This packet is written back to the TUN interface's output stream,
 * so it reaches the local app as if it came from the remote server.
 */
object TcpRstForger {

    /**
     * Forge a TCP RST packet from an intercepted outgoing TCP packet.
     *
     * @param originalPacket The original outgoing packet that was blocked.
     * @return A forged RST packet byte array to write to the TUN output,
     *         or `null` if the packet could not be parsed.
     */
    fun forgeRst(originalPacket: ByteArray): ByteArray? {
        val ipHeader = IpHeader.parse(originalPacket) ?: return null
        if (!ipHeader.isTcp) return null

        val tcpHeader = TcpHeader.parse(originalPacket, ipHeader.headerLength) ?: return null

        return when (ipHeader.version) {
            4 -> forgeIpv4Rst(originalPacket, ipHeader, tcpHeader)
            6 -> forgeIpv6Rst(originalPacket, ipHeader, tcpHeader)
            else -> null
        }
    }

    // ── IPv4 RST ─────────────────────────────────────────

    private fun forgeIpv4Rst(
        original: ByteArray,
        ipHeader: IpHeader,
        tcpHeader: TcpHeader,
    ): ByteArray {
        // Minimal IPv4 (20B) + TCP (20B) = 40 bytes, no options or payload
        val packet = ByteArray(40)
        val buf = ByteBuffer.wrap(packet)

        // ── IPv4 Header (20 bytes) ───────────────────────

        // Version=4, IHL=5 (20 bytes)
        packet[0] = 0x45.toByte()
        // TOS = 0
        packet[1] = 0
        // Total length = 40
        buf.putShort(2, 40)
        // Identification = 0
        buf.putShort(4, 0)
        // Flags + Fragment offset = 0x4000 (Don't Fragment)
        buf.putShort(6, 0x4000.toShort())
        // TTL = 64
        packet[8] = 64
        // Protocol = TCP (6)
        packet[9] = 6

        // Source IP = original destination (swap)
        val origDstBytes = ipHeader.destinationAddress.address
        val origSrcBytes = ipHeader.sourceAddress.address
        System.arraycopy(origDstBytes, 0, packet, 12, 4)
        // Destination IP = original source (swap)
        System.arraycopy(origSrcBytes, 0, packet, 16, 4)

        // ── TCP Header (20 bytes, offset 20) ─────────────
        val tcpOff = 20

        // Source port = original destination port (swap)
        buf.putShort(tcpOff, tcpHeader.destinationPort.toShort())
        // Destination port = original source port (swap)
        buf.putShort(tcpOff + 2, tcpHeader.sourcePort.toShort())

        // Sequence number = original ACK number
        buf.putInt(tcpOff + 4, tcpHeader.acknowledgmentNumber.toInt())

        // ACK number = original SEQ + TCP payload length
        val tcpPayloadLen = ipHeader.totalLength - ipHeader.headerLength - tcpHeader.headerLength
        val newAck = tcpHeader.sequenceNumber + maxOf(tcpPayloadLen, 1).toLong()
        buf.putInt(tcpOff + 8, newAck.toInt())

        // Data offset (5 = 20 bytes) + RST+ACK flags
        // Upper nibble of byte 12 = data offset (5) shifted left 4
        // Lower 6 bits of byte 13 = flags (RST=0x04, ACK=0x10 → 0x14)
        packet[tcpOff + 12] = 0x50.toByte()  // data offset = 5
        packet[tcpOff + 13] = (TcpHeader.FLAG_RST or TcpHeader.FLAG_ACK).toByte()

        // Window = 0
        buf.putShort(tcpOff + 14, 0)

        // Checksum = 0 (will be recalculated)
        buf.putShort(tcpOff + 16, 0)
        // Urgent pointer = 0
        buf.putShort(tcpOff + 18, 0)

        // ── Recalculate checksums ────────────────────────
        ChecksumUtil.updateIpChecksum(packet, 20)
        ChecksumUtil.updateTcpChecksum(packet, 20, isIpv6 = false)

        return packet
    }

    // ── IPv6 RST ─────────────────────────────────────────

    private fun forgeIpv6Rst(
        original: ByteArray,
        ipHeader: IpHeader,
        tcpHeader: TcpHeader,
    ): ByteArray {
        // IPv6 (40B) + TCP (20B) = 60 bytes
        val packet = ByteArray(60)
        val buf = ByteBuffer.wrap(packet)

        // ── IPv6 Header (40 bytes) ───────────────────────

        // Version=6, Traffic Class=0, Flow Label=0
        packet[0] = 0x60.toByte()
        packet[1] = 0
        packet[2] = 0
        packet[3] = 0

        // Payload length = 20 (TCP header only, no payload)
        buf.putShort(4, 20)
        // Next header = TCP (6)
        packet[6] = 6
        // Hop limit = 64
        packet[7] = 64

        // Source address = original destination (swap)
        val origDstBytes = ipHeader.destinationAddress.address
        val origSrcBytes = ipHeader.sourceAddress.address
        System.arraycopy(origDstBytes, 0, packet, 8, 16)
        // Destination address = original source (swap)
        System.arraycopy(origSrcBytes, 0, packet, 24, 16)

        // ── TCP Header (20 bytes, offset 40) ─────────────
        val tcpOff = 40

        buf.putShort(tcpOff, tcpHeader.destinationPort.toShort())
        buf.putShort(tcpOff + 2, tcpHeader.sourcePort.toShort())

        buf.putInt(tcpOff + 4, tcpHeader.acknowledgmentNumber.toInt())

        val tcpPayloadLen = ipHeader.totalLength - ipHeader.headerLength - tcpHeader.headerLength
        val newAck = tcpHeader.sequenceNumber + maxOf(tcpPayloadLen, 1).toLong()
        buf.putInt(tcpOff + 8, newAck.toInt())

        packet[tcpOff + 12] = 0x50.toByte()
        packet[tcpOff + 13] = (TcpHeader.FLAG_RST or TcpHeader.FLAG_ACK).toByte()

        buf.putShort(tcpOff + 14, 0)
        buf.putShort(tcpOff + 16, 0)
        buf.putShort(tcpOff + 18, 0)

        // ── TCP checksum (IPv6 pseudo-header) ────────────
        ChecksumUtil.updateTcpChecksum(packet, 40, isIpv6 = true)

        return packet
    }
}
