package com.threatzy.app.vpn

import java.io.FileInputStream
import java.nio.ByteBuffer

/**
 * Reads raw IP packets from the TUN interface's FileInputStream.
 *
 * Wraps the TUN file descriptor input stream and provides
 * a convenient read method that fills a ByteBuffer.
 *
 * @param inputStream FileInputStream from `vpnInterface.fileDescriptor`.
 */
class PacketReader(
    private val inputStream: FileInputStream,
) {
    companion object {
        /** Buffer size — 32KB accommodates jumbo frames */
        const val BUFFER_SIZE = 32 * 1024
    }

    private val buffer = ByteBuffer.allocate(BUFFER_SIZE)

    /**
     * Read a single packet from the TUN interface.
     *
     * This is a blocking call — it will wait until a packet is available.
     *
     * @return Raw packet bytes, or `null` if the stream was closed or
     *         an error occurred.
     */
    fun readPacket(): ByteArray? {
        return try {
            buffer.clear()
            val length = inputStream.read(buffer.array())
            if (length > 0) {
                val packet = ByteArray(length)
                System.arraycopy(buffer.array(), 0, packet, 0, length)
                packet
            } else {
                null
            }
        } catch (e: Exception) {
            null
        }
    }

    /**
     * Close the input stream.
     */
    fun close() {
        try {
            inputStream.close()
        } catch (_: Exception) {
        }
    }
}
