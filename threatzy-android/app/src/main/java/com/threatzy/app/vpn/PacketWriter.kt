package com.threatzy.app.vpn

import java.io.FileOutputStream

/**
 * Writes packets to the TUN interface or to the protected network.
 *
 * Two output channels:
 *   1. **TUN output** — Write forged RST packets back to the TUN interface,
 *      so they reach the local app as if from the remote server.
 *   2. **Network output** — Forward clean packets to the actual network
 *      through the protected socket.
 *
 * @param tunOutputStream FileOutputStream from the TUN `fileDescriptor`.
 */
class PacketWriter(
    private val tunOutputStream: FileOutputStream,
) {
    /**
     * Write a packet to the TUN interface.
     *
     * Used for:
     *   - Forwarding clean packets back to the device (from network responses)
     *   - Injecting forged TCP RST packets back to the local app
     *
     * @param packet Raw packet bytes to write.
     * @return `true` if written successfully, `false` on error.
     */
    fun writeToTun(packet: ByteArray): Boolean {
        return try {
            tunOutputStream.write(packet)
            tunOutputStream.flush()
            true
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Write a batch of packets to the TUN interface.
     *
     * @param packets List of raw packet byte arrays.
     * @return Number of packets successfully written.
     */
    fun writeBatchToTun(packets: List<ByteArray>): Int {
        var written = 0
        for (packet in packets) {
            if (writeToTun(packet)) written++
        }
        return written
    }

    /**
     * Close the output stream.
     */
    fun close() {
        try {
            tunOutputStream.close()
        } catch (_: Exception) {
        }
    }
}
