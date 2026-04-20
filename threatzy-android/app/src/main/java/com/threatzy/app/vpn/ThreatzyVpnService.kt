package com.threatzy.app.vpn

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import com.threatzy.app.data.local.ThreatDatabase
import com.threatzy.app.engine.BloomFilterManager
import com.threatzy.app.engine.RadixTree
import com.threatzy.app.engine.TcpRstForger
import com.threatzy.app.engine.ThreatMatcher
import com.threatzy.app.engine.AlertManager
import com.threatzy.app.engine.WhitelistCache
import com.threatzy.app.packet.IpHeader
import com.threatzy.app.packet.TcpHeader
import com.threatzy.app.packet.UdpHeader
import com.threatzy.app.sync.DeltaApplier
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.launch
/**
 * Threatzy VPN Service — DNS-based threat detection.
 *
 * Architecture:
 *   Only DNS traffic (UDP port 53 to 8.8.8.8 / 8.8.4.4) is routed
 *   through the TUN interface. All other traffic bypasses the VPN
 *   and goes directly to the network — so internet always works.
 *
 * How it blocks threats:
 *   1. App makes a DNS query → routed through TUN
 *   2. We parse the DNS query → extract the domain name
 *   3. Check domain against Bloom Filter → Radix Tree
 *   4. If blocked → send back a DNS response pointing to 0.0.0.0
 *   5. If allowed → forward to real DNS, check resolved IP,
 *      return real response or block if IP is malicious
 *
 * This approach works reliably because:
 *   - Only UDP DNS packets enter the TUN (simple to proxy)
 *   - No TCP state machine needed
 *   - Internet works normally for all non-DNS traffic
 */
class ThreatzyVpnService : VpnService() {

    companion object {
        private const val TAG = "ThreatzyVPN"
        const val ACTION_START = "com.threatzy.app.vpn.START"
        const val ACTION_STOP = "com.threatzy.app.vpn.STOP"

        private const val VPN_ADDRESS = "10.0.0.2"
        private const val VPN_PREFIX_LENGTH = 32
        private const val DNS_SERVER_1 = "8.8.8.8"
        private const val DNS_SERVER_2 = "8.8.4.4"
        private const val VPN_MTU = 1500
        private const val BUFFER_SIZE = 32 * 1024
    }

    // ── State ────────────────────────────────────────────
    private var vpnInterface: ParcelFileDescriptor? = null
    private val isRunning = AtomicBoolean(false)
    private var vpnThread: Thread? = null
    private var tunInput: FileInputStream? = null
    private var tunOutput: FileOutputStream? = null

    // ── Threat Engine ────────────────────────────────────
    private lateinit var bloomFilter: BloomFilterManager
    private lateinit var radixTree: RadixTree
    private lateinit var threatMatcher: ThreatMatcher
    private lateinit var alertManager: AlertManager

    // ── Statistics ───────────────────────────────────────
    val packetsScanned = AtomicLong(0)
    val packetsBlocked = AtomicLong(0)
    val packetsForwarded = AtomicLong(0)

    override fun onCreate() {
        super.onCreate()
        bloomFilter = BloomFilterManager()
        radixTree = RadixTree()
        threatMatcher = ThreatMatcher(bloomFilter, radixTree)
        alertManager = AlertManager(applicationContext)
        
        // Load all IOCs from Room DB into memory
        loadIocsFromDatabase()
        
        // Load Whitelist
        kotlinx.coroutines.GlobalScope.launch {
            try {
                val db = ThreatDatabase.getInstance(applicationContext)
                val whitelist = db.whitelistDao().getAll()
                whitelist.forEach { WhitelistCache.trustedHosts.add(it.value) }
            } catch (e: Exception) {
                Log.e(TAG, "Failed to load whitelist", e)
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                START_NOT_STICKY
            }
            else -> {
                startVpn()
                START_STICKY
            }
        }
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    // ═══════════════════════════════════════════════════════
    // VPN Lifecycle
    // ═══════════════════════════════════════════════════════

    private fun startVpn() {
        if (isRunning.get()) {
            Log.w(TAG, "VPN already running")
            return
        }

        try {
            vpnInterface = createTunInterface()
            if (vpnInterface == null) {
                Log.e(TAG, "Failed to create TUN interface")
                return
            }

            val fd = vpnInterface!!.fileDescriptor
            tunInput = FileInputStream(fd)
            tunOutput = FileOutputStream(fd)

            isRunning.set(true)
            VpnStats.isActive.set(true)

            vpnThread = Thread(::dnsInterceptLoop, "Threatzy-DNS-Loop").also { it.start() }
            Log.i(TAG, "VPN started — DNS interception active")

        } catch (e: Exception) {
            Log.e(TAG, "Failed to start VPN", e)
            stopVpn()
        }
    }

    private fun stopVpn() {
        isRunning.set(false)
        VpnStats.isActive.set(false)

        vpnThread?.interrupt()
        vpnThread = null

        tunInput?.close()
        tunInput = null
        tunOutput?.close()
        tunOutput = null

        vpnInterface?.close()
        vpnInterface = null

        Log.i(TAG, "VPN stopped. Stats: scanned=${packetsScanned.get()}, " +
                "blocked=${packetsBlocked.get()}, forwarded=${packetsForwarded.get()}")
    }

    // ═══════════════════════════════════════════════════════
    // TUN Interface Setup — DNS-only routing
    // ═══════════════════════════════════════════════════════

    private fun extractHost(input: String): String {
        return try {
            val withScheme = if (!input.startsWith("http://") && !input.startsWith("https://")) {
                "http://$input"
            } else {
                input
            }
            java.net.URI(withScheme).host ?: input
        } catch (e: Exception) {
            input
        }
    }

    private fun createTunInterface(): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("Threatzy")
            .setMtu(VPN_MTU)
            .addAddress(VPN_ADDRESS, VPN_PREFIX_LENGTH)
            // Route ONLY the DNS server IPs through TUN
            // All other traffic goes directly to the real network
            .addRoute(DNS_SERVER_1, 32)
            .addRoute(DNS_SERVER_2, 32)
            .addDnsServer(DNS_SERVER_1)
            .addDnsServer(DNS_SERVER_2)

        // Add malicious IPs from DB as routes so direct DB connections hit the VPN
        try {
            val db = ThreatDatabase.getInstance(applicationContext)
            val allIocs = db.iocDao().getAllActiveSync()
            for (ioc in allIocs) {
                if (ioc.type == "ip") {
                    try { builder.addRoute(ioc.value, 32) } catch (_: Exception) {}
                } else if (ioc.type == "cidr") {
                    try {
                        val parts = ioc.value.split("/")
                        if (parts.size == 2) {
                            builder.addRoute(parts[0], parts[1].toInt())
                        }
                    } catch (_: Exception) {}
                } else if (ioc.type == "url") {
                    try {
                        val host = extractHost(ioc.value)
                        val isIp = android.util.Patterns.IP_ADDRESS.matcher(host).matches()
                        if (isIp) {
                            builder.addRoute(host, 32)
                        }
                    } catch (_: Exception) {}
                }
            }
            Log.i(TAG, "Added malicious routes to TUN interface")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to load routes", e)
        }

        // Exclude our own app to prevent loops
        try {
            builder.addDisallowedApplication(packageName)
        } catch (e: Exception) {
            Log.w(TAG, "Could not exclude own package", e)
        }

        return builder.establish()
    }

    // ═══════════════════════════════════════════════════════
    // DNS Intercept Loop
    // ═══════════════════════════════════════════════════════

    /**
     * Main loop: reads DNS packets from TUN, evaluates them,
     * and either blocks or forwards to the real DNS server.
     */
    private fun dnsInterceptLoop() {
        Log.i(TAG, "DNS intercept loop started")

        val buffer = ByteBuffer.allocate(BUFFER_SIZE)

        try {
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                buffer.clear()
                val length = tunInput?.read(buffer.array()) ?: -1
                if (length <= 0) {
                    Thread.sleep(10)
                    continue
                }

                val packet = ByteArray(length)
                System.arraycopy(buffer.array(), 0, packet, 0, length)

                packetsScanned.incrementAndGet()
                VpnStats.dnsQueriesScanned.incrementAndGet()

                // Parse IP header
                val ipHeader = IpHeader.parse(packet) ?: continue

                // We ONLY intercept UDP DNS requests (Port 53) and any traffic directed to Blocked IPs.
                // If it is not UDP DNS, we proceed to threat evaluation so it gets blocked.
                var isDns = false
                var domain: String? = null
                var udp: UdpHeader? = null

                if (ipHeader.isUdp) {
                    val parsedUdp = UdpHeader.parse(packet, ipHeader.headerLength)
                    if (parsedUdp != null && parsedUdp.destinationPort == 53) {
                        isDns = true
                        udp = parsedUdp
                        val dnsPayloadOffset = ipHeader.headerLength + UdpHeader.HEADER_SIZE
                        if (dnsPayloadOffset < packet.size) {
                            domain = extractDomainFromDns(packet.copyOfRange(dnsPayloadOffset, packet.size))
                        }
                    }
                }

                if (isDns && domain != null) {
                    Log.d(TAG, "DNS query: $domain → ${ipHeader.destinationIp}")
                }

                // ── Threat check ─────────────────────────
                val isWhitelisted = WhitelistCache.trustedHosts.contains(ipHeader.destinationIp) ||
                                  (domain != null && WhitelistCache.trustedHosts.contains(domain))

                val result = if (isWhitelisted) {
                    ThreatMatcher.MatchResult(ThreatMatcher.Verdict.ALLOW, ipHeader.destinationIp, domain, ThreatMatcher.MatchType.NONE)
                } else {
                    threatMatcher.evaluate(packet)
                }

                val isBlocked = result?.verdict == ThreatMatcher.Verdict.BLOCK

                if (isBlocked) {
                    val interceptTarget = domain ?: ipHeader.destinationIp
                    alertManager.reportThreat(interceptTarget)
                    
                    packetsBlocked.incrementAndGet()
                    if (isDns) {
                        VpnStats.dnsQueriesBlocked.incrementAndGet()
                        Log.d(TAG, "BLOCKED DNS: $domain (${result?.matchedOn})")
                        
                        VpnStats.addEvent(VpnStats.DnsEvent(
                            timestamp = System.currentTimeMillis(),
                            domain = domain ?: "unknown",
                            blocked = true,
                            matchType = result?.matchedOn?.name ?: "DOMAIN",
                        ))
                    
                        val dnsPayloadOffset = ipHeader.headerLength + UdpHeader.HEADER_SIZE
                        val dnsPayload = packet.copyOfRange(dnsPayloadOffset, packet.size)
                        val blockedResponse = buildBlockedDnsResponse(dnsPayload)
                        if (blockedResponse != null && udp != null) {
                            val responsePacket = buildUdpResponse(
                                srcIp = ipHeader.destinationIp,
                                srcPort = 53,
                                dstIp = ipHeader.sourceIp,
                                dstPort = udp.sourcePort,
                                payload = blockedResponse,
                            )
                            synchronized(this) {
                                tunOutput?.write(responsePacket)
                                tunOutput?.flush()
                            }
                        }
                    } else if (ipHeader.isTcp) {
                        Log.d(TAG, "BLOCKED TCP Connection: ${ipHeader.destinationIp}")
                        val rstPacket = TcpRstForger.forgeRst(packet)
                        if (rstPacket != null) {
                            synchronized(this) {
                                tunOutput?.write(rstPacket)
                                tunOutput?.flush()
                            }
                        }
                    }
                } else {
                    // Allow: forward DNS query to real DNS server
                    if (isDns && udp != null) {
                        packetsForwarded.incrementAndGet()
                        VpnStats.dnsQueriesForwarded.incrementAndGet()
                        val dnsPayloadOffset = ipHeader.headerLength + UdpHeader.HEADER_SIZE
                        val dnsPayload = packet.copyOfRange(dnsPayloadOffset, packet.size)
                        forwardDnsQuery(
                            dnsPayload = dnsPayload,
                            originalPacket = packet,
                            ipHeader = ipHeader,
                            srcPort = udp.sourcePort,
                            dstIp = ipHeader.destinationIp,
                            domain = domain,
                        )
                    }
                }
            }
        } catch (e: InterruptedException) {
            Log.i(TAG, "DNS loop interrupted")
        } catch (e: Exception) {
            Log.e(TAG, "DNS loop error", e)
        } finally {
            Log.i(TAG, "DNS intercept loop ended")
        }
    }

    // ═══════════════════════════════════════════════════════
    // DNS Forwarding
    // ═══════════════════════════════════════════════════════

    /**
     * Forward a DNS query to the real DNS server via a protected socket,
     * get the response, and write it back to TUN as an IP packet.
     */
    private fun forwardDnsQuery(
        dnsPayload: ByteArray,
        originalPacket: ByteArray,
        ipHeader: IpHeader,
        srcPort: Int,
        dstIp: String,
        domain: String? = null,
    ) {
        try {
            val socket = DatagramSocket()
            protect(socket) // CRITICAL: bypass VPN to reach real DNS

            val dnsServer = InetAddress.getByName(dstIp)
            val outPacket = DatagramPacket(dnsPayload, dnsPayload.size, dnsServer, 53)
            socket.soTimeout = 5000
            socket.send(outPacket)

            // Receive DNS response
            val responseBuf = ByteArray(BUFFER_SIZE)
            val responsePacket = DatagramPacket(responseBuf, responseBuf.size)
            socket.receive(responsePacket)
            socket.close()

            val responseData = responseBuf.copyOfRange(0, responsePacket.length)

            // Check resolved IPs against threat database
            val resolvedIps = extractResolvedIps(responseData)
            var blocked = false
            for (ip in resolvedIps) {
                if (WhitelistCache.trustedHosts.contains(ip)) continue
                
                // Use RadixTree directly to correctly match CIDR blocks
                if (radixTree.lookupIp(ip)) {
                    blocked = true
                    
                    val interceptTarget = domain ?: ip
                    alertManager.reportThreat(interceptTarget)
                    
                    packetsBlocked.incrementAndGet()
                    VpnStats.dnsQueriesBlocked.incrementAndGet()
                    packetsForwarded.decrementAndGet()
                    VpnStats.dnsQueriesForwarded.decrementAndGet()
                    Log.d(TAG, "BLOCKED resolved IP: $ip for domain: $domain")
                    break
                }
            }

            // Log event to VpnStats
            VpnStats.addEvent(VpnStats.DnsEvent(
                timestamp = System.currentTimeMillis(),
                domain = domain ?: "unknown",
                resolvedIps = resolvedIps,
                blocked = blocked,
                matchType = if (blocked) "IP" else "NONE",
            ))

            // Build the IP+UDP response packet for TUN
            val tunResponse = if (blocked) {
                // Return a blocked DNS response instead
                val blockedDns = buildBlockedDnsResponse(dnsPayload)
                if (blockedDns != null) {
                    buildUdpResponse(
                        srcIp = dstIp,
                        srcPort = 53,
                        dstIp = ipHeader.sourceIp,
                        dstPort = srcPort,
                        payload = blockedDns,
                    )
                } else null
            } else {
                buildUdpResponse(
                    srcIp = dstIp,
                    srcPort = 53,
                    dstIp = ipHeader.sourceIp,
                    dstPort = srcPort,
                    payload = responseData,
                )
            }

            if (tunResponse != null) {
                synchronized(this) {
                    tunOutput?.write(tunResponse)
                    tunOutput?.flush()
                }
            }

        } catch (e: Exception) {
            Log.d(TAG, "DNS forward error: ${e.message}")
        }
    }

    // ═══════════════════════════════════════════════════════
    // DNS Parsing Helpers
    // ═══════════════════════════════════════════════════════

    /**
     * Extract the queried domain name from raw DNS payload.
     * DNS QNAME format: sequence of length-prefixed labels, terminated by 0.
     * Example: 03 77 77 77 06 67 6f 6f 67 6c 65 03 63 6f 6d 00
     *          = www.google.com
     */
    private fun extractDomainFromDns(dnsPayload: ByteArray): String? {
        if (dnsPayload.size < 12) return null // DNS header is 12 bytes

        val sb = StringBuilder()
        var offset = 12 // Skip DNS header

        while (offset < dnsPayload.size) {
            val labelLen = dnsPayload[offset].toInt() and 0xFF
            if (labelLen == 0) break
            if (offset + 1 + labelLen > dnsPayload.size) break

            if (sb.isNotEmpty()) sb.append('.')
            for (i in 0 until labelLen) {
                sb.append(dnsPayload[offset + 1 + i].toInt().toChar())
            }
            offset += 1 + labelLen
        }

        return if (sb.isNotEmpty()) sb.toString() else null
    }

    /**
     * Extract resolved A-record IPs from a DNS response.
     */
    private fun extractResolvedIps(dnsResponse: ByteArray): List<String> {
        val ips = mutableListOf<String>()
        if (dnsResponse.size < 12) return ips

        val buf = ByteBuffer.wrap(dnsResponse)
        val qdCount = buf.getShort(4).toInt() and 0xFFFF
        val anCount = buf.getShort(6).toInt() and 0xFFFF

        // Skip header
        var offset = 12

        // Skip questions
        for (i in 0 until qdCount) {
            while (offset < dnsResponse.size) {
                val len = dnsResponse[offset].toInt() and 0xFF
                if (len == 0) { offset++; break }
                if ((len and 0xC0) == 0xC0) { offset += 2; break }
                offset += 1 + len
            }
            offset += 4 // QTYPE + QCLASS
        }

        // Parse answers
        for (i in 0 until anCount) {
            if (offset + 12 > dnsResponse.size) break

            // Skip name (could be pointer or labels)
            val nameFlag = dnsResponse[offset].toInt() and 0xFF
            if ((nameFlag and 0xC0) == 0xC0) {
                offset += 2 // Pointer
            } else {
                while (offset < dnsResponse.size) {
                    val len = dnsResponse[offset].toInt() and 0xFF
                    if (len == 0) { offset++; break }
                    offset += 1 + len
                }
            }

            if (offset + 10 > dnsResponse.size) break

            val rType = ((dnsResponse[offset].toInt() and 0xFF) shl 8) or
                    (dnsResponse[offset + 1].toInt() and 0xFF)
            val rdLength = ((dnsResponse[offset + 8].toInt() and 0xFF) shl 8) or
                    (dnsResponse[offset + 9].toInt() and 0xFF)
            offset += 10

            if (rType == 1 && rdLength == 4 && offset + 4 <= dnsResponse.size) {
                // A record (IPv4)
                val ip = "${dnsResponse[offset].toInt() and 0xFF}." +
                        "${dnsResponse[offset + 1].toInt() and 0xFF}." +
                        "${dnsResponse[offset + 2].toInt() and 0xFF}." +
                        "${dnsResponse[offset + 3].toInt() and 0xFF}"
                ips.add(ip)
            }

            offset += rdLength
        }

        return ips
    }

    /**
     * Build a DNS response that resolves the query to 0.0.0.0 (sinkhole).
     * This effectively blocks the domain by giving it a dead IP.
     */
    private fun buildBlockedDnsResponse(queryPayload: ByteArray): ByteArray? {
        if (queryPayload.size < 12) return null

        // Copy the entire query
        val response = queryPayload.copyOf(queryPayload.size + 16) // room for answer

        // Set QR flag (response), set answer count = 1
        response[2] = (response[2].toInt() or 0x80).toByte() // QR = 1 (response)
        response[3] = (response[3].toInt() and 0xF0.toByte().toInt() or 0x00).toByte() // RCODE = 0
        response[6] = 0 // ANCOUNT high
        response[7] = 1 // ANCOUNT low = 1

        // Find end of question section
        var offset = 12
        while (offset < queryPayload.size) {
            val len = queryPayload[offset].toInt() and 0xFF
            if (len == 0) { offset++; break }
            offset += 1 + len
        }
        offset += 4 // Skip QTYPE + QCLASS

        // Append answer: pointer to name + A record = 0.0.0.0
        val answerStart = offset
        val answer = byteArrayOf(
            0xC0.toByte(), 0x0C, // Name pointer to offset 12 (start of QNAME)
            0x00, 0x01,          // TYPE = A
            0x00, 0x01,          // CLASS = IN
            0x00, 0x00, 0x00, 0x3C, // TTL = 60 seconds
            0x00, 0x04,          // RDLENGTH = 4
            0x00, 0x00, 0x00, 0x00, // RDATA = 0.0.0.0
        )

        val result = ByteArray(answerStart + answer.size)
        System.arraycopy(response, 0, result, 0, answerStart)
        System.arraycopy(answer, 0, result, answerStart, answer.size)

        // Fix response flags
        result[2] = (queryPayload[2].toInt() or 0x80).toByte()

        return result
    }

    // ═══════════════════════════════════════════════════════
    // IP Packet Construction
    // ═══════════════════════════════════════════════════════

    /**
     * Build a complete IPv4+UDP packet to write back to TUN.
     */
    private fun buildUdpResponse(
        srcIp: String, srcPort: Int,
        dstIp: String, dstPort: Int,
        payload: ByteArray,
    ): ByteArray {
        val srcAddr = InetAddress.getByName(srcIp).address
        val dstAddr = InetAddress.getByName(dstIp).address

        val udpLength = 8 + payload.size
        val totalLength = 20 + udpLength

        val packet = ByteArray(totalLength)
        val buf = ByteBuffer.wrap(packet)

        // ── IP Header (20 bytes) ─────────────────────────
        buf.put(0x45.toByte())          // Version=4, IHL=5
        buf.put(0.toByte())             // DSCP/ECN
        buf.putShort(totalLength.toShort())
        buf.putShort(0)                 // Identification
        buf.putShort(0x4000.toShort())  // Flags: Don't Fragment
        buf.put(64.toByte())            // TTL
        buf.put(17.toByte())            // Protocol = UDP
        buf.putShort(0)                 // Checksum (computed below)
        buf.put(srcAddr)
        buf.put(dstAddr)

        // ── UDP Header (8 bytes) ─────────────────────────
        buf.putShort(srcPort.toShort())
        buf.putShort(dstPort.toShort())
        buf.putShort(udpLength.toShort())
        buf.putShort(0)                 // UDP checksum (optional for IPv4)

        // ── Payload ──────────────────────────────────────
        buf.put(payload)

        // ── Compute IP checksum ──────────────────────────
        computeIpChecksum(packet)

        return packet
    }

    /**
     * Compute and write the IPv4 header checksum.
     */
    private fun computeIpChecksum(packet: ByteArray) {
        packet[10] = 0
        packet[11] = 0

        var sum = 0L
        for (i in 0 until 20 step 2) {
            sum += ((packet[i].toInt() and 0xFF) shl 8 or (packet[i + 1].toInt() and 0xFF)).toLong()
        }
        while (sum shr 16 != 0L) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        val checksum = sum.inv().toInt() and 0xFFFF
        packet[10] = (checksum shr 8).toByte()
        packet[11] = (checksum and 0xFF).toByte()
    }

    // ═══════════════════════════════════════════════════════
    // Public API
    // ═══════════════════════════════════════════════════════

    fun getBloomFilter(): BloomFilterManager = bloomFilter
    fun getRadixTree(): RadixTree = radixTree
    fun isActive(): Boolean = isRunning.get()

    /**
     * Load all active IOCs from Room DB into the in-memory
     * BloomFilter and RadixTree so the threat engine can match them.
     */
    private fun loadIocsFromDatabase() {
        kotlinx.coroutines.GlobalScope.launch {
            try {
                val repository = com.threatzy.app.data.repository.ThreatRepository(
                    applicationContext,
                    bloomFilter,
                    radixTree,
                    threatMatcher
                )
                repository.loadIntoMemory()
            } catch (e: Exception) {
                Log.e(TAG, "Failed to load IOCs from DB", e)
            }
        }
    }
}
