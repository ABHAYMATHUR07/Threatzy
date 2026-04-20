package com.threatzy.app.engine
import com.threatzy.app.packet.DnsParser
import com.threatzy.app.packet.IpHeader
import com.threatzy.app.packet.TcpHeader
import com.threatzy.app.packet.TlsSniParser
import com.threatzy.app.packet.UdpHeader
/**
 * Core decision engine.
 */
class ThreatMatcher(
    private val bloomFilter: BloomFilterManager,
    private val radixTree: RadixTree,
) {
    /** Result of a threat match evaluation. */
    data class MatchResult(
        val verdict: Verdict,
        val destinationIp: String,
        val domain: String? = null,
        val matchedOn: MatchType = MatchType.NONE,
    )
    enum class Verdict { ALLOW, BLOCK }
    enum class MatchType { IP, DOMAIN, NONE }
    /**
     * Evaluate a raw packet against the threat database.
     */
    fun evaluate(packet: ByteArray): MatchResult? {
        val ipHeader = IpHeader.parse(packet) ?: return null
        val dstIp = ipHeader.destinationIp
        var domain: String? = null
        if (ipHeader.isUdp) {
            val udpHeader = UdpHeader.parse(packet, ipHeader.headerLength)
            if (udpHeader != null && udpHeader.isDns) {
                val dnsPayloadOffset = ipHeader.headerLength + UdpHeader.HEADER_SIZE
                domain = DnsParser.extractQName(packet, dnsPayloadOffset)
            }
        } else if (ipHeader.isTcp) {
            val tcpHeader = TcpHeader.parse(packet, ipHeader.headerLength)
            if (tcpHeader != null && tcpHeader.destinationPort == 443) {
                val tcpPayloadOffset = ipHeader.headerLength + tcpHeader.headerLength
                if (tcpPayloadOffset < packet.size) {
                    domain = TlsSniParser.extractSni(packet, tcpPayloadOffset)
                }
            }
        }
        val normalizedDomain = domain?.lowercase()?.trimEnd('.')
        
        // Domains use suffix matching, so we check Radix tree directly
        // because the Bloom filter only contains exact base domains.
        if (normalizedDomain != null) {
            
            if (radixTree.lookupDomain(normalizedDomain)) {
                return MatchResult(
                    verdict = Verdict.BLOCK,
                    destinationIp = dstIp,
                    domain = normalizedDomain,
                    matchedOn = MatchType.DOMAIN,
                )
            }
        }
        
        // Use RadixTree directly for IP/CIDR to support subnet matching
        if (radixTree.lookupIp(dstIp)) {
            return MatchResult(
                verdict = Verdict.BLOCK,
                destinationIp = dstIp,
                domain = normalizedDomain,
                matchedOn = MatchType.IP,
            )
        }
        return MatchResult(
            verdict = Verdict.ALLOW,
            destinationIp = dstIp,
            domain = normalizedDomain,
            matchedOn = MatchType.NONE,
        )
    }
}