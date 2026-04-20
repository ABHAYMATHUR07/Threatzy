package com.threatzy.app.vpn

import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Shared singleton for VPN statistics and DNS event logs.
 *
 * Written by: ThreatzyVpnService (from background thread)
 * Read by:    DashboardViewModel, LogsViewModel (from UI thread via polling)
 *
 * Thread-safe via atomic types and CopyOnWriteArrayList.
 */
object VpnStats {
    /** Whether the VPN is currently running */
    val isActive = AtomicBoolean(false)

    /** Total DNS queries intercepted */
    val dnsQueriesScanned = AtomicLong(0)

    /** DNS queries that were blocked */
    val dnsQueriesBlocked = AtomicLong(0)

    /** DNS queries forwarded (allowed) */
    val dnsQueriesForwarded = AtomicLong(0)

    /** Recent DNS events for the logs screen (max 500) */
    val dnsEvents = CopyOnWriteArrayList<DnsEvent>()

    /** Max events stored in memory */
    private const val MAX_EVENTS = 500

    /**
     * A DNS query event — either allowed or blocked.
     */
    data class DnsEvent(
        val timestamp: Long,
        val domain: String,
        val resolvedIps: List<String> = emptyList(),
        val blocked: Boolean,
        val matchType: String, // "DOMAIN", "IP", or "NONE"
    )

    /**
     * Add a DNS event and trim if over limit.
     */
    fun addEvent(event: DnsEvent) {
        dnsEvents.add(0, event) // newest first
        while (dnsEvents.size > MAX_EVENTS) {
            dnsEvents.removeAt(dnsEvents.lastIndex)
        }
    }

    /**
     * Reset all stats (called when VPN stops).
     */
    fun reset() {
        isActive.set(false)
        dnsQueriesScanned.set(0)
        dnsQueriesBlocked.set(0)
        dnsQueriesForwarded.set(0)
        dnsEvents.clear()
    }
}
