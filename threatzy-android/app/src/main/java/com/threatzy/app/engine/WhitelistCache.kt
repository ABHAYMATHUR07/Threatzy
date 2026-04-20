package com.threatzy.app.engine

import java.util.concurrent.ConcurrentHashMap

/**
 * In-memory cache for user-defined trusted destinations.
 * Used so the VPN thread doesn't have to block on Room queries.
 */
object WhitelistCache {
    val trustedHosts = ConcurrentHashMap.newKeySet<String>()
}
