package com.threatzy.app.data.repository

import android.content.Context
import androidx.lifecycle.LiveData
import com.threatzy.app.data.local.IocEntity
import com.threatzy.app.data.local.ThreatDatabase
import com.threatzy.app.engine.BloomFilterManager
import com.threatzy.app.engine.RadixTree
import com.threatzy.app.engine.ThreatMatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Single source of truth for threat data.
 * Manages Room DB and in-memory structures (Bloom Filter, Radix Tree).
 */
class ThreatRepository(
    private val context: Context,
    private val bloomFilter: BloomFilterManager,
    private val radixTree: RadixTree,
    private val threatMatcher: ThreatMatcher,
) {
    private val dao = ThreatDatabase.getInstance(context).iocDao()

    @Volatile
    private var isMemoryLoaded = false

    /**
     * Rebuild in-memory structures (Bloom Filter, Radix Tree) from the local database.
     * Uses a page-based approach to avoid OutOfMemory errors on large datasets.
     */
    suspend fun loadIntoMemory() = withContext(Dispatchers.IO) {
        radixTree.clear()
        bloomFilter.clear()

        val pageSize = 5000
        var offset = 0
        var totalLoaded = 0

        while (true) {
            val page = dao.getActivePage(pageSize, offset)
            if (page.isEmpty()) break

            for (entity in page) {
                kotlinx.coroutines.yield() // Yield to prevent dropping frames on large DB loads
                bloomFilter.add(entity.value)
                when (entity.type) {
                    "ip" -> radixTree.insertIp(entity.value)
                    "cidr" -> radixTree.insertCidr(entity.value)
                    "domain" -> radixTree.insertDomain(entity.value)
                    "url" -> {
                        val host = try {
                            val withScheme = if (!entity.value.startsWith("http://") && !entity.value.startsWith("https://")) {
                                "http://${entity.value}"
                            } else {
                                entity.value
                            }
                            java.net.URI(withScheme).host ?: entity.value
                        } catch (e: Exception) {
                            entity.value
                        }
                        val isIp = android.util.Patterns.IP_ADDRESS.matcher(host).matches()
                        if (isIp) {
                            radixTree.insertIp(host)
                        } else {
                            radixTree.insertDomain(host)
                        }
                        bloomFilter.add(host)
                    }
                }
            }
            offset += page.size
            totalLoaded += page.size
        }

        isMemoryLoaded = true
        android.util.Log.i("ThreatRepository", "Full rebuild: $totalLoaded IOCs loaded from DB")
    }

    /**
     * Add a single IOC (saves to DB and memory).
     */
    suspend fun addIoc(
        value: String,
        type: String,
        score: Double = 0.0,
        severity: String = "unknown",
        sources: String = "manual",
    ) = withContext(Dispatchers.IO) {
        val entity = IocEntity(
            value = value,
            type = type,
            score = score,
            severity = severity,
            sources = sources,
        )
        dao.upsert(entity)
        
        // Also update memory
        bloomFilter.add(value)
        when (type) {
            "ip" -> radixTree.insertIp(value)
            "cidr" -> radixTree.insertCidr(value)
            "domain", "url" -> radixTree.insertDomain(value)
        }
    }

    // ── Queries ────────────────────────────────────────────────

    fun getAllActive(): LiveData<List<IocEntity>> {
        return dao.getAllActive()
    }

    suspend fun searchIoc(value: String): IocEntity? = withContext(Dispatchers.IO) {
        dao.getByValue(value)
    }

    /**
     * Get the total count of active IOCs from the database synchronously.
     */
    suspend fun getActiveCount(): Int {
        return withContext(Dispatchers.IO) {
            val db = ThreatDatabase.getInstance(context)
            db.iocDao().getActiveCount()
        }
    }

    /**
     * Fast check: might this network request be blocked?
     */
    fun match(hostOrIp: String): ThreatMatcher.MatchResult {
        if (!isMemoryLoaded) {
            android.util.Log.w("ThreatRepository", " match called before memory loaded!")
            // Fail open if memory isn't ready
            return ThreatMatcher.MatchResult(ThreatMatcher.Verdict.ALLOW, hostOrIp)
        }
        // Check radix tree for IP/CIDR match
        if (radixTree.lookupIp(hostOrIp)) {
            return ThreatMatcher.MatchResult(
                verdict = ThreatMatcher.Verdict.BLOCK,
                destinationIp = hostOrIp,
                matchedOn = ThreatMatcher.MatchType.IP,
            )
        }
        // Check radix tree for domain match
        if (radixTree.lookupDomain(hostOrIp)) {
            return ThreatMatcher.MatchResult(
                verdict = ThreatMatcher.Verdict.BLOCK,
                destinationIp = hostOrIp,
                domain = hostOrIp,
                matchedOn = ThreatMatcher.MatchType.DOMAIN,
            )
        }
        return ThreatMatcher.MatchResult(ThreatMatcher.Verdict.ALLOW, hostOrIp)
    }
}
