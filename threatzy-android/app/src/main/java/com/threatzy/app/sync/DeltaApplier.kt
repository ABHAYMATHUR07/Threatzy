package com.threatzy.app.sync

import android.util.Log
import com.threatzy.app.engine.BloomFilterManager
import com.threatzy.app.engine.RadixTree
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.zip.GZIPInputStream

/**
 * Processes signed delta files and applies updates via streaming.
 */
object DeltaApplier {

    private const val TAG = "DeltaApplier"

    /** Parsed IOC entry from a delta JSONL line. */
    data class DeltaEntry(
        val type: String,
        val value: String,
        val score: Double,
        val severity: String,
        val sources: List<String>,
    )

    /** Result of applying a delta update. */
    data class ApplyResult(
        val added: Int,
        val removed: Int,
        val errors: Int,
    )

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

    /**
     * Parse a single JSONL line into a DeltaEntry.
     */
    private fun parseLine(line: String): DeltaEntry? {
        val trimmed = line.trim()
        if (trimmed.isEmpty()) return null

        try {
            val json = JSONObject(trimmed)
            val type = json.optString("type").ifBlank {
                json.optString("ioc_type", "ip")
            }.lowercase()

            val rawValue = json.optString("value").trim()
            if (rawValue.isEmpty()) {
                Log.w(TAG, "Missing IOC value in line")
                return null
            }

            val normalizedValue = normalizeValue(type, rawValue)
            val score = when {
                json.has("score") -> json.optDouble("score", 0.0)
                json.has("threat_score") -> json.optDouble("threat_score", 0.0)
                else -> 0.0
            }

            return DeltaEntry(
                type = type,
                value = normalizedValue,
                score = score,
                severity = json.optString("severity", "unknown"),
                sources = parseSources(json.opt("sources")),
            )
        } catch (e: Exception) {
            Log.w(TAG, "Skipping malformed JSONL line: $trimmed", e)
            return null
        }
    }

    /**
     * Apply a delta_add file via streaming: decompress line-by-line, parse, and collect in batches.
     * Keeps memory usage very low regardless of file size.
     *
     * @param gzFile The gzipped JSONL file on disk.
     * @param batchSize Number of entries to accumulate before flushing to DB.
     * @param iocStoreBatch Suspend lambda to write a batch to the DB.
     */
    suspend fun applyAddsStreaming(
        gzFile: File,
        bloomFilter: BloomFilterManager,
        radixTree: RadixTree,
        batchSize: Int = 1000,
        iocStoreBatch: (suspend (List<DeltaEntry>) -> Unit)? = null,
    ): ApplyResult {
        var added = 0
        var errors = 0
        val batch = mutableListOf<DeltaEntry>()

        try {
            GZIPInputStream(gzFile.inputStream().buffered(8192)).bufferedReader(Charsets.UTF_8).useLines { lines ->
                for (line in lines) {
                    kotlinx.coroutines.yield() // Yield to prevent starving the Default dispatcher
                    val entry = parseLine(line)
                    if (entry == null) {
                        errors++
                        continue
                    }

                    try {
                        bloomFilter.add(entry.value)
                        insertIntoRadixTree(radixTree, entry)
                        batch.add(entry)
                        added++

                        if (batch.size >= batchSize) {
                            iocStoreBatch?.invoke(batch.toList())
                            batch.clear()
                        }
                    } catch (e: Exception) {
                        Log.w(TAG, "Error adding IOC: ${entry.value}", e)
                        errors++
                    }
                }
            }
            
            // Flush any remaining
            if (batch.isNotEmpty()) {
                iocStoreBatch?.invoke(batch.toList())
                batch.clear()
            }
        } catch (e: Exception) {
            Log.e(TAG, "Streaming applyAdds failed", e)
        }

        Log.i(TAG, "Streaming ADD applied: $added added, $errors errors")
        return ApplyResult(added = added, removed = 0, errors = errors)
    }

    /**
     * Apply a delta_remove file via streaming.
     */
    suspend fun applyRemovesStreaming(
        gzFile: File,
        batchSize: Int = 1000,
        iocRemoveBatch: (suspend (List<DeltaEntry>) -> Unit)? = null,
    ): ApplyResult {
        var removed = 0
        var errors = 0
        val batch = mutableListOf<DeltaEntry>()

        try {
            GZIPInputStream(gzFile.inputStream().buffered(8192)).bufferedReader(Charsets.UTF_8).useLines { lines ->
                for (line in lines) {
                    kotlinx.coroutines.yield() // Yield to prevent starving the Default dispatcher
                    val entry = parseLine(line)
                    if (entry == null) {
                        errors++
                        continue
                    }

                    batch.add(entry)
                    removed++

                    if (batch.size >= batchSize) {
                        iocRemoveBatch?.invoke(batch.toList())
                        batch.clear()
                    }
                }
            }
            
            // Flush any remaining
            if (batch.isNotEmpty()) {
                iocRemoveBatch?.invoke(batch.toList())
                batch.clear()
            }
        } catch (e: Exception) {
            Log.e(TAG, "Streaming applyRemoves failed", e)
        }

        Log.i(TAG, "Streaming REMOVE applied: $removed removed")
        return ApplyResult(added = 0, removed = removed, errors = errors)
    }

    private fun insertIntoRadixTree(radixTree: RadixTree, entry: DeltaEntry) {
        when (entry.type) {
            "ip" -> radixTree.insertIp(entry.value)
            "cidr" -> radixTree.insertCidr(entry.value)
            "domain" -> radixTree.insertDomain(entry.value)
            "url" -> {
                val host = extractHost(entry.value)
                val isIp = android.util.Patterns.IP_ADDRESS.matcher(host).matches()
                if (isIp) {
                    radixTree.insertIp(host)
                } else {
                    radixTree.insertDomain(host)
                }
            }
            else -> throw IllegalArgumentException("Unsupported IOC type: ${entry.type}")
        }
    }

    private fun normalizeValue(type: String, value: String): String {
        return if (type == "domain") value.lowercase().trimEnd('.') else value
    }

    private fun parseSources(rawSources: Any?): List<String> {
        return when (rawSources) {
            is JSONArray -> {
                (0 until rawSources.length())
                    .mapNotNull { index -> rawSources.optString(index).takeIf { it.isNotBlank() } }
            }
            is String -> {
                val trimmed = rawSources.trim()
                if (trimmed.isEmpty()) {
                    emptyList()
                } else if (trimmed.startsWith("[")) {
                    try {
                        val arr = JSONArray(trimmed)
                        (0 until arr.length())
                            .mapNotNull { index -> arr.optString(index).takeIf { it.isNotBlank() } }
                    } catch (_: Exception) {
                        emptyList()
                    }
                } else {
                    trimmed.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                }
            }
            else -> emptyList()
        }
    }
}
