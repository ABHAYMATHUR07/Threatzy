package com.threatzy.app.engine

import java.security.MessageDigest
import java.util.BitSet
import kotlin.math.abs
import kotlin.math.ceil
import kotlin.math.ln
import kotlin.math.roundToInt

/**
 * In-memory Bloom Filter for O(1) negative lookups.
 *
 * Used as the first stage in the threat matching pipeline:
 * - If mightContain() returns `false`, the item is DEFINITELY not in the set → ALLOW
 * - If mightContain() returns `true`, the item MIGHT be in the set → verify with RadixTree
 *
 * This avoids expensive Radix Tree lookups for the vast majority of clean traffic.
 *
 * @param expectedInsertions Expected number of IOCs in the set.
 * @param falsePositiveRate Desired false-positive probability (default: 0.0001 = 0.01%).
 */
class BloomFilterManager(
    private val expectedInsertions: Int = 100_000,
    private val falsePositiveRate: Double = 0.0001,
) {
    /** Number of bits in the filter */
    private val numBits: Int

    /** Number of hash functions to use */
    private val numHashes: Int

    /** The bit array */
    private var bitSet: BitSet

    /** Count of items inserted */
    @Volatile
    var size: Int = 0
        private set

    init {
        // Optimal bit array size: m = -(n * ln(p)) / (ln(2)^2)
        numBits = optimalNumBits(expectedInsertions, falsePositiveRate)

        // Optimal number of hashes: k = (m/n) * ln(2)
        numHashes = optimalNumHashes(numBits, expectedInsertions)

        bitSet = BitSet(numBits)
    }

    /**
     * Add an item (IP address or domain) to the filter.
     */
    fun add(key: String) {
        val hashes = computeHashes(key)
        for (hash in hashes) {
            bitSet.set(abs(hash % numBits))
        }
        size++
    }

    /**
     * Check if an item MIGHT be in the set.
     *
     * @return `false` = definitely not present (safe).
     *         `true` = possibly present (needs Radix Tree verification).
     */
    fun mightContain(key: String): Boolean {
        val hashes = computeHashes(key)
        return hashes.all { hash -> bitSet.get(abs(hash % numBits)) }
    }

    /**
     * Rebuild the entire filter from a fresh list of IOC keys.
     * Thread-safe: builds a new BitSet then swaps atomically.
     */
    @Synchronized
    fun rebuild(keys: List<String>) {
        val newBitSet = BitSet(numBits)
        var count = 0
        for (key in keys) {
            val hashes = computeHashes(key)
            for (hash in hashes) {
                newBitSet.set(abs(hash % numBits))
            }
            count++
        }
        bitSet = newBitSet
        size = count
    }

    /**
     * Clear all entries from the filter.
     */
    fun clear() {
        bitSet.clear()
        size = 0
    }

    // ── Hash Generation ──────────────────────────────────

    /**
     * Generate [numHashes] independent hash values using double-hashing
     * with MD5 as the base hash.
     *
     * Double-hashing formula: h_i(key) = h1(key) + i * h2(key)
     */
    private fun computeHashes(key: String): IntArray {
        val md5 = MessageDigest.getInstance("MD5")
        val digest = md5.digest(key.toByteArray(Charsets.UTF_8))

        // Extract two 32-bit hashes from the 128-bit MD5 digest
        val h1 = ((digest[0].toInt() and 0xFF) shl 24) or
                ((digest[1].toInt() and 0xFF) shl 16) or
                ((digest[2].toInt() and 0xFF) shl 8) or
                (digest[3].toInt() and 0xFF)

        val h2 = ((digest[4].toInt() and 0xFF) shl 24) or
                ((digest[5].toInt() and 0xFF) shl 16) or
                ((digest[6].toInt() and 0xFF) shl 8) or
                (digest[7].toInt() and 0xFF)

        return IntArray(numHashes) { i ->
            abs(h1 + i * h2)
        }
    }

    // ── Optimal Sizing ───────────────────────────────────

    companion object {
        private fun optimalNumBits(n: Int, p: Double): Int {
            val m = -(n * ln(p)) / (ln(2.0) * ln(2.0))
            return m.roundToInt().coerceAtLeast(64)
        }

        private fun optimalNumHashes(m: Int, n: Int): Int {
            val k = (m.toDouble() / n) * ln(2.0)
            return ceil(k).toInt().coerceIn(1, 30)
        }
    }
}
