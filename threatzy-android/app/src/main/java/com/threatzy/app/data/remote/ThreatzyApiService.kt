package com.threatzy.app.data.remote

import retrofit2.Response
import retrofit2.http.GET
import retrofit2.http.Query

/**
 * Retrofit interface for the Threatzy Backend API.
 */
interface ThreatzyApiService {

    /**
     * Fetch the RSA public key for signature verification.
     */
    @GET("/api/v1/keys/public")
    suspend fun getPublicKey(): Response<PublicKeyResponse>

    /**
     * Fetch the latest feed delta metadata.
     *
     * @param since Optional ISO timestamp of client's last sync.
     *              Backend determines the right time bucket (6h/12h/24h/72h)
     *              and returns only the IOCs added/removed since that time.
     * @param mode  Optional: 'full' for first-time sync, 'delta' for incremental.
     */
    @GET("/api/v1/feeds/latest")
    suspend fun getLatestFeed(
        @Query("since") since: String? = null,
        @Query("mode") mode: String? = null,
    ): Response<FeedLatestResponse>

    /**
     * Search for an IOC (IP, domain, URL) in the backend database
     * and OSINT sources.
     *
     * @param query The indicator value to search.
     * @param type  Optional hint: 'ip', 'domain', 'url'. Auto-detected if omitted.
     */
    @GET("/api/v1/search")
    suspend fun searchIoc(
        @Query("q") query: String,
        @Query("type") type: String? = null,
    ): Response<IocSearchResponse>

    /**
     * Health check.
     */
    @GET("/api/v1/health")
    suspend fun healthCheck(): Response<HealthResponse>
}

// ── Response DTOs ────────────────────────────────────────

data class PublicKeyResponse(
    val algorithm: String,
    val format: String,
    val public_key: String,
)

data class FeedLatestResponse(
    val status: String?,
    val timestamp: String?,
    val feed_window: String?,
    val counts: FeedCounts?,
    val files: FeedFiles?,
    val chunks: List<ChunkInfo>?,
    val total_chunks: Int?,
)

data class FeedCounts(
    val added: Int,
    val removed: Int,
)

data class FeedFiles(
    val delta_add: DeltaFileInfo?,
    val delta_remove: DeltaFileInfo?,
)

data class DeltaFileInfo(
    val url: String,
    val signature_b64: String?,
)

data class ChunkInfo(
    val url: String,
    val signature_b64: String?,
    val count: Int,
)

data class HealthResponse(
    val status: String,
    val service: String,
)

// ── Search Response DTOs ─────────────────────────────────

data class IocSearchResponse(
    val query: String,
    val found: Boolean,
    val source: String,
    val timestamp: String?,
    val result: IocSearchResult?,
    val note: String?,
)

/**
 * Flexible search result — can hold either a local DB match
 * or OSINT enrichment data.
 */
data class IocSearchResult(
    // Local DB fields
    val type: String?,
    val value: String?,
    val threat_score: Double?,
    val severity: String?,
    val sources: List<String>?,
    val source_count: Int?,
    val first_seen: String?,
    val last_seen: String?,
    val active: Boolean?,
    // OSINT lookup fields
    val query_type: String?,
    val osint_matches: List<OsintMatch>?,
    val total_matches: Int?,
)

data class OsintMatch(
    val source: String,
    val ioc_value: String?,
    val threat_type: String?,
    val malware: String?,
    val confidence: Int?,
    val status: String?,
    val first_seen: String?,
    val last_seen: String?,
    val date_added: String?,
    val tags: List<String>?,
    // VirusTotal fields
    val malicious_detections: Int?,
    val suspicious_detections: Int?,
    val total_engines: Int?,
    val reputation: Int?,
    val community_votes_malicious: Int?,
    val community_votes_harmless: Int?,
    val country: String?,
    val as_owner: String?,
    val network: String?,
    val flagged_engines: List<FlaggedEngine>?,
    // AbuseIPDB fields
    val abuse_confidence_score: Int?,
    val total_reports: Int?,
    val num_distinct_users: Int?,
    val isp: String?,
    val country_code: String?,
    val domain: String?,
    val usage_type: String?,
    val is_whitelisted: Boolean?,
    val is_tor: Boolean?,
    val last_reported_at: String?,
)

data class FlaggedEngine(
    val engine: String,
    val category: String?,
    val result: String?,
)
