package com.threatzy.app.sync

import android.content.Context
import android.util.Log
import androidx.hilt.work.HiltWorker
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.threatzy.app.data.local.IocEntity
import com.threatzy.app.data.local.ThreatDatabase
import com.threatzy.app.engine.BloomFilterManager
import com.threatzy.app.engine.RadixTree
import com.threatzy.app.data.repository.ThreatRepository
import dagger.assisted.Assisted
import dagger.assisted.AssistedInject
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.security.PublicKey
import java.util.concurrent.TimeUnit
import okhttp3.OkHttpClient
import okhttp3.Request

/**
 * Periodic background sync via WorkManager.
 * Uses a streaming architecture to prevent OutOfMemory crashes on large 25MB+ files.
 */
@HiltWorker
class FeedSyncWorker @AssistedInject constructor(
    @Assisted appContext: Context,
    @Assisted workerParams: WorkerParameters,
    private val bloomFilter: BloomFilterManager,
    private val radixTree: RadixTree,
    private val repository: ThreatRepository,
) : CoroutineWorker(appContext, workerParams) {

    companion object {
        private const val TAG = "FeedSyncWorker"
        const val KEY_BACKEND_URL = "backend_url"

        fun enqueue(context: Context) {
            val constraints = androidx.work.Constraints.Builder()
                .setRequiredNetworkType(androidx.work.NetworkType.CONNECTED)
                .build()

            val request = androidx.work.PeriodicWorkRequestBuilder<FeedSyncWorker>(
                1, TimeUnit.HOURS
            ).setConstraints(constraints).build()

            androidx.work.WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                "FeedSync",
                androidx.work.ExistingPeriodicWorkPolicy.KEEP,
                request
            )
        }

        fun enqueueNow(context: Context) {
            val request = androidx.work.OneTimeWorkRequestBuilder<FeedSyncWorker>().build()
            androidx.work.WorkManager.getInstance(context).enqueueUniqueWork(
                "ImmediateSync",
                androidx.work.ExistingWorkPolicy.REPLACE,
                request
            )
        }
    }

    private data class DeltaMeta(val url: String, val signature: String?)

    private val httpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(30, TimeUnit.SECONDS)
            .readTimeout(5, TimeUnit.MINUTES)   // Large files need more time
            .writeTimeout(60, TimeUnit.SECONDS)
            .build()
    }

    override suspend fun doWork(): Result {
        val prefs = applicationContext.getSharedPreferences(
            "threatzy_prefs", Context.MODE_PRIVATE
        )
        val backendUrl = (prefs.getString("backend_url", null)
            ?: inputData.getString(KEY_BACKEND_URL))
            ?.trim()
            ?.trimEnd('/')
            ?: return Result.failure()

        Log.i(TAG, "Starting streaming feed sync from $backendUrl")

        // Keep track of temp files to delete in finally block
        val tempFilesToClean = mutableListOf<File>()

        try {
            val dao = ThreatDatabase.getInstance(applicationContext).iocDao()
            val localCount = withContext(Dispatchers.IO) { dao.getActiveCount() }
            val isFullMode = localCount == 0

            // ── 1. Fetch metadata (with since param for incremental sync) ──
            val lastSyncMs = prefs.getLong("last_sync_timestamp", 0L)
            val feedUrl = buildString {
                append("$backendUrl/api/v1/feeds/latest")
                if (isFullMode) {
                    append("?mode=full")
                } else if (lastSyncMs > 0L) {
                    // Send last sync time so backend serves the right time bucket
                    val sinceIso = java.text.SimpleDateFormat(
                        "yyyy-MM-dd'T'HH:mm:ss'Z'",
                        java.util.Locale.US
                    ).apply { timeZone = java.util.TimeZone.getTimeZone("UTC") }
                        .format(java.util.Date(lastSyncMs))
                    append("?since=$sinceIso")
                }
            }
            Log.i(TAG, "Fetching feed metadata: $feedUrl")
            val feedJson = fetchText(feedUrl) ?: return Result.retry()
            val feedResponse = JSONObject(feedJson)

            val feedWindow = feedResponse.optString("feed_window", "full")
            Log.i(TAG, "Backend serving feed_window=$feedWindow")

            val status = feedResponse.optString("status")
            if (status == "pending") {
                Log.i(TAG, "Backend delta generation pending, will retry later")
                return Result.retry()
            }
            if (status == "no_changes" && !isFullMode) {
                Log.i(TAG, "No delta files to apply (status=no_changes)")
                return Result.success() // Not returning retry here since it's a valid state
            }

            // Get metadata for single files (deltas) returning null if empty
            val addMeta = extractDeltaMeta(feedResponse, "delta_add")
            val removeMeta = extractDeltaMeta(feedResponse, "delta_remove")
            
            if (addMeta == null && removeMeta == null && status != "no_changes") {
                Log.w(TAG, "No valid metadata found in feed response")
                return Result.retry()
            }

            // ── 2. Fetch public key ───────────────────────────────────
            val keyUrl = "$backendUrl/api/v1/keys/public"
            val keyJsonStr = fetchText(keyUrl) ?: return Result.retry()
            val keyJson = JSONObject(keyJsonStr)
            val publicKeyPem = keyJson.optString("public_key_pem").ifBlank { keyJson.optString("public_key") }
            val publicKey = SignatureVerifier.parsePublicKeyPem(publicKeyPem) ?: return Result.failure()

            // ── 3. Handle Sync (Full or Incremental) ──────────────────
            if (isFullMode) {
                withContext(Dispatchers.IO) { dao.deleteAll() }
                Log.i(TAG, "Full mode: cleared DB")
            }

            // Handle removes — skip in full mode (DB is already empty, nothing to remove)
            if (removeMeta != null && !isFullMode) {
                val removeFile = downloadAndVerifyDeltaFile(
                    label = "delta_remove",
                    url = removeMeta.url,
                    signature = removeMeta.signature,
                    backendUrl = backendUrl,
                    publicKey = publicKey
                )
                if (removeFile != null) {
                    tempFilesToClean.add(removeFile)
                    applyRemoveFile(removeFile, dao)
                } else {
                    Log.w(TAG, "delta_remove download failed, continuing with adds")
                }
            } else if (isFullMode) {
                Log.i(TAG, "Full mode: skipping delta_remove (DB already cleared)")
            }

            // Handle adds — this is the critical file, especially in full mode
            if (addMeta != null) {
                val addFile = downloadAndVerifyDeltaFile(
                    label = "delta_add",
                    url = addMeta.url,
                    signature = addMeta.signature,
                    backendUrl = backendUrl,
                    publicKey = publicKey
                )
                if (addFile != null) {
                    tempFilesToClean.add(addFile)
                    applyAddFile(addFile, dao)
                } else {
                    Log.e(TAG, "delta_add download/verify failed")
                    return Result.retry()
                }
            } else if (isFullMode) {
                Log.e(TAG, "Full mode but no delta_add metadata found")
                return Result.retry()
            }

            // ── 5. Rebuild Memory & Update Prefs ──────────────────────
            repository.loadIntoMemory()
            Log.i(TAG, "In-memory BloomFilter & RadixTree rebuilt from DB")

            val finalCount = withContext(Dispatchers.IO) { dao.getActiveCount() }
            prefs.edit()
                .putLong("last_sync_timestamp", System.currentTimeMillis())
                .putInt("ioc_count", finalCount)
                .apply()

            Log.i(TAG, "Feed sync completed successfully. Final IOC count: $finalCount")
            return Result.success()
            
        } catch (e: Exception) {
            Log.e(TAG, "Streaming Feed sync failed", e)
            return Result.retry()
        } finally {
            // Clean up any remaining temp files
            tempFilesToClean.forEach {
                try {
                if (it.exists()) it.delete()
                } catch (e: Exception) { Log.e(TAG, "Failed cleaning temp file", e)}
            }
        }
    }

    private suspend fun applyAddFile(file: File, dao: com.threatzy.app.data.local.IocDao): DeltaApplier.ApplyResult {
        return DeltaApplier.applyAddsStreaming(
            gzFile = file,
            bloomFilter = bloomFilter,
            radixTree = radixTree,
            batchSize = 1000,
            iocStoreBatch = { batch ->
                val entities = batch.map { entry ->
                    IocEntity(
                        value = entry.value,
                        type = entry.type,
                        score = entry.score,
                        severity = entry.severity,
                        sources = entry.sources.joinToString(","),
                    )
                }
                withContext(Dispatchers.IO) {
                    dao.upsertAll(entities)
                }
            }
        )
    }
    
    private suspend fun applyRemoveFile(file: File, dao: com.threatzy.app.data.local.IocDao): DeltaApplier.ApplyResult {
        return DeltaApplier.applyRemovesStreaming(
            gzFile = file,
            batchSize = 1000,
            iocRemoveBatch = { batch ->
                val values = batch.map { it.value }
                withContext(Dispatchers.IO) {
                    dao.deleteByValues(values)
                }
            }
        )
    }

    private fun extractDeltaMeta(json: JSONObject, key: String): DeltaMeta? {
        val filesObj = json.optJSONObject("files") ?: return null
        val fileObj = filesObj.optJSONObject(key) ?: return null
        val url = fileObj.optString("url")
        if (url.isEmpty()) return null
        val sig = fileObj.optString("signature_b64")
        return DeltaMeta(url, sig)
    }
    

    private fun rewriteLoopbackUrl(url: String, backendUrl: String): String {
        return if (url.contains("127.0.0.1") || url.contains("localhost")) {
            val path = url.substringAfter("5000").substringAfter("8000") // rough heuristic
            "$backendUrl$path"
        } else {
            url
        }
    }

    /**
     * Download a file using resumable HTTP Range requests.
     * This makes large file downloads strictly resilient against 
     * premature connection drops (common with Werkzeug WSGI server on Windows).
     */
    private suspend fun downloadToFile(urlStr: String, destFile: File): Boolean {
        val maxRetries = 5
        var downloadedBytes = 0L

        // If file already exists from a previous fully failed run, start clean
        if (destFile.exists()) {
            destFile.delete()
        }

        for (attempt in 1..maxRetries) {
            val success = withContext(Dispatchers.IO) {
                try {
                    val requestBuilder = Request.Builder()
                        .url(urlStr)
                        .header("Accept-Encoding", "identity")

                    if (downloadedBytes > 0) {
                        requestBuilder.header("Range", "bytes=$downloadedBytes-")
                    }

                    httpClient.newCall(requestBuilder.build()).execute().use { response ->
                        if (!response.isSuccessful) {
                            Log.e(TAG, "downloadToFile HTTP ${response.code} for $urlStr")
                            return@withContext false
                        }

                        val body = response.body
                        if (body == null) {
                            Log.e(TAG, "downloadToFile empty body for $urlStr")
                            return@withContext false
                        }

                        // Check if server honored our Range request (HTTP 206 Partial Content)
                        val append = downloadedBytes > 0 && response.code == 206

                        // If the server didn't honor the Range request (HTTP 200 OK), start from scratch
                        if (downloadedBytes > 0 && response.code == 200) {
                            Log.w(TAG, "Server didn't return Partial Content, restarting download from 0")
                            downloadedBytes = 0L
                            if (destFile.exists()) destFile.delete()
                        }

                    // Stream bytes directly to file
                        java.io.FileOutputStream(destFile, append).buffered().use { out ->
                            body.byteStream().use { input ->
                                val buffer = ByteArray(65536)  // 64KB buffer
                                var bytesRead: Int
                                var totalRead = downloadedBytes
                                var lastLoggedMb = (totalRead / (1024 * 1024))
                                while (input.read(buffer).also { bytesRead = it } != -1) {
                                    out.write(buffer, 0, bytesRead)
                                    totalRead += bytesRead
                                    // Log progress every ~1 MB
                                    val currentMb = totalRead / (1024 * 1024)
                                    if (currentMb > lastLoggedMb) {
                                        Log.i(TAG, "Downloading... ${totalRead / 1024}KB written")
                                        lastLoggedMb = currentMb
                                    }
                                }
                            }
                        }
                        
                        Log.i(TAG, "downloadToFile succeeded (size on disk: ${destFile.length()} bytes)")
                        true
                    }
                } catch (e: Exception) {
                    Log.e(TAG, "downloadToFile attempt $attempt/$maxRetries failed at $downloadedBytes bytes: $urlStr", e)
                    false
                }
            }

            if (success) return true

            if (attempt < maxRetries) {
                // Synchronize downloadedBytes strictly with what was successfully flushed to disk
                downloadedBytes = if (destFile.exists()) destFile.length() else 0L

                val delayMs = (attempt * 2000).toLong() // 2s, 4s, 6s... backoff
                Log.i(TAG, "Retrying download in ${delayMs}ms (attempt ${attempt + 1}/$maxRetries). Resuming from $downloadedBytes")
                kotlinx.coroutines.delay(delayMs)
            }
        }

        Log.e(TAG, "downloadToFile exhausted $maxRetries retries for $urlStr")
        return false
    }


    private suspend fun downloadAndVerifyDeltaFile(
        label: String,
        url: String,
        signature: String?,
        backendUrl: String,
        publicKey: PublicKey,
    ): File? {
        val downloadUrl = rewriteLoopbackUrl(url, backendUrl)
        Log.i(TAG, "Downloading $label from: $downloadUrl")

        val tempFile = withContext(Dispatchers.IO) { 
            File.createTempFile("threatzy_${label}_", ".gz", applicationContext.cacheDir)
        }

        if (!downloadToFile(downloadUrl, tempFile)) {
            Log.e(TAG, "$label streaming download failed")
            withContext(Dispatchers.IO) { tempFile.delete() }
            return null
        }

        Log.i(TAG, "$label downloaded to temp file: ${tempFile.length()} bytes")

        // Run crypto verify in computation or IO dispatcher to unblock Default
        val isVerified = withContext(Dispatchers.Default) {
            if (!signature.isNullOrBlank()) {
                val verified = SignatureVerifier.verifyFile(tempFile, signature, publicKey)
                if (verified) {
                    Log.i(TAG, "$label signature verified successfully")
                    true
                } else {
                    Log.e(TAG, "$label signature verification failed")
                    false
                }
            } else {
                Log.w(TAG, "$label signature missing; skipping verification")
                true
            }
        }

        if (!isVerified) {
            withContext(Dispatchers.IO) { tempFile.delete() }
            return null
        }

        return tempFile
    }

    private suspend fun fetchText(urlStr: String): String? {
        return withContext(Dispatchers.IO) {
            try {
                val request = Request.Builder()
                    .url(urlStr)
                    .build()
                httpClient.newCall(request).execute().use { response ->
                    if (!response.isSuccessful) {
                        Log.e(TAG, "fetchText HTTP ${response.code} for $urlStr")
                        return@withContext null
                    }
                    response.body?.string()
                }
            } catch (e: Exception) {
                Log.e(TAG, "fetchText failed: $urlStr", e)
                null
            }
        }
    }
}
