# Fix Large Delta File Downloads (`unexpected end of stream`)

## Root Cause Analysis

The `java.net.ProtocolException: unexpected end of stream` error happens because the connection between the Android app and the Flask backend **closes before all bytes are transferred**. Here's exactly why:

### 🔴 Primary Cause: Flask's Development Server

You're running the backend with `flask_app.run(host="0.0.0.0", port=5000)` — this is Flask's **single-threaded development server**. It has critical limitations:

1. **Single-threaded** — it can only handle one request at a time. If any other request arrives (browser, another sync, health check), it can interrupt the current file transfer.
2. **No proper keep-alive handling** — the dev server frequently drops long-running connections, especially over Wi-Fi where latency jitters.
3. **Unreliable `Content-Length`** — Flask's dev server sometimes miscalculates `Content-Length` or closes the socket before all data is flushed, causing OkHttp to see fewer bytes than promised → `unexpected end of stream`.

### 🟡 Secondary Cause: Android [downloadBytes()](file:///r:/Final%20year%20project/show_main/Threatzy_V1/threatzy-android/app/src/main/java/com/threatzy/app/sync/FeedSyncWorker.kt#282-355) Design

The current Android code loads the **entire file into a `ByteArray` in memory**. For a 235KB file this works, but the single OkHttp `execute()` call with a 60-second `readTimeout` leaves no room for network stalls on Wi-Fi LAN. If the server pauses for even a moment, the stream dies.

### 🟠 Why Resume (Range Headers) Doesn't Help Here

The current code already has Range-header resume logic (lines 302–304), **but Flask's dev server does not support Range requests**. Even though `send_file(conditional=True)` is used, the `conditional` flag only handles `If-Modified-Since` / `ETag`, NOT `Range` headers, on the dev server. So every retry starts the full download again, hitting the same timeout.

---

## Proposed Changes

### Fix 1 — Backend: Serve files with a production-capable WSGI server + proper streaming

#### [MODIFY] [app.py](file:///r:/Final%20year%20project/show_main/Threatzy_V1/Thy-backend/app.py)

Replace `flask_app.run()` with **Waitress** (a production-grade pure-Python WSGI server that runs on Windows). Waitress:
- Is **multi-threaded** (handles concurrent requests)
- Properly handles `Content-Length` and connection keep-alive
- Supports sending large files without dropping the connection

```diff
-if __name__ == "__main__":
-    flask_app = create_app()
-    flask_app.run(host="0.0.0.0", port=5000, debug=False)
+if __name__ == "__main__":
+    flask_app = create_app()
+    from waitress import serve
+    serve(flask_app, host="0.0.0.0", port=5000, threads=4)
```

Also add a **chunked streaming endpoint** as a fallback route that explicitly streams the file in 64KB chunks with proper `Content-Length`:

```python
@app.get("/api/v1/deltas/<filename>")
def download_delta(filename):
    # ... existing validation ...
    file_size = path.stat().st_size
    response = send_file(path, mimetype="application/gzip", as_attachment=True,
                         download_name=filename, conditional=True)
    response.headers["Content-Length"] = str(file_size)  # Explicit, accurate
    response.headers["Accept-Ranges"] = "bytes"
    return response
```

#### [MODIFY] [requirements.txt](file:///r:/Final%20year%20project/show_main/Threatzy_V1/Thy-backend/requirements.txt)

Add `waitress` dependency.

---

### Fix 2 — Android: Stream download to a temporary file instead of `ByteArray`

#### [MODIFY] [FeedSyncWorker.kt](file:///r:/Final%20year%20project/show_main/Threatzy_V1/threatzy-android/app/src/main/java/com/threatzy/app/sync/FeedSyncWorker.kt)

Replace the [downloadBytes()](file:///r:/Final%20year%20project/show_main/Threatzy_V1/threatzy-android/app/src/main/java/com/threatzy/app/sync/FeedSyncWorker.kt#282-355) method with `downloadToFile()` that:

1. **Streams to a temp file on disk** (not memory) — eliminates OOM risk for future large files
2. **Uses a shared `OkHttpClient`** singleton with proper timeouts (2 min read, 1 min connect)
3. **Retries with exponential backoff** (1s → 2s → 4s) — 3 attempts
4. **Validates `Content-Length` vs actual bytes received** — detects truncated files
5. **Reads back the file as `ByteArray`** only after successful complete download

Key changes:
```kotlin
// Shared client (created once, not per-call)
private val httpClient = OkHttpClient.Builder()
    .connectTimeout(60, TimeUnit.SECONDS)
    .readTimeout(120, TimeUnit.SECONDS)   // 2 mins for large files over Wi-Fi
    .writeTimeout(30, TimeUnit.SECONDS)
    .build()

private fun downloadToFile(urlStr: String): ByteArray? {
    var attempt = 0
    val maxRetries = 3
    
    while (attempt < maxRetries) {
        attempt++
        val tempFile = File.createTempFile("delta_", ".tmp", applicationContext.cacheDir)
        try {
            val request = Request.Builder()
                .url(urlStr)
                .header("Accept-Encoding", "identity")
                .build()
            
            httpClient.newCall(request).execute().use { response ->
                if (!response.isSuccessful) return null
                
                val expectedLength = response.body?.contentLength() ?: -1L
                val input = response.body?.byteStream() ?: return null
                
                // Stream to file in 64KB chunks
                FileOutputStream(tempFile).use { fos ->
                    val buffer = ByteArray(65536)  // 64KB buffer
                    var totalWritten = 0L
                    var bytesRead: Int
                    while (input.read(buffer).also { bytesRead = it } != -1) {
                        fos.write(buffer, 0, bytesRead)
                        totalWritten += bytesRead
                    }
                    fos.flush()
                    
                    // Verify complete download
                    if (expectedLength > 0 && totalWritten != expectedLength) {
                        throw IOException("Incomplete: got $totalWritten of $expectedLength bytes")
                    }
                }
                
                return tempFile.readBytes()  // Read completed file back
            }
        } catch (e: Exception) {
            Log.w(TAG, "Download attempt $attempt failed: ${e.message}")
            tempFile.delete()
            if (attempt < maxRetries) {
                Thread.sleep((1000L * (1 shl (attempt - 1))))  // Exponential backoff
            }
        }
    }
    return null
}
```

Also update [downloadAndVerifyDelta()](file:///r:/Final%20year%20project/show_main/Threatzy_V1/threatzy-android/app/src/main/java/com/threatzy/app/sync/FeedSyncWorker.kt#403-436) to call `downloadToFile()` instead of [downloadBytes()](file:///r:/Final%20year%20project/show_main/Threatzy_V1/threatzy-android/app/src/main/java/com/threatzy/app/sync/FeedSyncWorker.kt#282-355).

---

## Why This Will Fix It

| Problem | Fix |
|---------|-----|
| Flask dev server drops connections | **Waitress** is multi-threaded, production-grade, handles connections properly |
| Wrong/missing `Content-Length` | Explicit `Content-Length` from `path.stat().st_size` |
| OkHttp times out reading into memory | **Stream to disk file** with 120s read timeout |
| Failed retries re-download fully | Retries with exponential backoff; clean fresh attempts |
| Single OkHttpClient per call (resource waste) | **Shared `OkHttpClient`** singleton |

---

## Verification Plan

### Manual Verification

Since this is an Android app connecting to a local backend over Wi-Fi, testing requires running both sides:

1. **Backend side:**
   - Install waitress: `pip install waitress`
   - Start backend: `python app.py`
   - Verify it says `Serving on http://0.0.0.0:5000` (waitress output, not Flask dev server)
   - Test download in browser: navigate to `http://localhost:5000/api/v1/deltas/delta_add_20260320_101444.jsonl.gz` and confirm the file downloads completely (~235KB)

2. **Android side:**
   - Build and install the app on your phone
   - Trigger a manual sync from the app
   - Check logcat for:
     - `"delta_add downloaded: XXXXX bytes"` with the correct byte count (~240344)
     - No `unexpected end of stream` errors
     - `"Feed sync completed successfully"` message

3. **Stress test (optional):**
   - Trigger 3-4 rapid manual syncs in succession to verify the multi-threaded server handles concurrent requests
