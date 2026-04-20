package com.threatzy.app

import android.app.Application
import android.util.Log
import androidx.work.Configuration
import dagger.hilt.android.HiltAndroidApp
import javax.inject.Inject
import androidx.hilt.work.HiltWorkerFactory

/**
 * Threatzy Application class — Hilt entry point.
 *
 * Implements [Configuration.Provider] to use HiltWorkerFactory
 * for injecting dependencies into WorkManager workers.
 */
@HiltAndroidApp
class ThreatzyApp : Application(), Configuration.Provider {

    @Inject
    lateinit var workerFactory: HiltWorkerFactory

    companion object {
        private const val TAG = "ThreatzyApp"
    }

    override fun onCreate() {
        super.onCreate()

        // Enqueue background sync on app startup
        val prefs = getSharedPreferences("threatzy_prefs", android.content.Context.MODE_PRIVATE)
        val backendUrl = prefs.getString("backend_url", "http://10.0.2.2:5000")
            ?: "http://10.0.2.2:5000"
        val interval = prefs.getLong("sync_interval_hours", 6L)

        Log.i(TAG, "Starting app with backend URL: $backendUrl")

        // Set up periodic sync
        com.threatzy.app.sync.FeedSyncWorker.enqueue(this)

        // Force an immediate sync request on startup
        val constraints = androidx.work.Constraints.Builder()
            .setRequiredNetworkType(androidx.work.NetworkType.CONNECTED)
            .build()

        val req = androidx.work.OneTimeWorkRequestBuilder<com.threatzy.app.sync.FeedSyncWorker>()
            .setConstraints(constraints)
            .setInputData(
                androidx.work.Data.Builder()
                    .putString(
                        com.threatzy.app.sync.FeedSyncWorker.KEY_BACKEND_URL,
                        backendUrl.trim()
                    )
                    .build()
            )
            .build()

        androidx.work.WorkManager.getInstance(this).enqueueUniqueWork(
            "threatzy_sync_immediate",
            androidx.work.ExistingWorkPolicy.REPLACE,
            req
        )
        Log.i(TAG, "Immediate sync enqueued")
    }

    override val workManagerConfiguration: Configuration
        get() = Configuration.Builder()
            .setWorkerFactory(workerFactory)
            .setMinimumLoggingLevel(android.util.Log.INFO)
            .build()
}
