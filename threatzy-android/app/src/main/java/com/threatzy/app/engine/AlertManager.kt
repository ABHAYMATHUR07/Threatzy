package com.threatzy.app.engine

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import com.threatzy.app.data.local.AlertEntity
import com.threatzy.app.data.local.ThreatDatabase
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.util.concurrent.ConcurrentHashMap

class AlertManager(private val context: Context) {

    private val notificationManager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
    private val scope = CoroutineScope(Dispatchers.IO)
    private val db = ThreatDatabase.getInstance(context)

    // Deduplication state: destination -> last alert id & count
    data class DedupState(var lastTime: Long, var count: Int, var alertId: Long, var severity: String)
    private val dedupMap = ConcurrentHashMap<String, DedupState>()

    companion object {
        const val CHANNEL_CRITICAL = "threatzy_critical"
        const val CHANNEL_HIGH = "threatzy_high"
        const val CHANNEL_MEDIUM = "threatzy_medium"
        const val CHANNEL_LOW = "threatzy_low"

        // Deduplication window: 60 seconds
        const val DEDUP_WINDOW_MS = 60_000L
    }

    init {
        createNotificationChannels()
    }

    private fun createNotificationChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val critical = NotificationChannel(CHANNEL_CRITICAL, "Critical Threats (C2)", NotificationManager.IMPORTANCE_HIGH).apply {
                setBypassDnd(true)
            }
            val high = NotificationChannel(CHANNEL_HIGH, "High Threats", NotificationManager.IMPORTANCE_DEFAULT)
            val medium = NotificationChannel(CHANNEL_MEDIUM, "Medium Threats", NotificationManager.IMPORTANCE_LOW)
            val low = NotificationChannel(CHANNEL_LOW, "Informational", NotificationManager.IMPORTANCE_MIN)

            notificationManager.createNotificationChannels(listOf(critical, high, medium, low))
        }
    }

    fun reportThreat(destination: String) {
        scope.launch {
            // First check whitelist
            val isWhitelisted = db.whitelistDao().isWhitelisted(destination) > 0
            if (isWhitelisted) return@launch

            // Look up metadata
            val ioc = db.iocDao().getByValue(destination)
            val severity = ioc?.severity ?: "unknown"
            val score = ioc?.score ?: 50.0

            val now = System.currentTimeMillis()
            val dedupState = dedupMap[destination]

            if (dedupState != null && (now - dedupState.lastTime) < DEDUP_WINDOW_MS && dedupState.severity == severity) {
                // Increment count
                dedupState.count++
                dedupState.lastTime = now
                showNotification(destination, severity, dedupState.count, dedupState.alertId)
            } else {
                // New alert
                val alert = AlertEntity(
                    destination = destination,
                    severity = severity,
                    threatScore = score,
                    actionTaken = "blocked"
                )
                val alertId = db.alertDao().insert(alert)
                dedupMap[destination] = DedupState(now, 1, alertId, severity)
                showNotification(destination, severity, 1, alertId)
            }
        }
    }

    private fun showNotification(destination: String, severityStr: String, count: Int, alertId: Long) {
        val (channelId, titlePrefix) = when (severityStr.lowercase()) {
            "c2" -> CHANNEL_CRITICAL to "Critical Threat"
            "malware_distribution", "phishing" -> CHANNEL_HIGH to "High Threat"
            "spam" -> CHANNEL_MEDIUM to "Suspicious Activity"
            else -> CHANNEL_LOW to "Blocked Traffic"
        }

        val title = if (count > 1) "$titlePrefix Blocked ($count times)" else "$titlePrefix Blocked"
        val content = "Destination: $destination"

        val trustIntent = Intent(context, AlertActionReceiver::class.java).apply {
            action = AlertActionReceiver.ACTION_TRUST_IP
            putExtra(AlertActionReceiver.EXTRA_DESTINATION, destination)
            putExtra(AlertActionReceiver.EXTRA_ALERT_ID, alertId)
        }
        val trustPendingIntent = PendingIntent.getBroadcast(
            context,
            destination.hashCode(),
            trustIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val builder = NotificationCompat.Builder(context, channelId)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(title)
            .setContentText(content)
            .setPriority(when(channelId) {
                CHANNEL_CRITICAL -> NotificationCompat.PRIORITY_MAX
                CHANNEL_HIGH -> NotificationCompat.PRIORITY_HIGH
                CHANNEL_MEDIUM -> NotificationCompat.PRIORITY_LOW
                else -> NotificationCompat.PRIORITY_MIN
            })
            .setAutoCancel(true)
            .addAction(0, "Trust this IP", trustPendingIntent)

        notificationManager.notify(destination.hashCode(), builder.build())
    }
}
