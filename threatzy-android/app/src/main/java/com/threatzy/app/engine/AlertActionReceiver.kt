package com.threatzy.app.engine

import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.threatzy.app.data.local.ThreatDatabase
import com.threatzy.app.data.local.WhitelistEntity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

class AlertActionReceiver : BroadcastReceiver() {
    companion object {
        const val ACTION_TRUST_IP = "com.threatzy.app.ACTION_TRUST_IP"
        const val EXTRA_DESTINATION = "extra_destination"
        const val EXTRA_ALERT_ID = "extra_alert_id"
    }

    override fun onReceive(context: Context, intent: Intent) {
        val destination = intent.getStringExtra(EXTRA_DESTINATION) ?: return
        val alertId = intent.getLongExtra(EXTRA_ALERT_ID, -1L)

        if (intent.action == ACTION_TRUST_IP) {
            val db = ThreatDatabase.getInstance(context)
            CoroutineScope(Dispatchers.IO).launch {
                // Add to whitelist
                db.whitelistDao().insert(WhitelistEntity(value = destination, type = "trusted"))
                WhitelistCache.trustedHosts.add(destination)
                
                // Update alert record
                if (alertId != -1L) {
                    db.alertDao().updateAction(alertId, "whitelisted")
                } else {
                    db.alertDao().updateActionByDestination(destination, "whitelisted")
                }
                
                // Clear notification
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                nm.cancel(destination.hashCode())
            }
        }
    }
}
