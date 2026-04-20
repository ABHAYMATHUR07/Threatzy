package com.threatzy.app.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey

/**
 * Room entity representing an intercepted threat event.
 */
@Entity(tableName = "alerts")
data class AlertEntity(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0,
    val timestamp: Long = System.currentTimeMillis(),
    val appPackage: String? = null,
    val destination: String,
    val severity: String,
    val threatScore: Double,
    val actionTaken: String = "blocked", // E.g., "blocked", "whitelisted", "dismissed"
    val count: Int = 1 // Used to aggregate repeating alerts
)
