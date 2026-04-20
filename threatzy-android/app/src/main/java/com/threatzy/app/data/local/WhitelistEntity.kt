package com.threatzy.app.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey

/**
 * Room entity for user-defined trusted destinations.
 */
@Entity(tableName = "whitelist")
data class WhitelistEntity(
    @PrimaryKey
    val value: String, // IP or domain
    val type: String = "unknown", // "ip", "domain", etc.
    val addedAt: Long = System.currentTimeMillis()
)
