package com.threatzy.app.data.local

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

/**
 * Room entity representing a cached IOC record.
 */
@Entity(
    tableName = "iocs",
    indices = [
        Index(value = ["value"], unique = true),
        Index(value = ["type"]),
        Index(value = ["active"]),
    ]
)
data class IocEntity(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0,

    /** IOC type: "ip", "domain", or "cidr" */
    val type: String,

    /** IOC value: IP address, domain name, or CIDR block */
    val value: String,

    /** Threat score 0-100 */
    val score: Double = 0.0,

    /** Severity: c2, malware_distribution, phishing, spam, unknown */
    val severity: String = "unknown",

    /** Comma-separated source feed names */
    val sources: String = "",

    /** Whether this IOC is currently active */
    val active: Boolean = true,

    /** Timestamp when this record was last synced (epoch millis) */
    val lastSynced: Long = System.currentTimeMillis(),
)
