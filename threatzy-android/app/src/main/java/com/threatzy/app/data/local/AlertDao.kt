package com.threatzy.app.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface AlertDao {
    @Insert
    suspend fun insert(alert: AlertEntity): Long

    @Query("SELECT * FROM alerts ORDER BY timestamp DESC")
    fun getAllAlerts(): Flow<List<AlertEntity>>

    @Query("UPDATE alerts SET actionTaken = :action WHERE id = :alertId")
    suspend fun updateAction(alertId: Long, action: String)
    
    @Query("UPDATE alerts SET actionTaken = :action WHERE destination = :destination")
    suspend fun updateActionByDestination(destination: String, action: String)

    @Query("DELETE FROM alerts")
    suspend fun clearAlerts()
}
