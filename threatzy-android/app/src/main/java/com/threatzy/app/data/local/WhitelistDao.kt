package com.threatzy.app.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query

@Dao
interface WhitelistDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(whitelistEntity: WhitelistEntity)

    @Query("DELETE FROM whitelist WHERE value = :value")
    suspend fun deleteByValue(value: String)

    @Query("SELECT * FROM whitelist")
    suspend fun getAll(): List<WhitelistEntity>

    @Query("SELECT COUNT(*) FROM whitelist WHERE value = :value")
    suspend fun isWhitelisted(value: String): Int
}
