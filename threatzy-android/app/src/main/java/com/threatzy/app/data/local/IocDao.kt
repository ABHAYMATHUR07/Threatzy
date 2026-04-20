package com.threatzy.app.data.local

import androidx.lifecycle.LiveData
import androidx.room.*
import kotlinx.coroutines.flow.Flow

/**
 * Data Access Object for IOC records.
 */
@Dao
interface IocDao {

    // ── Queries ──────────────────────────────────────────

    @Query("SELECT * FROM iocs WHERE active = 1 ORDER BY score DESC")
    fun getAllActive(): LiveData<List<IocEntity>>

    @Query("SELECT * FROM iocs WHERE active = 1 ORDER BY score DESC")
    fun getAllActiveSync(): List<IocEntity>

    @Query("SELECT * FROM iocs WHERE value = :value LIMIT 1")
    fun getByValue(value: String): IocEntity?

    @Query("SELECT COUNT(*) FROM iocs WHERE active = 1")
    fun getActiveCount(): Int

    @Query("SELECT COUNT(*) FROM iocs WHERE active = 1")
    fun getActiveCountFlow(): Flow<Int>

    @Query("SELECT * FROM iocs WHERE active = 1 AND type = :type")
    suspend fun getByType(type: String): List<IocEntity>

    @Query("SELECT * FROM iocs WHERE active = 1 ORDER BY id ASC LIMIT :limit OFFSET :offset")
    suspend fun getActivePage(limit: Int, offset: Int): List<IocEntity>

    // ── Inserts / Updates ────────────────────────────────

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(ioc: IocEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(iocs: List<IocEntity>)

    // ── Deletes ──────────────────────────────────────────

    @Query("DELETE FROM iocs WHERE value = :value")
    fun deleteByValue(value: String)

    @Query("UPDATE iocs SET active = 0 WHERE value = :value")
    suspend fun deactivate(value: String)

    @Query("DELETE FROM iocs WHERE value IN (:values)")
    suspend fun deleteByValues(values: List<String>)

    @Query("DELETE FROM iocs")
    suspend fun deleteAll()
}
