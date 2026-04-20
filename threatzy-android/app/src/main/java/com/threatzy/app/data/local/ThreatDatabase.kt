package com.threatzy.app.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

/**
 * Room database for the Threatzy app.
 * Stores cached IOC records from the backend.
 */
@Database(
    entities = [IocEntity::class, AlertEntity::class, WhitelistEntity::class],
    version = 2,
    exportSchema = false,
)
abstract class ThreatDatabase : RoomDatabase() {

    abstract fun iocDao(): IocDao
    abstract fun alertDao(): AlertDao
    abstract fun whitelistDao(): WhitelistDao

    companion object {
        private const val DB_NAME = "threatzy_db"

        @Volatile
        private var INSTANCE: ThreatDatabase? = null

        fun getInstance(context: Context): ThreatDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    ThreatDatabase::class.java,
                    DB_NAME,
                )
                    .fallbackToDestructiveMigration()
                    .build()
                    .also { INSTANCE = it }
            }
        }
    }
}
