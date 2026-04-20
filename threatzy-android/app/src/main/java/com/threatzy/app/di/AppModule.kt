package com.threatzy.app.di

import android.content.Context
import android.content.SharedPreferences
import com.threatzy.app.data.local.IocDao
import com.threatzy.app.data.local.ThreatDatabase
import com.threatzy.app.data.remote.ThreatzyApiService
import com.threatzy.app.data.repository.ThreatRepository
import com.threatzy.app.engine.BloomFilterManager
import com.threatzy.app.engine.RadixTree
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import okhttp3.OkHttpClient
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import java.util.concurrent.TimeUnit
import javax.inject.Singleton

/**
 * Hilt module providing application-wide dependencies.
 */
@Module
@InstallIn(SingletonComponent::class)
object AppModule {

    // ── Network ──────────────────────────────────────────

    @Provides
    @Singleton
    fun provideOkHttpClient(): OkHttpClient {
        return OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
            .writeTimeout(15, TimeUnit.SECONDS)
            .build()
    }

    @Provides
    @Singleton
    fun provideRetrofit(
        @ApplicationContext context: Context,
        okHttpClient: OkHttpClient,
    ): Retrofit {
        val prefs = context.getSharedPreferences("threatzy_prefs", Context.MODE_PRIVATE)
        val savedUrl = prefs.getString("backend_url", "http://10.0.2.2:5000")
            ?: "http://10.0.2.2:5000"
            
        val baseUrl = if (savedUrl.endsWith("/")) savedUrl else "$savedUrl/"

        return Retrofit.Builder()
            .baseUrl(baseUrl)
            .client(okHttpClient)
            .addConverterFactory(GsonConverterFactory.create())
            .build()
    }

    @Provides
    @Singleton
    fun provideApiService(retrofit: Retrofit): ThreatzyApiService {
        return retrofit.create(ThreatzyApiService::class.java)
    }

    // ── Database ─────────────────────────────────────────

    @Provides
    @Singleton
    fun provideDatabase(@ApplicationContext context: Context): ThreatDatabase {
        return ThreatDatabase.getInstance(context)
    }

    @Provides
    @Singleton
    fun provideIocDao(database: ThreatDatabase): IocDao {
        return database.iocDao()
    }

    // ── Threat Engine ────────────────────────────────────

    @Provides
    @Singleton
    fun provideBloomFilter(): BloomFilterManager {
        return BloomFilterManager(expectedInsertions = 100_000)
    }

    @Provides
    @Singleton
    fun provideRadixTree(): RadixTree {
        return RadixTree()
    }

    // ── SharedPreferences ────────────────────────────────

    @Provides
    @Singleton
    fun provideSharedPreferences(
        @ApplicationContext context: Context,
    ): SharedPreferences {
        return context.getSharedPreferences("threatzy_prefs", Context.MODE_PRIVATE)
    }

    // ── Threat Matcher ───────────────────────────────────

    @Provides
    @Singleton
    fun provideThreatMatcher(
        bloomFilter: BloomFilterManager,
        radixTree: RadixTree
    ): com.threatzy.app.engine.ThreatMatcher {
        return com.threatzy.app.engine.ThreatMatcher(bloomFilter, radixTree)
    }

    // ── Repository ───────────────────────────────────────

    @Provides
    @Singleton
    fun provideThreatRepository(
        @ApplicationContext context: Context,
        bloomFilter: BloomFilterManager,
        radixTree: RadixTree,
        threatMatcher: com.threatzy.app.engine.ThreatMatcher
    ): ThreatRepository {
        return ThreatRepository(context, bloomFilter, radixTree, threatMatcher)
    }
}
