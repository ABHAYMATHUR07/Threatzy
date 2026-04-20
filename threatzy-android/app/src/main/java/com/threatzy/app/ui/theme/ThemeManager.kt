package com.threatzy.app.ui.theme

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

/**
 * Simple theme manager using SharedPreferences to persist user's
 * dark/light mode preference.
 *
 * Three modes:
 *   - SYSTEM: follow system setting (default)
 *   - DARK: force dark
 *   - LIGHT: force light
 */
object ThemeManager {
    enum class ThemeMode { SYSTEM, DARK, LIGHT }

    var themeMode by mutableStateOf(ThemeMode.SYSTEM)
        private set

    fun init(context: Context) {
        val prefs = context.getSharedPreferences("threatzy_prefs", Context.MODE_PRIVATE)
        val saved = prefs.getString("theme_mode", "SYSTEM") ?: "SYSTEM"
        themeMode = try { ThemeMode.valueOf(saved) } catch (_: Exception) { ThemeMode.SYSTEM }
    }

    fun setMode(context: Context, mode: ThemeMode) {
        themeMode = mode
        context.getSharedPreferences("threatzy_prefs", Context.MODE_PRIVATE)
            .edit()
            .putString("theme_mode", mode.name)
            .apply()
    }
}
