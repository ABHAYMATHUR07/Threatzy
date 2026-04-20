package com.threatzy.app.ui.settings

import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.graphics.vector.ImageVector
import com.threatzy.app.sync.FeedSyncWorker
import com.threatzy.app.ui.theme.*

/**
 * Settings Screen — Configure backend and sync preferences.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    onNavigateToDiagnostics: () -> Unit = {}
) {
    val context = LocalContext.current
    val prefs = remember {
        context.getSharedPreferences("threatzy_prefs", Context.MODE_PRIVATE)
    }

    var backendUrl by remember {
        mutableStateOf(prefs.getString("backend_url", "http://10.0.2.2:5000") ?: "")
    }
    var syncInterval by remember {
        mutableStateOf(prefs.getLong("sync_interval_hours", 6L).toString())
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 16.dp),
    ) {
        Spacer(Modifier.height(8.dp))

        Text(
            text = "Settings",
            style = MaterialTheme.typography.headlineLarge,
            color = MaterialTheme.colorScheme.onBackground,
            fontWeight = FontWeight.Bold,
        )

        Spacer(Modifier.height(28.dp))

        // ── Appearance ───────────────────────────────────
        SettingSectionHeader(
            icon = Icons.Filled.Palette,
            title = "Appearance",
        )

        Spacer(Modifier.height(12.dp))

        val currentMode = ThemeManager.themeMode

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            ThemeManager.ThemeMode.entries.forEach { mode ->
                val selected = currentMode == mode
                val label = when (mode) {
                    ThemeManager.ThemeMode.SYSTEM -> "System"
                    ThemeManager.ThemeMode.DARK -> "Dark"
                    ThemeManager.ThemeMode.LIGHT -> "Light"
                }
                val icon = when (mode) {
                    ThemeManager.ThemeMode.SYSTEM -> Icons.Filled.BrightnessAuto
                    ThemeManager.ThemeMode.DARK -> Icons.Filled.DarkMode
                    ThemeManager.ThemeMode.LIGHT -> Icons.Filled.LightMode
                }

                FilterChip(
                    selected = selected,
                    onClick = { ThemeManager.setMode(context, mode) },
                    label = { Text(label) },
                    leadingIcon = {
                        Icon(icon, null, modifier = Modifier.size(18.dp))
                    },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(12.dp),
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = AccentBlue.copy(alpha = 0.2f),
                        selectedLabelColor = AccentBlue,
                        selectedLeadingIconColor = AccentBlue,
                    ),
                )
            }
        }

        Spacer(Modifier.height(24.dp))

        // ── Server Configuration ─────────────────────────
        SettingSectionHeader(
            icon = Icons.Filled.Dns,
            title = "Server Configuration",
        )

        Spacer(Modifier.height(12.dp))

        OutlinedTextField(
            value = backendUrl,
            onValueChange = { backendUrl = it },
            label = { Text("Backend URL") },
            placeholder = { Text("http://your-server:5000") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(12.dp),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = AccentBlue,
                unfocusedBorderColor = MaterialTheme.colorScheme.outline,
                focusedLabelColor = AccentBlue,
                cursorColor = AccentBlue,
                focusedTextColor = MaterialTheme.colorScheme.onSurface,
                unfocusedTextColor = MaterialTheme.colorScheme.onSurface,
            ),
            leadingIcon = {
                Icon(Icons.Filled.Link, null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
            },
        )

        Spacer(Modifier.height(16.dp))

        OutlinedTextField(
            value = syncInterval,
            onValueChange = { syncInterval = it.filter { c -> c.isDigit() } },
            label = { Text("Sync Interval (hours)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(12.dp),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = AccentBlue,
                unfocusedBorderColor = MaterialTheme.colorScheme.outline,
                focusedLabelColor = AccentBlue,
                cursorColor = AccentBlue,
                focusedTextColor = MaterialTheme.colorScheme.onSurface,
                unfocusedTextColor = MaterialTheme.colorScheme.onSurface,
            ),
            leadingIcon = {
                Icon(Icons.Filled.Schedule, null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
            },
        )

        Spacer(Modifier.height(24.dp))

        // ── Save Button ──────────────────────────────────
        Button(
            onClick = {
                if (backendUrl.isBlank()) {
                    Toast.makeText(context, "Backend URL required", Toast.LENGTH_SHORT).show()
                    return@Button
                }
                val interval = (syncInterval.toLongOrNull() ?: 6L).coerceAtLeast(1L)
                prefs.edit()
                    .putString("backend_url", backendUrl.trim())
                    .putLong("sync_interval_hours", interval)
                    .apply()

                FeedSyncWorker.enqueue(context)
                Toast.makeText(context, "Settings saved ✓", Toast.LENGTH_SHORT).show()
            },
            modifier = Modifier
                .fillMaxWidth()
                .height(50.dp),
            shape = RoundedCornerShape(14.dp),
            colors = ButtonDefaults.buttonColors(containerColor = AccentBlue),
            elevation = ButtonDefaults.buttonElevation(defaultElevation = 6.dp),
        ) {
            Icon(Icons.Filled.Save, null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text("Save Settings", fontWeight = FontWeight.SemiBold)
        }

        Spacer(Modifier.height(12.dp))

        // ── Sync Now Button ──────────────────────────────
        OutlinedButton(
            onClick = {
                val url = prefs.getString("backend_url", "") ?: ""
                if (url.isEmpty()) {
                    Toast.makeText(context, "Configure backend URL first", Toast.LENGTH_SHORT).show()
                    return@OutlinedButton
                }
                FeedSyncWorker.enqueueNow(context)
                Toast.makeText(context, "Sync triggered…", Toast.LENGTH_SHORT).show()
            },
            modifier = Modifier
                .fillMaxWidth()
                .height(50.dp),
            shape = RoundedCornerShape(14.dp),
            colors = ButtonDefaults.outlinedButtonColors(
                contentColor = AccentGreen,
            ),
            border = ButtonDefaults.outlinedButtonBorder.copy(
                // Use default M3 border
            ),
        ) {
            Icon(Icons.Filled.Sync, null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text("Sync Now", fontWeight = FontWeight.SemiBold)
        }

        Spacer(Modifier.height(32.dp))

        // ── Diagnostics ──────────────────────────────────
        SettingSectionHeader(
            icon = Icons.Filled.BugReport,
            title = "Diagnostics",
        )

        Spacer(Modifier.height(12.dp))

        OutlinedButton(
            onClick = onNavigateToDiagnostics,
            modifier = Modifier
                .fillMaxWidth()
                .height(50.dp),
            shape = RoundedCornerShape(14.dp),
            colors = ButtonDefaults.outlinedButtonColors(
                contentColor = AccentBlue,
            ),
        ) {
            Icon(Icons.Filled.Build, null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text("Open Diagnostics", fontWeight = FontWeight.SemiBold)
        }

        Spacer(Modifier.height(32.dp))

        // ── About Section ────────────────────────────────
        SettingSectionHeader(
            icon = Icons.Filled.Info,
            title = "About",
        )

        Spacer(Modifier.height(12.dp))

        Card(
            shape = RoundedCornerShape(12.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
            ) {
                InfoRow("Version", "1.0.0")
                InfoRow("Engine", "Bloom Filter + Radix Tree")
                InfoRow("Crypto", "RSA-2048, SHA-256")
                InfoRow("Privacy", "Zero traffic inspection")
            }
        }

        Spacer(Modifier.height(32.dp))
    }
}

// ── Section Header ───────────────────────────────────────

@Composable
fun SettingSectionHeader(icon: ImageVector, title: String) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = AccentBlue,
            modifier = Modifier.size(20.dp),
        )
        Spacer(Modifier.width(8.dp))
        Text(
            text = title,
            style = MaterialTheme.typography.titleMedium,
            color = MaterialTheme.colorScheme.onBackground,
            fontWeight = FontWeight.SemiBold,
        )
    }
}

// ── Info Row ─────────────────────────────────────────────

@Composable
fun InfoRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
            fontWeight = FontWeight.Medium,
        )
    }
}

