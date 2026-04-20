package com.threatzy.app.ui.dashboard

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.*
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.livedata.observeAsState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.hilt.navigation.compose.hiltViewModel
import com.threatzy.app.ui.theme.*

/**
 * Dashboard Screen — Main composable for the app.
 *
 * Shows:
 *   - Animated shield with VPN status
 *   - VPN toggle button
 *   - Stats cards (packets scanned, threats blocked, active IOCs)
 *   - Last sync info
 */
@Composable
fun DashboardScreen(
    viewModel: DashboardViewModel = hiltViewModel(),
    onRequestVpnConsent: (DashboardViewModel) -> Unit = {},
) {
    val vpnActive by viewModel.vpnActive.observeAsState(false)
    val packetsScanned by viewModel.packetsScanned.observeAsState(0L)
    val threatsBlocked by viewModel.threatsBlocked.observeAsState(0L)
    val activeIocCount by viewModel.activeIocCount.observeAsState(0)
    val lastSyncTime by viewModel.lastSyncTime.observeAsState("Never")

    val isDark = when (ThemeManager.themeMode) {
        ThemeManager.ThemeMode.DARK -> true
        ThemeManager.ThemeMode.LIGHT -> false
        ThemeManager.ThemeMode.SYSTEM -> isSystemInDarkTheme()
    }

    val infiniteTransition = rememberInfiniteTransition(label = "shield_pulse")
    val pulseScale by infiniteTransition.animateFloat(
        initialValue = 1f,
        targetValue = if (vpnActive) 1.08f else 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(1200, easing = EaseInOutSine),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "pulse",
    )

    val shieldColor by animateColorAsState(
        targetValue = if (vpnActive) ShieldGreen else ShieldRed,
        animationSpec = tween(500),
        label = "shield_color",
    )

    val gradientColors = if (isDark) {
        listOf(GradientStart, BackgroundDark)
    } else {
        listOf(GradientStartLight, BackgroundLight)
    }

    val cardColor = if (isDark) CardDark else CardLight
    val textPrimary = if (isDark) TextPrimary else TextPrimaryLight
    val textSecondary = if (isDark) TextSecondary else TextSecondaryLight

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    colors = gradientColors,
                )
            )
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 16.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Spacer(Modifier.height(24.dp))

        // ── Shield Icon ──────────────────────────────────
        Box(
            modifier = Modifier
                .size(120.dp)
                .scale(pulseScale)
                .shadow(
                    elevation = if (vpnActive) 24.dp else 8.dp,
                    shape = CircleShape,
                    ambientColor = shieldColor.copy(alpha = 0.3f),
                    spotColor = shieldColor.copy(alpha = 0.5f),
                )
                .clip(CircleShape)
                .background(
                    Brush.radialGradient(
                        colors = listOf(
                            shieldColor.copy(alpha = 0.3f),
                            shieldColor.copy(alpha = 0.1f),
                            Color.Transparent,
                        ),
                    )
                ),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = Icons.Filled.Shield,
                contentDescription = "Protection Status",
                tint = shieldColor,
                modifier = Modifier.size(64.dp),
            )
        }

        Spacer(Modifier.height(16.dp))

        // ── Status Text ──────────────────────────────────
        Text(
            text = if (vpnActive) "Protection Active" else "Protection Off",
            style = MaterialTheme.typography.headlineMedium,
            color = shieldColor,
            fontWeight = FontWeight.Bold,
        )

        Text(
            text = if (vpnActive) "Your traffic is being monitored for threats"
            else "Tap below to enable real-time protection",
            style = MaterialTheme.typography.bodyMedium,
            color = textSecondary,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(top = 4.dp),
        )

        Spacer(Modifier.height(28.dp))

        // ── VPN Toggle Button ────────────────────────────
        Button(
            onClick = {
                if (vpnActive) {
                    viewModel.toggleVpn()
                } else {
                    onRequestVpnConsent(viewModel)
                }
            },
            modifier = Modifier
                .fillMaxWidth(0.7f)
                .height(52.dp),
            shape = RoundedCornerShape(26.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = if (vpnActive) AccentRed else AccentGreen,
            ),
            elevation = ButtonDefaults.buttonElevation(
                defaultElevation = 8.dp,
                pressedElevation = 4.dp,
            ),
        ) {
            Icon(
                imageVector = if (vpnActive) Icons.Filled.Stop else Icons.Filled.PlayArrow,
                contentDescription = null,
                modifier = Modifier.size(20.dp),
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text = if (vpnActive) "Stop Protection" else "Start Protection",
                fontSize = 16.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }

        Spacer(Modifier.height(36.dp))

        // ── Stats Grid ───────────────────────────────────
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            StatCard(
                modifier = Modifier.weight(1f),
                icon = Icons.Filled.Radar,
                value = formatCount(packetsScanned),
                label = "Scanned",
                color = AccentBlue,
                cardColor = cardColor,
                textPrimary = textPrimary,
                textSecondary = textSecondary,
            )
            StatCard(
                modifier = Modifier.weight(1f),
                icon = Icons.Filled.Block,
                value = formatCount(threatsBlocked),
                label = "Blocked",
                color = AccentRed,
                cardColor = cardColor,
                textPrimary = textPrimary,
                textSecondary = textSecondary,
            )
        }

        Spacer(Modifier.height(12.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            StatCard(
                modifier = Modifier.weight(1f),
                icon = Icons.Filled.Security,
                value = formatCount(activeIocCount.toLong()),
                label = "IOC Rules",
                color = AccentYellow,
                cardColor = cardColor,
                textPrimary = textPrimary,
                textSecondary = textSecondary,
            )
            StatCard(
                modifier = Modifier.weight(1f),
                icon = Icons.Filled.Sync,
                value = lastSyncTime,
                label = "Last Sync",
                color = AccentPurple,
                isTextValue = true,
                cardColor = cardColor,
                textPrimary = textPrimary,
                textSecondary = textSecondary,
            )
        }

        Spacer(Modifier.height(24.dp))
    }
}

// ── Stat Card Composable ─────────────────────────────────

@Composable
fun StatCard(
    modifier: Modifier = Modifier,
    icon: ImageVector,
    value: String,
    label: String,
    color: Color,
    isTextValue: Boolean = false,
    cardColor: Color = CardDark,
    textPrimary: Color = TextPrimary,
    textSecondary: Color = TextSecondary,
) {
    Card(
        modifier = modifier,
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(
            containerColor = cardColor,
        ),
        elevation = CardDefaults.cardElevation(defaultElevation = 4.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = label,
                tint = color.copy(alpha = 0.7f),
                modifier = Modifier.size(24.dp),
            )
            Spacer(Modifier.height(8.dp))
            Text(
                text = value,
                style = if (isTextValue) MaterialTheme.typography.bodyMedium
                else MaterialTheme.typography.headlineMedium,
                color = color,
                fontWeight = FontWeight.Bold,
                textAlign = TextAlign.Center,
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = textSecondary,
            )
        }
    }
}

private fun formatCount(count: Long): String {
    return when {
        count >= 1_000_000 -> String.format("%.1fM", count / 1_000_000.0)
        count >= 1_000 -> String.format("%.1fK", count / 1_000.0)
        else -> count.toString()
    }
}
