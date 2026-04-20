package com.threatzy.app.ui

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.*
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.threatzy.app.ui.alerts.AlertsScreen
import com.threatzy.app.ui.dashboard.DashboardScreen
import com.threatzy.app.ui.dashboard.DashboardViewModel
import com.threatzy.app.ui.diagnostics.DiagnosticsScreen
import com.threatzy.app.ui.logs.LogsScreen
import com.threatzy.app.ui.search.SearchScreen
import com.threatzy.app.ui.settings.SettingsScreen
import com.threatzy.app.ui.theme.*
import dagger.hilt.android.AndroidEntryPoint

/**
 * Main Activity — Single-Activity architecture with Compose navigation.
 *
 * Hosts:
 *   - Bottom navigation bar (Alert, Search, Dashboard, Logs, Settings)
 *   - NavHost for all screens including Diagnostics
 */
@AndroidEntryPoint
class MainActivity : ComponentActivity() {

    /** Callback holder so the VPN consent result can reach the ViewModel. */
    private var vpnConsentCallback: ((Boolean) -> Unit)? = null

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        vpnConsentCallback?.invoke(result.resultCode == Activity.RESULT_OK)
        vpnConsentCallback = null
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Initialize theme preference
        ThemeManager.init(this)

        setContent {
            ThreatzyTheme {
                ThreatzyApp(
                    onRequestVpnConsent = { viewModel ->
                        val prepareIntent = viewModel.prepareVpn()
                        if (prepareIntent != null) {
                            vpnConsentCallback = { granted ->
                                if (granted) viewModel.toggleVpn()
                            }
                            vpnConsentLauncher.launch(prepareIntent)
                        } else {
                            // Already consented
                            viewModel.toggleVpn()
                        }
                    },
                )
            }
        }
    }
}

// ── Navigation Routes ────────────────────────────────────

private sealed class Screen(val route: String, val label: String, val icon: ImageVector) {
    data object Alerts : Screen("alerts", "Alerts", Icons.Filled.NotificationsActive)
    data object Search : Screen("search", "Search", Icons.Filled.TravelExplore)
    data object Dashboard : Screen("dashboard", "Dashboard", Icons.Filled.Shield)
    data object Logs : Screen("logs", "Logs", Icons.Filled.Dns)
    data object Settings : Screen("settings", "Settings", Icons.Filled.Settings)
}

private val bottomNavItems = listOf(
    Screen.Alerts,
    Screen.Search,
    Screen.Dashboard,
    Screen.Logs,
    Screen.Settings,
)

// ── Root Composable ──────────────────────────────────────

@Composable
private fun ThreatzyApp(
    onRequestVpnConsent: (DashboardViewModel) -> Unit,
) {
    val navController = rememberNavController()
    val navBackStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = navBackStackEntry?.destination?.route

    val isDark = when (ThemeManager.themeMode) {
        ThemeManager.ThemeMode.DARK -> true
        ThemeManager.ThemeMode.LIGHT -> false
        ThemeManager.ThemeMode.SYSTEM -> isSystemInDarkTheme()
    }

    // Hide bottom bar on diagnostics screen
    val showBottomBar = currentRoute != "diagnostics"

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        bottomBar = {
            if (showBottomBar) {
                ThreatzyBottomBar(
                    currentRoute = currentRoute,
                    isDark = isDark,
                    onNavigate = { screen ->
                        navController.navigate(screen.route) {
                            popUpTo(navController.graph.findStartDestination().id) {
                                saveState = true
                            }
                            launchSingleTop = true
                            restoreState = true
                        }
                    },
                )
            }
        },
    ) { innerPadding ->
        NavHost(
            navController = navController,
            startDestination = Screen.Dashboard.route,
            modifier = Modifier.padding(innerPadding),
        ) {
            composable(Screen.Dashboard.route) {
                DashboardScreen(
                    onRequestVpnConsent = onRequestVpnConsent,
                )
            }

            composable(Screen.Alerts.route) {
                AlertsScreen()
            }

            composable(Screen.Search.route) {
                SearchScreen()
            }

            composable(Screen.Logs.route) {
                LogsScreen()
            }

            composable(Screen.Settings.route) {
                SettingsScreen(
                    onNavigateToDiagnostics = {
                        navController.navigate("diagnostics")
                    },
                )
            }

            composable("diagnostics") {
                DiagnosticsScreen(
                    onNavigateBack = {
                        navController.popBackStack()
                    },
                )
            }
        }
    }
}

// ── Bottom Navigation Bar ────────────────────────────────

@Composable
private fun ThreatzyBottomBar(
    currentRoute: String?,
    isDark: Boolean,
    onNavigate: (Screen) -> Unit,
) {
    val navBarBg = if (isDark) SurfaceDark else NavBarLight
    val unselectedTint = if (isDark) TextSecondary else NavBarItemLight
    val selectedTint = if (isDark) AccentBlue else NavBarSelectedLight

    Surface(
        modifier = Modifier.fillMaxWidth(),
        color = navBarBg,
        shadowElevation = 12.dp,
        tonalElevation = 0.dp,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 8.dp, vertical = 8.dp)
                .navigationBarsPadding(),
            horizontalArrangement = Arrangement.SpaceAround,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            bottomNavItems.forEach { screen ->
                val selected = currentRoute == screen.route

                NavigationBarItem(
                    selected = selected,
                    onClick = { onNavigate(screen) },
                    icon = {
                        if (screen is Screen.Dashboard) {
                            // Shield icon with subtle glow when on dashboard
                            Box(contentAlignment = Alignment.Center) {
                                if (selected) {
                                    // Glow effect behind the shield
                                    Box(
                                        modifier = Modifier
                                            .size(36.dp)
                                            .clip(CircleShape)
                                            .background(
                                                Brush.radialGradient(
                                                    colors = listOf(
                                                        AccentBlue.copy(alpha = 0.3f),
                                                        Color.Transparent,
                                                    )
                                                )
                                            )
                                    )
                                }
                                Icon(
                                    imageVector = screen.icon,
                                    contentDescription = screen.label,
                                    modifier = Modifier.size(if (selected) 28.dp else 24.dp),
                                )
                            }
                        } else {
                            Icon(
                                imageVector = screen.icon,
                                contentDescription = screen.label,
                                modifier = Modifier.size(24.dp),
                            )
                        }
                    },
                    label = {
                        Text(
                            text = screen.label,
                            fontSize = 11.sp,
                            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                        )
                    },
                    colors = NavigationBarItemDefaults.colors(
                        selectedIconColor = selectedTint,
                        selectedTextColor = selectedTint,
                        unselectedIconColor = unselectedTint,
                        unselectedTextColor = unselectedTint,
                        indicatorColor = if (isDark) AccentBlue.copy(alpha = 0.12f)
                        else AccentBlueDim.copy(alpha = 0.1f),
                    ),
                )
            }
        }
    }
}
