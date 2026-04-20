package com.threatzy.app.ui.logs

import androidx.compose.animation.*
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.livedata.observeAsState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.hilt.navigation.compose.hiltViewModel
import com.threatzy.app.data.local.IocEntity
import com.threatzy.app.ui.theme.*
import java.text.SimpleDateFormat
import java.util.*

/**
 * Logs Screen — Real-time list of all DNS events with filter tabs
 * (All / Allowed / Blocked) and clickable items showing IOC details.
 */
@Composable
fun LogsScreen(
    viewModel: LogsViewModel = hiltViewModel(),
) {
    val filteredEvents by viewModel.filteredEvents.observeAsState(emptyList())
    val allEvents by viewModel.events.observeAsState(emptyList())
    val selectedFilter by viewModel.selectedFilter.observeAsState(LogsViewModel.LogFilter.ALL)
    val showDetail by viewModel.showDetailDialog.observeAsState(false)
    val selectedEntry by viewModel.selectedLogEntry.observeAsState(null)
    val iocDetail by viewModel.selectedEventDetail.observeAsState(null)
    val searchQuery by viewModel.searchQuery.observeAsState("")
    val exportStatus by viewModel.exportStatus.observeAsState(null)
    val focusManager = LocalFocusManager.current

    // Show export snackbar
    val snackbarHostState = remember { SnackbarHostState() }
    LaunchedEffect(exportStatus) {
        exportStatus?.let {
            snackbarHostState.showSnackbar(it)
            viewModel.clearExportStatus()
        }
    }

    Box(modifier = Modifier.fillMaxSize()) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .padding(horizontal = 16.dp),
    ) {
        Spacer(Modifier.height(16.dp))

        // ── Header ───────────────────────────────────────
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                text = "DNS Logs",
                style = MaterialTheme.typography.headlineMedium,
                color = MaterialTheme.colorScheme.onBackground,
                fontWeight = FontWeight.Bold,
            )

            Row {
                if (allEvents.isNotEmpty()) {
                    // Export button
                    IconButton(onClick = { viewModel.exportLogsToFile() }) {
                        Icon(
                            Icons.Filled.SaveAlt,
                            contentDescription = "Export Logs",
                            tint = AccentBlue,
                        )
                    }
                    // Clear button
                    TextButton(onClick = { viewModel.clearEvents() }) {
                        Icon(
                            Icons.Filled.ClearAll,
                            contentDescription = "Clear",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(Modifier.width(4.dp))
                        Text("Clear", color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }

        // ── Search Bar ───────────────────────────────────
        if (allEvents.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { viewModel.onSearchQueryChanged(it) },
                modifier = Modifier.fillMaxWidth(),
                placeholder = {
                    Text(
                        "Search logs by domain, IP…",
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                },
                leadingIcon = {
                    Icon(
                        Icons.Filled.Search,
                        contentDescription = "Search",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                },
                trailingIcon = {
                    if (searchQuery.isNotEmpty()) {
                        IconButton(onClick = { viewModel.onSearchQueryChanged("") }) {
                            Icon(
                                Icons.Filled.Clear,
                                contentDescription = "Clear search",
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                },
                singleLine = true,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                keyboardActions = KeyboardActions(onSearch = { focusManager.clearFocus() }),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = AccentBlue,
                    unfocusedBorderColor = MaterialTheme.colorScheme.outline,
                    cursorColor = AccentBlue,
                ),
                shape = RoundedCornerShape(12.dp),
            )
        }

        // ── Filter Tabs (All / Allowed / Blocked) ────────
        if (allEvents.isNotEmpty()) {
            val blockedCount = allEvents.count { it.blocked }
            val allowedCount = allEvents.size - blockedCount

            Spacer(Modifier.height(12.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                FilterChip(
                    label = "All (${allEvents.size})",
                    selected = selectedFilter == LogsViewModel.LogFilter.ALL,
                    onClick = { viewModel.setFilter(LogsViewModel.LogFilter.ALL) },
                    color = AccentBlue,
                )
                FilterChip(
                    label = "Allowed ($allowedCount)",
                    selected = selectedFilter == LogsViewModel.LogFilter.ALLOWED,
                    onClick = { viewModel.setFilter(LogsViewModel.LogFilter.ALLOWED) },
                    color = AccentGreen,
                )
                FilterChip(
                    label = "Blocked ($blockedCount)",
                    selected = selectedFilter == LogsViewModel.LogFilter.BLOCKED,
                    onClick = { viewModel.setFilter(LogsViewModel.LogFilter.BLOCKED) },
                    color = AccentRed,
                )
            }
        }

        Spacer(Modifier.height(16.dp))

        // ── Content ──────────────────────────────────────
        if (allEvents.isEmpty()) {
            // Empty state
            Box(
                modifier = Modifier.fillMaxSize(),
                contentAlignment = Alignment.Center,
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Icon(
                        imageVector = Icons.Filled.Dns,
                        contentDescription = null,
                        tint = AccentBlue.copy(alpha = 0.4f),
                        modifier = Modifier.size(64.dp),
                    )
                    Spacer(Modifier.height(16.dp))
                    Text(
                        text = "No DNS queries yet",
                        style = MaterialTheme.typography.titleLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        text = "Start VPN protection to see DNS activity",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.outline,
                        modifier = Modifier.padding(top = 4.dp),
                    )
                }
            }
        } else if (filteredEvents.isEmpty()) {
            // Filtered empty state
            Box(
                modifier = Modifier.fillMaxSize(),
                contentAlignment = Alignment.Center,
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Icon(
                        imageVector = if (selectedFilter == LogsViewModel.LogFilter.BLOCKED)
                            Icons.Filled.GppBad else Icons.Filled.CheckCircle,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.4f),
                        modifier = Modifier.size(48.dp),
                    )
                    Spacer(Modifier.height(12.dp))
                    Text(
                        text = "No ${selectedFilter.name.lowercase()} entries",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        } else {
            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(8.dp),
                contentPadding = PaddingValues(bottom = 16.dp),
            ) {
                items(filteredEvents, key = { "${it.timestamp}_${it.domain}" }) { event ->
                    DnsLogCard(
                        event = event,
                        onClick = { viewModel.onLogEntryClicked(event) },
                    )
                }
            }
        }
    }

    // ── IOC Detail Dialog ────────────────────────────────
    if (showDetail && selectedEntry != null) {
        IocDetailDialog(
            entry = selectedEntry!!,
            iocDetail = iocDetail,
            onDismiss = { viewModel.dismissDetailDialog() },
        )
    }

    // ── Export Snackbar ──────────────────────────────────
    SnackbarHost(
        hostState = snackbarHostState,
        modifier = Modifier.align(Alignment.BottomCenter),
    )
    } // end Box
}

// ── Filter Chip ──────────────────────────────────────────

@Composable
private fun FilterChip(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    color: androidx.compose.ui.graphics.Color,
) {
    Surface(
        shape = RoundedCornerShape(20.dp),
        color = if (selected) color.copy(alpha = 0.2f)
        else MaterialTheme.colorScheme.surfaceVariant,
        modifier = Modifier.clickable(onClick = onClick),
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelLarge,
            color = if (selected) color else MaterialTheme.colorScheme.onSurfaceVariant,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
        )
    }
}

// ── DNS Log Card (clickable) ─────────────────────────────

@Composable
fun DnsLogCard(
    event: LogsViewModel.DnsLogEntry,
    onClick: () -> Unit,
) {
    val timeFormat = remember { SimpleDateFormat("HH:mm:ss", Locale.getDefault()) }
    val isBlocked = event.blocked

    Card(
        shape = RoundedCornerShape(12.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceVariant,
        ),
        elevation = CardDefaults.cardElevation(defaultElevation = 2.dp),
        modifier = Modifier.clickable(onClick = onClick),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            // ── Status indicator ─────────────────────────
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(
                        if (isBlocked) AccentRed.copy(alpha = 0.15f)
                        else AccentGreen.copy(alpha = 0.15f)
                    ),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = if (isBlocked) Icons.Filled.GppBad else Icons.Filled.CheckCircle,
                    contentDescription = if (isBlocked) "Blocked" else "Allowed",
                    tint = if (isBlocked) AccentRed else AccentGreen,
                    modifier = Modifier.size(22.dp),
                )
            }

            Spacer(Modifier.width(12.dp))

            // ── Details ──────────────────────────────────
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = event.domain,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Row(
                    modifier = Modifier.padding(top = 2.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    // Status badge
                    Surface(
                        shape = RoundedCornerShape(4.dp),
                        color = if (isBlocked) AccentRed.copy(alpha = 0.15f)
                        else AccentBlue.copy(alpha = 0.15f),
                    ) {
                        Text(
                            text = if (isBlocked) "BLOCKED" else "ALLOWED",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (isBlocked) AccentRed else AccentBlue,
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                        )
                    }
                    // Show resolved IP if available
                    if (event.resolvedIps.isNotEmpty()) {
                        Text(
                            text = event.resolvedIps.first(),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }

            // ── Chevron + Timestamp ──────────────────────
            Column(horizontalAlignment = Alignment.End) {
                Text(
                    text = timeFormat.format(Date(event.timestamp)),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.outline,
                )
                Icon(
                    Icons.Filled.ChevronRight,
                    contentDescription = "Details",
                    tint = MaterialTheme.colorScheme.outline,
                    modifier = Modifier.size(16.dp),
                )
            }
        }
    }
}

// ── IOC Detail Dialog ────────────────────────────────────

@Composable
fun IocDetailDialog(
    entry: LogsViewModel.DnsLogEntry,
    iocDetail: IocEntity?,
    onDismiss: () -> Unit,
) {
    Dialog(onDismissRequest = onDismiss) {
        Card(
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.surface,
            ),
            elevation = CardDefaults.cardElevation(defaultElevation = 8.dp),
            modifier = Modifier
                .fillMaxWidth()
                .padding(8.dp),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(20.dp),
            ) {
                // Header
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = if (entry.blocked) Icons.Filled.GppBad else Icons.Filled.CheckCircle,
                            contentDescription = null,
                            tint = if (entry.blocked) AccentRed else AccentGreen,
                            modifier = Modifier.size(28.dp),
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = if (entry.blocked) "Blocked" else "Allowed",
                            style = MaterialTheme.typography.titleLarge,
                            color = if (entry.blocked) AccentRed else AccentGreen,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                    IconButton(onClick = onDismiss, modifier = Modifier.size(28.dp)) {
                        Icon(Icons.Filled.Close, "Close", tint = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }

                Spacer(Modifier.height(16.dp))

                // Domain/IP
                Text(
                    text = entry.domain,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    fontWeight = FontWeight.SemiBold,
                )

                Spacer(Modifier.height(4.dp))

                // Resolved IPs
                if (entry.resolvedIps.isNotEmpty()) {
                    DetailRow("Resolved IP", entry.resolvedIps.joinToString(", "))
                }

                // Match type
                DetailRow("Match Type", entry.matchType)

                // Timestamp
                val timeFormat = remember { SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault()) }
                DetailRow("Time", timeFormat.format(Date(entry.timestamp)))

                // ── IOC Details from local database ──────
                if (iocDetail != null) {
                    Spacer(Modifier.height(12.dp))
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Spacer(Modifier.height(12.dp))

                    Text(
                        text = "IOC Details",
                        style = MaterialTheme.typography.titleSmall,
                        color = AccentRed,
                        fontWeight = FontWeight.Bold,
                    )
                    Spacer(Modifier.height(8.dp))

                    // Threat Score with color
                    val scoreColor = when {
                        iocDetail.score >= 75 -> AccentRed
                        iocDetail.score >= 50 -> AccentYellow
                        iocDetail.score >= 25 -> androidx.compose.ui.graphics.Color(0xFF4CAF50)
                        else -> AccentGreen
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "Threat Score",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.weight(0.4f),
                        )
                        Box(modifier = Modifier.weight(0.6f)) {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(8.dp)
                                    .clip(RoundedCornerShape(4.dp))
                                    .background(MaterialTheme.colorScheme.outlineVariant)
                            )
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth(fraction = (iocDetail.score / 100.0).toFloat())
                                    .height(8.dp)
                                    .clip(RoundedCornerShape(4.dp))
                                    .background(scoreColor)
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "${iocDetail.score.toInt()}/100",
                            style = MaterialTheme.typography.labelMedium,
                            color = scoreColor,
                            fontWeight = FontWeight.Bold,
                        )
                    }

                    Spacer(Modifier.height(8.dp))

                    DetailRow("Type", iocDetail.type.uppercase())
                    DetailRow("Value", iocDetail.value)

                    // Severity badge
                    val sevColor = when (iocDetail.severity.lowercase()) {
                        "c2" -> AccentRed
                        "malware_distribution" -> androidx.compose.ui.graphics.Color(0xFFFF5722)
                        "phishing" -> AccentYellow
                        "spam" -> AccentBlue
                        else -> MaterialTheme.colorScheme.onSurfaceVariant
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            "Severity: ",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            fontWeight = FontWeight.Medium,
                        )
                        Surface(
                            shape = RoundedCornerShape(4.dp),
                            color = sevColor.copy(alpha = 0.15f),
                        ) {
                            Text(
                                text = iocDetail.severity.uppercase().replace("_", " "),
                                style = MaterialTheme.typography.labelSmall,
                                color = sevColor,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                            )
                        }
                    }

                    // Sources
                    if (iocDetail.sources.isNotBlank()) {
                        DetailRow("Sources", iocDetail.sources.uppercase())
                    }

                    // Active status
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp),
                    ) {
                        Text(
                            "Status: ",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            fontWeight = FontWeight.Medium,
                        )
                        Surface(
                            shape = RoundedCornerShape(4.dp),
                            color = if (iocDetail.active) AccentRed.copy(alpha = 0.15f)
                            else AccentGreen.copy(alpha = 0.15f),
                        ) {
                            Text(
                                text = if (iocDetail.active) "ACTIVE THREAT" else "INACTIVE",
                                style = MaterialTheme.typography.labelSmall,
                                color = if (iocDetail.active) AccentRed else AccentGreen,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                            )
                        }
                    }
                } else if (entry.blocked) {
                    Spacer(Modifier.height(12.dp))
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Spacer(Modifier.height(12.dp))
                    Text(
                        text = "This domain/IP was blocked by the threat filter but detailed IOC information is not cached locally.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }

                Spacer(Modifier.height(16.dp))

                // Close button
                Button(
                    onClick = onDismiss,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (entry.blocked) AccentRed else AccentGreen,
                    ),
                ) {
                    Text("Close", fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}

@Composable
private fun DetailRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 2.dp),
    ) {
        Text(
            text = "$label: ",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            fontWeight = FontWeight.Medium,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}
