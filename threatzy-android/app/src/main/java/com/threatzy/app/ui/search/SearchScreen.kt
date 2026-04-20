package com.threatzy.app.ui.search

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.livedata.observeAsState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.hilt.navigation.compose.hiltViewModel
import com.threatzy.app.data.remote.IocSearchResponse
import com.threatzy.app.ui.theme.*

/**
 * Search Screen — Dedicated IOC search screen with globe icon.
 * Placed between Dashboard and Logs in bottom navigation.
 */
@Composable
fun SearchScreen(
    viewModel: SearchViewModel = hiltViewModel(),
) {
    val searchQuery by viewModel.searchQuery.observeAsState("")
    val searchLoading by viewModel.searchLoading.observeAsState(false)
    val searchResult by viewModel.searchResult.observeAsState(null)
    val searchError by viewModel.searchError.observeAsState(null)

    val isDark = when (ThemeManager.themeMode) {
        ThemeManager.ThemeMode.DARK -> true
        ThemeManager.ThemeMode.LIGHT -> false
        ThemeManager.ThemeMode.SYSTEM -> isSystemInDarkTheme()
    }

    val gradientColors = if (isDark) {
        listOf(GradientStart, BackgroundDark)
    } else {
        listOf(GradientStartLight, BackgroundLight)
    }

    val cardColor = if (isDark) CardDark else CardLight
    val textPrimary = if (isDark) TextPrimary else TextPrimaryLight
    val textSecondary = if (isDark) TextSecondary else TextSecondaryLight
    val focusManager = LocalFocusManager.current

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(colors = gradientColors)
            )
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 16.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Spacer(Modifier.height(12.dp))

        // ── Header ───────────────────────────────────────
        Text(
            text = "IOC Search",
            style = MaterialTheme.typography.headlineMedium,
            color = textPrimary,
            fontWeight = FontWeight.Bold,
        )
        Text(
            text = "Search IP addresses, domains, or URLs against threat databases",
            style = MaterialTheme.typography.bodyMedium,
            color = textSecondary,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(top = 4.dp, bottom = 20.dp),
        )

        // ── Search Bar ───────────────────────────────────
        Card(
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(containerColor = cardColor),
            elevation = CardDefaults.cardElevation(defaultElevation = 4.dp),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 4.dp, vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { viewModel.onSearchQueryChanged(it) },
                    modifier = Modifier.weight(1f),
                    placeholder = {
                        Text(
                            "Search IP, domain, or URL…",
                            color = textSecondary,
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    },
                    leadingIcon = {
                        Icon(
                            Icons.Filled.TravelExplore,
                            contentDescription = "Search",
                            tint = AccentBlue,
                        )
                    },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Uri,
                        imeAction = ImeAction.Search,
                    ),
                    keyboardActions = KeyboardActions(onSearch = {
                        focusManager.clearFocus()
                        viewModel.searchIoc(searchQuery)
                    }),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedTextColor = textPrimary,
                        unfocusedTextColor = textPrimary,
                        focusedBorderColor = AccentBlue,
                        unfocusedBorderColor = Color.Transparent,
                        cursorColor = AccentBlue,
                    ),
                    shape = RoundedCornerShape(12.dp),
                )

                Spacer(Modifier.width(8.dp))

                if (searchLoading) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(40.dp).padding(8.dp),
                        color = AccentBlue,
                        strokeWidth = 2.dp,
                    )
                } else {
                    IconButton(
                        onClick = {
                            focusManager.clearFocus()
                            viewModel.searchIoc(searchQuery)
                        },
                        modifier = Modifier
                            .size(40.dp)
                            .clip(CircleShape)
                            .background(AccentBlue),
                    ) {
                        Icon(
                            Icons.Filled.Search,
                            contentDescription = "Search",
                            tint = Color.White,
                            modifier = Modifier.size(20.dp),
                        )
                    }
                }
            }
        }

        // ── Search Result / Error ────────────────────────
        AnimatedVisibility(
            visible = searchResult != null || searchError != null,
            enter = fadeIn() + slideInVertically(),
            exit = fadeOut() + slideOutVertically(),
        ) {
            Column {
                Spacer(Modifier.height(16.dp))

                searchError?.let { error ->
                    SearchErrorCard(
                        error = error,
                        cardColor = cardColor,
                        textPrimary = textPrimary,
                        onDismiss = { viewModel.clearSearchResult() },
                    )
                }

                searchResult?.let { result ->
                    SearchResultCard(
                        result = result,
                        cardColor = cardColor,
                        textPrimary = textPrimary,
                        textSecondary = textSecondary,
                        onDismiss = { viewModel.clearSearchResult() },
                    )
                }
            }
        }

        // ── Empty state when no search yet ───────────────
        if (searchResult == null && searchError == null && !searchLoading) {
            Spacer(Modifier.height(60.dp))

            Icon(
                imageVector = Icons.Filled.TravelExplore,
                contentDescription = null,
                tint = AccentBlue.copy(alpha = 0.3f),
                modifier = Modifier.size(80.dp),
            )
            Spacer(Modifier.height(16.dp))
            Text(
                text = "Enter an indicator to search",
                style = MaterialTheme.typography.titleMedium,
                color = textSecondary,
            )
            Text(
                text = "Searches local database + ThreatFox, URLhaus,\nVirusTotal, AbuseIPDB, Feodo Tracker",
                style = MaterialTheme.typography.bodySmall,
                color = textSecondary.copy(alpha = 0.7f),
                textAlign = TextAlign.Center,
                modifier = Modifier.padding(top = 4.dp),
            )
        }

        Spacer(Modifier.height(24.dp))
    }
}

// ── Search Result Card ───────────────────────────────────

@Composable
fun SearchResultCard(
    result: IocSearchResponse,
    cardColor: Color,
    textPrimary: Color,
    textSecondary: Color,
    onDismiss: () -> Unit,
) {
    val statusColor = if (result.found) AccentRed else AccentGreen

    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = cardColor),
        elevation = CardDefaults.cardElevation(defaultElevation = 6.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
        ) {
            // Header
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = if (result.found) Icons.Filled.Warning else Icons.Filled.CheckCircle,
                        contentDescription = null,
                        tint = statusColor,
                        modifier = Modifier.size(24.dp),
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = if (result.found) "Threat Detected" else "No Threat Found",
                        style = MaterialTheme.typography.titleMedium,
                        color = statusColor,
                        fontWeight = FontWeight.Bold,
                    )
                }
                IconButton(onClick = onDismiss, modifier = Modifier.size(24.dp)) {
                    Icon(Icons.Filled.Close, "Dismiss", tint = textSecondary)
                }
            }

            Spacer(Modifier.height(8.dp))

            // Query
            Text(
                text = result.query,
                style = MaterialTheme.typography.bodyLarge,
                color = textPrimary,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )

            Spacer(Modifier.height(4.dp))

            // Source badge
            Text(
                text = "Source: ${result.source.replace("_", " ").uppercase()}",
                style = MaterialTheme.typography.labelSmall,
                color = textSecondary,
            )

            if (result.found && result.result != null) {
                Spacer(Modifier.height(12.dp))
                HorizontalDivider(color = textSecondary.copy(alpha = 0.2f))
                Spacer(Modifier.height(12.dp))

                val res = result.result

                // "Why is this malicious?" section for local matches
                if (result.source == "local_db") {
                    Text(
                        text = "\u26A0\uFE0F Why is this malicious?",
                        style = MaterialTheme.typography.titleSmall,
                        color = AccentRed,
                        fontWeight = FontWeight.Bold,
                    )
                    Spacer(Modifier.height(8.dp))
                }

                // Threat Score with color-coded bar
                if (res.threat_score != null) {
                    val scoreColor = when {
                        res.threat_score >= 75 -> AccentRed
                        res.threat_score >= 50 -> AccentYellow
                        res.threat_score >= 25 -> Color(0xFF4CAF50)
                        else -> AccentGreen
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "Threat Score",
                            style = MaterialTheme.typography.bodySmall,
                            color = textSecondary,
                            fontWeight = FontWeight.Medium,
                            modifier = Modifier.weight(0.4f),
                        )
                        Box(modifier = Modifier.weight(0.6f)) {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(8.dp)
                                    .clip(RoundedCornerShape(4.dp))
                                    .background(textSecondary.copy(alpha = 0.2f))
                            )
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth(fraction = (res.threat_score / 100.0).toFloat())
                                    .height(8.dp)
                                    .clip(RoundedCornerShape(4.dp))
                                    .background(scoreColor)
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "${res.threat_score.toInt()}/100",
                            style = MaterialTheme.typography.labelMedium,
                            color = scoreColor,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                }

                // Severity badge
                if (!res.severity.isNullOrBlank()) {
                    val sevColor = when (res.severity.lowercase()) {
                        "c2" -> AccentRed
                        "malware_distribution" -> Color(0xFFFF5722)
                        "phishing" -> AccentYellow
                        "spam" -> AccentBlue
                        else -> textSecondary
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 2.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("Severity: ", style = MaterialTheme.typography.bodySmall, color = textSecondary, fontWeight = FontWeight.Medium)
                        Surface(shape = RoundedCornerShape(4.dp), color = sevColor.copy(alpha = 0.15f)) {
                            Text(
                                text = res.severity.uppercase().replace("_", " "),
                                style = MaterialTheme.typography.labelSmall,
                                color = sevColor,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                            )
                        }
                    }
                }
                if (!res.type.isNullOrBlank()) {
                    SearchDetailRow("Type", res.type.uppercase(), textPrimary, textSecondary)
                }
                if (!res.sources.isNullOrEmpty()) {
                    SearchDetailRow("Flagged By", res.sources.joinToString(", ") { it.uppercase() }, textPrimary, textSecondary)
                }
                if (!res.first_seen.isNullOrBlank()) {
                    SearchDetailRow("First Seen", res.first_seen.take(19).replace("T", " "), textPrimary, textSecondary)
                }
                if (!res.last_seen.isNullOrBlank()) {
                    SearchDetailRow("Last Seen", res.last_seen.take(19).replace("T", " "), textPrimary, textSecondary)
                }
                if (res.active != null) {
                    Row(modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp)) {
                        Text("Status: ", style = MaterialTheme.typography.bodySmall, color = textSecondary, fontWeight = FontWeight.Medium)
                        Surface(
                            shape = RoundedCornerShape(4.dp),
                            color = if (res.active) AccentRed.copy(alpha = 0.15f) else AccentGreen.copy(alpha = 0.15f),
                        ) {
                            Text(
                                text = if (res.active) "ACTIVE THREAT" else "INACTIVE",
                                style = MaterialTheme.typography.labelSmall,
                                color = if (res.active) AccentRed else AccentGreen,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                            )
                        }
                    }
                }

                // OSINT matches with rich per-source detail
                if (!res.osint_matches.isNullOrEmpty()) {
                    Spacer(Modifier.height(12.dp))
                    HorizontalDivider(color = textSecondary.copy(alpha = 0.2f))
                    Spacer(Modifier.height(8.dp))

                    Text(
                        text = "\uD83D\uDD0D ${res.total_matches ?: res.osint_matches.size} OSINT Source(s):",
                        style = MaterialTheme.typography.labelMedium,
                        color = AccentYellow,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Spacer(Modifier.height(4.dp))

                    for (match in res.osint_matches.take(5)) {
                        Card(
                            modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                            shape = RoundedCornerShape(8.dp),
                            colors = CardDefaults.cardColors(containerColor = cardColor.copy(alpha = 0.7f)),
                        ) {
                            Column(modifier = Modifier.padding(10.dp)) {
                                // Source header badge
                                val sourceColor = when (match.source) {
                                    "VirusTotal" -> Color(0xFF394EFF)
                                    "AbuseIPDB" -> Color(0xFFE91E63)
                                    "ThreatFox" -> AccentRed
                                    "URLhaus" -> AccentYellow
                                    "Feodo Tracker" -> Color(0xFFFF5722)
                                    else -> AccentBlue
                                }
                                Surface(shape = RoundedCornerShape(4.dp), color = sourceColor.copy(alpha = 0.15f)) {
                                    Text(
                                        text = match.source,
                                        style = MaterialTheme.typography.labelMedium,
                                        color = sourceColor,
                                        fontWeight = FontWeight.Bold,
                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                                    )
                                }
                                Spacer(Modifier.height(4.dp))

                                // VirusTotal-specific
                                if (match.source == "VirusTotal" && match.malicious_detections != null) {
                                    val detColor = if (match.malicious_detections > 5) AccentRed else if (match.malicious_detections > 0) AccentYellow else AccentGreen
                                    SearchDetailRow("Detections", "${match.malicious_detections}/${match.total_engines ?: 0} engines", detColor, textSecondary)
                                    if ((match.suspicious_detections ?: 0) > 0) {
                                        SearchDetailRow("Suspicious", "${match.suspicious_detections} engines", AccentYellow, textSecondary)
                                    }
                                    if (!match.as_owner.isNullOrBlank()) SearchDetailRow("Network", match.as_owner, textPrimary, textSecondary)
                                    if (!match.country.isNullOrBlank()) SearchDetailRow("Country", match.country, textPrimary, textSecondary)
                                    if (!match.flagged_engines.isNullOrEmpty()) {
                                        Text("Top detections:", style = MaterialTheme.typography.labelSmall, color = textSecondary, modifier = Modifier.padding(top = 4.dp))
                                        for (eng in match.flagged_engines.take(3)) {
                                            Text("  \u2022 ${eng.engine}: ${eng.result ?: eng.category}", style = MaterialTheme.typography.bodySmall, color = AccentRed.copy(alpha = 0.8f))
                                        }
                                    }
                                }
                                // AbuseIPDB-specific
                                else if (match.source == "AbuseIPDB" && match.abuse_confidence_score != null) {
                                    val abuseColor = if (match.abuse_confidence_score > 75) AccentRed else if (match.abuse_confidence_score > 25) AccentYellow else AccentGreen
                                    SearchDetailRow("Abuse Confidence", "${match.abuse_confidence_score}%", abuseColor, textSecondary)
                                    SearchDetailRow("Reports", "${match.total_reports ?: 0} from ${match.num_distinct_users ?: 0} users", textPrimary, textSecondary)
                                    if (!match.isp.isNullOrBlank()) SearchDetailRow("ISP", match.isp, textPrimary, textSecondary)
                                    if (!match.country_code.isNullOrBlank()) SearchDetailRow("Country", match.country_code, textPrimary, textSecondary)
                                    if (match.is_tor == true) {
                                        Surface(shape = RoundedCornerShape(4.dp), color = AccentYellow.copy(alpha = 0.15f)) {
                                            Text("TOR EXIT NODE", style = MaterialTheme.typography.labelSmall, color = AccentYellow,
                                                fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp))
                                        }
                                    }
                                }
                                // Generic
                                else {
                                    if (!match.threat_type.isNullOrBlank()) SearchDetailRow("Threat", match.threat_type, textPrimary, textSecondary)
                                    if (!match.malware.isNullOrBlank()) SearchDetailRow("Malware", match.malware, textPrimary, textSecondary)
                                    if (!match.status.isNullOrBlank()) SearchDetailRow("Status", match.status, textPrimary, textSecondary)
                                    if (!match.tags.isNullOrEmpty()) SearchDetailRow("Tags", match.tags.joinToString(", "), textPrimary, textSecondary)
                                }
                            }
                        }
                    }
                }
            }

            result.note?.let { note ->
                Spacer(Modifier.height(8.dp))
                Text(
                    text = note,
                    style = MaterialTheme.typography.bodySmall,
                    color = textSecondary,
                    fontStyle = androidx.compose.ui.text.font.FontStyle.Italic,
                )
            }
        }
    }
}

@Composable
fun SearchDetailRow(
    label: String,
    value: String,
    textPrimary: Color,
    textSecondary: Color,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 2.dp),
    ) {
        Text(
            text = "$label: ",
            style = MaterialTheme.typography.bodySmall,
            color = textSecondary,
            fontWeight = FontWeight.Medium,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            color = textPrimary,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
fun SearchErrorCard(
    error: String,
    cardColor: Color,
    textPrimary: Color,
    onDismiss: () -> Unit,
) {
    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = cardColor),
        elevation = CardDefaults.cardElevation(defaultElevation = 4.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                Icons.Filled.Error,
                contentDescription = null,
                tint = AccentRed,
                modifier = Modifier.size(20.dp),
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text = error,
                style = MaterialTheme.typography.bodyMedium,
                color = textPrimary,
                modifier = Modifier.weight(1f),
            )
            IconButton(onClick = onDismiss, modifier = Modifier.size(24.dp)) {
                Icon(Icons.Filled.Close, "Dismiss", tint = textPrimary)
            }
        }
    }
}
