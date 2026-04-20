package com.threatzy.app.ui.diagnostics

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import com.threatzy.app.sync.FeedSyncWorker
import com.threatzy.app.ui.theme.AccentBlue
import com.threatzy.app.ui.theme.AccentGreen
import com.threatzy.app.ui.theme.AccentRed
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DiagnosticsScreen(
    onNavigateBack: () -> Unit = {},
    viewModel: DiagnosticsViewModel = hiltViewModel()
) {
    val context = LocalContext.current
    var inputQuery by remember { mutableStateOf("") }
    val matchResult by viewModel.matchResult.collectAsState()
    val iocCount by viewModel.iocCount.collectAsState()
    val coroutineScope = rememberCoroutineScope()

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Engine Diagnostics") },
                navigationIcon = {
                    IconButton(onClick = onNavigateBack) {
                        Icon(Icons.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background,
                    titleContentColor = MaterialTheme.colorScheme.onBackground
                )
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .background(MaterialTheme.colorScheme.background)
                .padding(innerPadding)
                .padding(horizontal = 20.dp, vertical = 8.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
        
        Spacer(Modifier.height(32.dp))
        
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(modifier = Modifier.padding(16.dp)) {
                Text(
                    text = "System Status",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
                Spacer(Modifier.height(8.dp))
                Text("Total Active IOCs in DB: $iocCount")
                
                Spacer(Modifier.height(16.dp))
                Button(
                    onClick = {
                        val prefs = context.getSharedPreferences("threatzy_prefs", android.content.Context.MODE_PRIVATE)
                        val backendUrl = prefs.getString("backend_url", "http://10.0.2.2:5000") ?: "http://10.0.2.2:5000"
                        val req = androidx.work.OneTimeWorkRequestBuilder<FeedSyncWorker>()
                            .setConstraints(
                                androidx.work.Constraints.Builder()
                                    .setRequiredNetworkType(androidx.work.NetworkType.CONNECTED)
                                    .build()
                            )
                            .setInputData(
                                androidx.work.Data.Builder()
                                    .putString(FeedSyncWorker.KEY_BACKEND_URL, backendUrl)
                                    .build()
                            )
                            .build()
                        androidx.work.WorkManager.getInstance(context).enqueueUniqueWork(
                            "diag_sync",
                            androidx.work.ExistingWorkPolicy.REPLACE,
                            req
                        )
                        viewModel.refreshStats()
                    },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = AccentBlue)
                ) {
                    Icon(Icons.Filled.Refresh, null)
                    Spacer(Modifier.width(8.dp))
                    Text("Force Sync Now")
                }
            }
        }

        Spacer(Modifier.height(32.dp))

        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(modifier = Modifier.padding(16.dp)) {
                Text(
                    text = "Test Threat Engine",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
                Spacer(Modifier.height(16.dp))
                
                OutlinedTextField(
                    value = inputQuery,
                    onValueChange = { inputQuery = it },
                    label = { Text("Enter Domain or IP") },
                    placeholder = { Text("e.g., evil.com or 1.2.3.4") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp)
                )

                Spacer(Modifier.height(16.dp))

                Button(
                    onClick = { 
                        coroutineScope.launch {
                            viewModel.testMatch(inputQuery.trim())
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = AccentBlue)
                ) {
                    Icon(Icons.Filled.Search, null)
                    Spacer(Modifier.width(8.dp))
                    Text("Evaluate Payload")
                }

                Spacer(Modifier.height(24.dp))

                if (matchResult != null) {
                    val isBlocked = matchResult!!.blocked
                    val color = if (isBlocked) AccentRed else AccentGreen
                    val icon = if (isBlocked) Icons.Filled.Error else Icons.Filled.CheckCircle

                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(icon, null, tint = color, modifier = Modifier.size(28.dp))
                        Spacer(Modifier.width(12.dp))
                        Column {
                            Text(
                                text = if (isBlocked) "Verdict: BLOCKED" else "Verdict: ALLOWED",
                                color = color,
                                fontWeight = FontWeight.Bold,
                                style = MaterialTheme.typography.titleMedium
                            )
                            Text(
                                text = "Bloom Filter: ${matchResult!!.bloomFilterMatch}",
                                style = MaterialTheme.typography.bodyMedium
                            )
                            Text(
                                text = "Radix Tree: ${matchResult!!.radixTreeMatch}",
                                style = MaterialTheme.typography.bodyMedium
                            )
                        }
                    }
                }
                }
            }
        }
    }
}
