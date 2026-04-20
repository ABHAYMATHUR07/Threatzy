package com.threatzy.app.ui.logs

import android.app.Application
import android.content.ContentValues
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.util.Log
import android.widget.Toast
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.LiveData
import androidx.lifecycle.MutableLiveData
import androidx.lifecycle.viewModelScope
import com.threatzy.app.data.local.IocEntity
import com.threatzy.app.data.repository.ThreatRepository
import com.threatzy.app.vpn.VpnStats
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.*
import javax.inject.Inject

/**
 * ViewModel for the Logs screen.
 * Polls VpnStats for real-time DNS event logs.
 * Supports filtering by Allowed/Blocked, text search, and log export to text file.
 */
@HiltViewModel
class LogsViewModel @Inject constructor(
    application: Application,
    private val repository: ThreatRepository,
) : AndroidViewModel(application) {

    companion object {
        private const val TAG = "LogsViewModel"
    }

    /**
     * Filter mode for the logs list.
     */
    enum class LogFilter { ALL, ALLOWED, BLOCKED }

    /**
     * A DNS event log entry (allowed or blocked).
     */
    data class DnsLogEntry(
        val timestamp: Long,
        val domain: String,
        val resolvedIps: List<String>,
        val blocked: Boolean,
        val matchType: String,
    )

    private val _events = MutableLiveData<List<DnsLogEntry>>(emptyList())
    val events: LiveData<List<DnsLogEntry>> = _events

    private val _selectedFilter = MutableLiveData(LogFilter.ALL)
    val selectedFilter: LiveData<LogFilter> = _selectedFilter

    private val _filteredEvents = MutableLiveData<List<DnsLogEntry>>(emptyList())
    val filteredEvents: LiveData<List<DnsLogEntry>> = _filteredEvents

    // ── Search ───────────────────────────────────────────
    private val _searchQuery = MutableLiveData("")
    val searchQuery: LiveData<String> = _searchQuery

    // ── Export State ─────────────────────────────────────
    private val _exportStatus = MutableLiveData<String?>(null)
    val exportStatus: LiveData<String?> = _exportStatus

    // IOC detail for clicked log entry
    private val _selectedEventDetail = MutableLiveData<IocEntity?>(null)
    val selectedEventDetail: LiveData<IocEntity?> = _selectedEventDetail

    private val _showDetailDialog = MutableLiveData(false)
    val showDetailDialog: LiveData<Boolean> = _showDetailDialog

    // The selected domain/IP for the detail dialog
    private val _selectedLogEntry = MutableLiveData<DnsLogEntry?>(null)
    val selectedLogEntry: LiveData<DnsLogEntry?> = _selectedLogEntry

    init {
        startPolling()
    }

    /**
     * Change the active filter.
     */
    fun setFilter(filter: LogFilter) {
        _selectedFilter.value = filter
        applyFilter()
    }

    /**
     * Update search query and re-filter.
     */
    fun onSearchQueryChanged(query: String) {
        _searchQuery.value = query
        applyFilter()
    }

    /**
     * Called when a user clicks on a log entry.
     * Looks up the IOC in the local DB and shows details.
     */
    fun onLogEntryClicked(entry: DnsLogEntry) {
        _selectedLogEntry.value = entry
        _showDetailDialog.value = true

        viewModelScope.launch {
            // Try to find IOC details in local DB
            val detail = repository.searchIoc(entry.domain)
                ?: if (entry.resolvedIps.isNotEmpty()) {
                    repository.searchIoc(entry.resolvedIps.first())
                } else null

            _selectedEventDetail.postValue(detail)
        }
    }

    fun dismissDetailDialog() {
        _showDetailDialog.value = false
        _selectedEventDetail.value = null
        _selectedLogEntry.value = null
    }

    /**
     * Export all current (filtered) logs to a text file in Downloads.
     */
    fun exportLogsToFile() {
        viewModelScope.launch {
            try {
                val logs = _filteredEvents.value ?: emptyList()
                if (logs.isEmpty()) {
                    _exportStatus.postValue("No logs to export")
                    return@launch
                }

                val dateFormat = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault())
                val fileDate = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.getDefault()).format(Date())
                val filename = "threatzy_logs_$fileDate.txt"

                val content = buildString {
                    appendLine("╔══════════════════════════════════════════╗")
                    appendLine("║       Threatzy DNS Logs Export           ║")
                    appendLine("║       ${dateFormat.format(Date())}        ║")
                    appendLine("╚══════════════════════════════════════════╝")
                    appendLine()
                    appendLine("Total entries: ${logs.size}")
                    appendLine("Blocked: ${logs.count { it.blocked }}")
                    appendLine("Allowed: ${logs.count { !it.blocked }}")
                    appendLine()
                    appendLine("─".repeat(60))
                    appendLine()

                    for (log in logs) {
                        val time = dateFormat.format(Date(log.timestamp))
                        val status = if (log.blocked) "🚫 BLOCKED" else "✅ ALLOWED"
                        appendLine("[$time] $status")
                        appendLine("  Domain: ${log.domain}")
                        if (log.resolvedIps.isNotEmpty()) {
                            appendLine("  Resolved IPs: ${log.resolvedIps.joinToString(", ")}")
                        }
                        if (log.blocked && log.matchType.isNotBlank()) {
                            appendLine("  Match Type: ${log.matchType}")
                        }
                        appendLine()
                    }
                }

                val context = getApplication<Application>()

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    // Use MediaStore for Android 10+
                    val contentValues = ContentValues().apply {
                        put(MediaStore.Downloads.DISPLAY_NAME, filename)
                        put(MediaStore.Downloads.MIME_TYPE, "text/plain")
                        put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
                    }
                    val uri = context.contentResolver.insert(
                        MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                        contentValues
                    )
                    if (uri != null) {
                        context.contentResolver.openOutputStream(uri)?.use { stream ->
                            stream.write(content.toByteArray())
                        }
                        _exportStatus.postValue("Logs saved to Downloads/$filename")
                    } else {
                        _exportStatus.postValue("Failed to create file")
                    }
                } else {
                    // Legacy file access for older Android
                    @Suppress("DEPRECATION")
                    val downloadsDir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
                    val file = File(downloadsDir, filename)
                    FileOutputStream(file).use { fos ->
                        fos.write(content.toByteArray())
                    }
                    _exportStatus.postValue("Logs saved to Downloads/$filename")
                }

                Log.i(TAG, "Exported ${logs.size} logs to $filename")
            } catch (e: Exception) {
                Log.e(TAG, "Failed to export logs", e)
                _exportStatus.postValue("Export failed: ${e.message}")
            }
        }
    }

    fun clearExportStatus() {
        _exportStatus.value = null
    }

    /**
     * Poll VpnStats every second and convert to UI model.
     */
    private fun startPolling() {
        viewModelScope.launch {
            while (isActive) {
                val dnsEvents = VpnStats.dnsEvents.toList()
                val logEntries = dnsEvents.map { event ->
                    DnsLogEntry(
                        timestamp = event.timestamp,
                        domain = event.domain,
                        resolvedIps = event.resolvedIps,
                        blocked = event.blocked,
                        matchType = event.matchType,
                    )
                }
                _events.postValue(logEntries)
                applyFilter(logEntries)
                delay(1000)
            }
        }
    }

    private fun applyFilter(allEvents: List<DnsLogEntry>? = null) {
        val events = allEvents ?: _events.value ?: emptyList()
        val filter = _selectedFilter.value ?: LogFilter.ALL
        val query = (_searchQuery.value ?: "").trim().lowercase()

        var filtered = when (filter) {
            LogFilter.ALL -> events
            LogFilter.ALLOWED -> events.filter { !it.blocked }
            LogFilter.BLOCKED -> events.filter { it.blocked }
        }

        // Apply text search
        if (query.isNotEmpty()) {
            filtered = filtered.filter { entry ->
                entry.domain.lowercase().contains(query) ||
                entry.resolvedIps.any { it.lowercase().contains(query) } ||
                entry.matchType.lowercase().contains(query)
            }
        }

        _filteredEvents.postValue(filtered)
    }

    /**
     * Clear all events.
     */
    fun clearEvents() {
        VpnStats.dnsEvents.clear()
        _events.postValue(emptyList())
        _filteredEvents.postValue(emptyList())
    }
}
