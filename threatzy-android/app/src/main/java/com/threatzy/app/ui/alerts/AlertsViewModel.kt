package com.threatzy.app.ui.alerts

import android.app.Application
import android.content.Context
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.threatzy.app.data.local.AlertEntity
import com.threatzy.app.data.local.ThreatDatabase
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class AlertsViewModel(application: Application) : AndroidViewModel(application) {
    private val db = ThreatDatabase.getInstance(application)

    private val _alerts = MutableStateFlow<List<AlertEntity>>(emptyList())
    val alerts: StateFlow<List<AlertEntity>> = _alerts.asStateFlow()

    private val _filterSeverity = MutableStateFlow("All")
    val filterSeverity: StateFlow<String> = _filterSeverity.asStateFlow()

    private val _exportMessage = MutableStateFlow<String?>(null)
    val exportMessage: StateFlow<String?> = _exportMessage.asStateFlow()

    init {
        loadAlerts()
    }

    private fun loadAlerts() {
        viewModelScope.launch(Dispatchers.IO) {
            db.alertDao().getAllAlerts().collectLatest { allAlerts ->
                _alerts.value = if (_filterSeverity.value == "All") {
                    allAlerts
                } else {
                    allAlerts.filter { it.severity.equals(_filterSeverity.value, ignoreCase = true) }
                }
            }
        }
    }

    fun setFilter(severity: String) {
        _filterSeverity.value = severity
        loadAlerts() // Reload with new filter
    }
    
    fun clearExportMessage() {
        _exportMessage.value = null
    }

    fun exportToCsv(context: Context) {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val currentAlerts = _alerts.value
                val fileName = "threatzy_alerts_${System.currentTimeMillis()}.csv"
                // Save to downloads directory or app specific downloads
                val downloadsDir = android.os.Environment.getExternalStoragePublicDirectory(android.os.Environment.DIRECTORY_DOWNLOADS)
                val file = File(downloadsDir, fileName)
                
                val writer = file.bufferedWriter()
                writer.write("ID,Timestamp,Destination,Severity,Score,Action,Count\n")
                
                val dateFormat = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault())
                
                currentAlerts.forEach { alert ->
                    val date = dateFormat.format(Date(alert.timestamp))
                    writer.write("${alert.id},\"${date}\",\"${alert.destination}\",${alert.severity},${alert.threatScore},${alert.actionTaken},${alert.count}\n")
                }
                writer.close()
                _exportMessage.value = "Exported to Downloads/$fileName"
            } catch (e: Exception) {
                _exportMessage.value = "Failed to export: ${e.message}"
            }
        }
    }
}
