package com.threatzy.app.ui.dashboard

import android.app.Application
import android.content.Intent
import android.net.VpnService
import android.util.Log
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.LiveData
import androidx.lifecycle.MutableLiveData
import androidx.lifecycle.asLiveData
import androidx.lifecycle.viewModelScope
import com.threatzy.app.data.local.ThreatDatabase
import com.threatzy.app.data.remote.IocSearchResponse
import com.threatzy.app.data.remote.ThreatzyApiService
import com.threatzy.app.data.repository.ThreatRepository
import com.threatzy.app.vpn.ThreatzyVpnService
import com.threatzy.app.vpn.VpnStats
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import javax.inject.Inject

/**
 * ViewModel for the Dashboard screen.
 * Manages VPN state, live statistics, and IOC search.
 */
@HiltViewModel
class DashboardViewModel @Inject constructor(
    application: Application,
    private val repository: ThreatRepository,
    private val apiService: ThreatzyApiService,
) : AndroidViewModel(application) {

    companion object {
        private const val TAG = "DashboardViewModel"
    }

    // ── VPN State ────────────────────────────────────────

    private val _vpnActive = MutableLiveData(false)
    val vpnActive: LiveData<Boolean> = _vpnActive

    // ── Statistics ───────────────────────────────────────

    private val _packetsScanned = MutableLiveData(0L)
    val packetsScanned: LiveData<Long> = _packetsScanned

    private val _threatsBlocked = MutableLiveData(0L)
    val threatsBlocked: LiveData<Long> = _threatsBlocked

    val activeIocCount: LiveData<Int> =
        ThreatDatabase.getInstance(application)
            .iocDao()
            .getActiveCountFlow()
            .asLiveData(viewModelScope.coroutineContext)

    private val _lastSyncTime = MutableLiveData("Never")
    val lastSyncTime: LiveData<String> = _lastSyncTime

    // ── VPN Controls ─────────────────────────────────────

    private fun getLastSyncTimestamp(): Long {
        val prefs = getApplication<Application>().getSharedPreferences(
            "threatzy_prefs", android.content.Context.MODE_PRIVATE
        )
        return prefs.getLong("last_sync_timestamp", 0L)
    }

    init {
        val lastSync = getLastSyncTimestamp()
        if (lastSync > 0L) {
            _lastSyncTime.value = java.text.SimpleDateFormat(
                "MMM dd, HH:mm", java.util.Locale.getDefault()
            ).format(java.util.Date(lastSync))
        }
        startStatsPolling()
    }

    fun toggleVpn() {
        val context = getApplication<Application>()
        if (_vpnActive.value == true) {
            val intent = Intent(context, ThreatzyVpnService::class.java)
            intent.action = ThreatzyVpnService.ACTION_STOP
            context.startService(intent)
            _vpnActive.value = false
        } else {
            val intent = Intent(context, ThreatzyVpnService::class.java)
            intent.action = ThreatzyVpnService.ACTION_START
            context.startService(intent)
            _vpnActive.value = true
        }
    }

    fun prepareVpn(): Intent? {
        return VpnService.prepare(getApplication())
    }

    private fun startStatsPolling() {
        viewModelScope.launch {
            while (isActive) {
                _vpnActive.postValue(VpnStats.isActive.get())
                _packetsScanned.postValue(VpnStats.dnsQueriesScanned.get())
                _threatsBlocked.postValue(VpnStats.dnsQueriesBlocked.get())

                val lastSync = getLastSyncTimestamp()
                if (lastSync > 0L) {
                    _lastSyncTime.postValue(
                        java.text.SimpleDateFormat(
                            "MMM dd, HH:mm", java.util.Locale.getDefault()
                        ).format(java.util.Date(lastSync))
                    )
                }

                delay(1000)
            }
        }
    }
}
