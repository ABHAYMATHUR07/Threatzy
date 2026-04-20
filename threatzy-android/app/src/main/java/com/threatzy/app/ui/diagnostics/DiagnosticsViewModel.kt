package com.threatzy.app.ui.diagnostics

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.threatzy.app.data.repository.ThreatRepository
import com.threatzy.app.engine.BloomFilterManager
import com.threatzy.app.engine.RadixTree
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import javax.inject.Inject

data class EngineDiagnosticResult(
    val blocked: Boolean,
    val bloomFilterMatch: Boolean,
    val radixTreeMatch: Boolean
)

@HiltViewModel
class DiagnosticsViewModel @Inject constructor(
    private val repository: ThreatRepository,
    private val bloomFilter: BloomFilterManager,
    private val radixTree: RadixTree
) : ViewModel() {

    private val _matchResult = MutableStateFlow<EngineDiagnosticResult?>(null)
    val matchResult: StateFlow<EngineDiagnosticResult?> = _matchResult.asStateFlow()

    private val _iocCount = MutableStateFlow(0)
    val iocCount: StateFlow<Int> = _iocCount.asStateFlow()

    init {
        refreshStats()
    }

    fun refreshStats() {
        viewModelScope.launch {
            _iocCount.value = repository.getActiveCount()
        }
    }

    private fun extractTarget(input: String): String {
        return try {
            val withScheme = if (!input.startsWith("http://") && !input.startsWith("https://")) {
                "http://$input"
            } else {
                input
            }
            java.net.URI(withScheme).host ?: input
        } catch (e: Exception) {
            input
        }
    }

    fun testMatch(query: String) {
        if (query.isEmpty()) return
        
        val target = extractTarget(query.trim()).lowercase().trimEnd('.')
        
        val inBloom = bloomFilter.mightContain(target)
        // Correct IP/Domain detection
        val isIp = android.util.Patterns.IP_ADDRESS.matcher(target).matches()
        val inRadix = if (!isIp) {
            radixTree.lookupDomain(target)
        } else {
            radixTree.lookupIp(target)
        }

        _matchResult.value = EngineDiagnosticResult(
            blocked = inRadix,
            bloomFilterMatch = inBloom,
            radixTreeMatch = inRadix
        )
    }
}

