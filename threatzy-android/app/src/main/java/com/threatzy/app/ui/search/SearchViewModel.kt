package com.threatzy.app.ui.search

import android.app.Application
import android.util.Log
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.LiveData
import androidx.lifecycle.MutableLiveData
import androidx.lifecycle.viewModelScope
import com.threatzy.app.data.remote.IocSearchResponse
import com.threatzy.app.data.remote.IocSearchResult
import com.threatzy.app.data.remote.ThreatzyApiService
import com.threatzy.app.data.repository.ThreatRepository
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.launch
import javax.inject.Inject

/**
 * ViewModel for the Search screen.
 * Handles IOC search via local DB and backend OSINT APIs.
 */
@HiltViewModel
class SearchViewModel @Inject constructor(
    application: Application,
    private val repository: ThreatRepository,
    private val apiService: ThreatzyApiService,
) : AndroidViewModel(application) {

    companion object {
        private const val TAG = "SearchViewModel"
    }

    // ── Search State ─────────────────────────────────────

    private val _searchQuery = MutableLiveData("")
    val searchQuery: LiveData<String> = _searchQuery

    private val _searchLoading = MutableLiveData(false)
    val searchLoading: LiveData<Boolean> = _searchLoading

    private val _searchResult = MutableLiveData<IocSearchResponse?>(null)
    val searchResult: LiveData<IocSearchResponse?> = _searchResult

    private val _searchError = MutableLiveData<String?>(null)
    val searchError: LiveData<String?> = _searchError

    fun onSearchQueryChanged(query: String) {
        _searchQuery.value = query
    }

    /**
     * Search for an IOC via the backend API.
     * First checks local DB, then queries OSINT sources.
     */
    fun searchIoc(query: String) {
        val trimmed = query.trim()
        if (trimmed.isEmpty()) {
            _searchError.value = "Please enter an IP, domain, or URL"
            return
        }

        _searchLoading.value = true
        _searchError.value = null
        _searchResult.value = null

        viewModelScope.launch {
            try {
                // First: quick local check
                val localMatch = repository.searchIoc(trimmed)
                if (localMatch != null) {
                    _searchResult.value = IocSearchResponse(
                        query = trimmed,
                        found = true,
                        source = "local_db",
                        timestamp = null,
                        result = IocSearchResult(
                            type = localMatch.type,
                            value = localMatch.value,
                            threat_score = localMatch.score,
                            severity = localMatch.severity,
                            sources = localMatch.sources.split(",").filter { it.isNotBlank() },
                            source_count = localMatch.sources.split(",").filter { it.isNotBlank() }.size,
                            first_seen = null,
                            last_seen = null,
                            active = localMatch.active,
                            query_type = null,
                            osint_matches = null,
                            total_matches = null,
                        ),
                        note = "Found in local threat database",
                    )
                    _searchLoading.value = false
                    return@launch
                }

                // Then: call backend search API
                val response = apiService.searchIoc(trimmed)
                if (response.isSuccessful && response.body() != null) {
                    _searchResult.value = response.body()
                } else {
                    _searchError.value = "Search failed: ${response.code()}"
                }
            } catch (e: Exception) {
                Log.e(TAG, "Search failed", e)
                _searchError.value = "Search failed: ${e.message}"
            } finally {
                _searchLoading.value = false
            }
        }
    }

    fun clearSearchResult() {
        _searchResult.value = null
        _searchError.value = null
        _searchQuery.value = ""
    }
}
