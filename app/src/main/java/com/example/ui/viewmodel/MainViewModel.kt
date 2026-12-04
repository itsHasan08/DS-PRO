package com.example.ui.viewmodel

import android.net.Uri
import androidx.compose.runtime.Immutable
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.example.domain.engine.ApkAnalyzerEngine
import com.example.domain.engine.ApkProtectionProcessor
import com.example.domain.engine.NativePackRepository
import com.example.domain.engine.formatBytes
import com.example.domain.model.ApkAnalysisResult
import com.example.domain.model.NativePackStatus
import com.example.domain.model.ProtectionConfig
import com.example.domain.model.ProtectionRunResult
import com.example.domain.model.ProtectionStepResult
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

@Immutable
data class ToastEvent(
    val id: Long,
    val message: String,
)

@Immutable
data class DsProUiState(
    val selectedApkUri: String? = null,
    val isLoadingApk: Boolean = false,
    val isRefreshing: Boolean = false,
    val selectedApk: ApkAnalysisResult? = null,
    val apkError: String? = null,
    val config: ProtectionConfig = ProtectionConfig(),
    val isProcessing: Boolean = false,
    val progress: Int = 0,
    val activeStageDetail: String? = null,
    val steps: List<ProtectionStepResult> = emptyList(),
    val runResult: ProtectionRunResult? = null,
    val isExported: Boolean = false,
    val exportedSizeBytes: Long? = null,
    val exportedFileName: String? = null,
    val exportedFolderLabel: String? = null,
    val statusMessage: String? = null,
    val toastEvent: ToastEvent? = null,
    val nativePackStatus: NativePackStatus = NativePackStatus(),
    val isImportingNativePack: Boolean = false,
    val isDownloadingNativePack: Boolean = false,
    val nativeDownloadProgress: Int = 0,
    val nativeDownloadDetail: String? = null,
    val nativePackError: String? = null,
) {
    val hasActiveProtection: Boolean
        get() = config.activeToggleCount > 0

    val isStartEnabled: Boolean
        get() = selectedApkUri != null &&
            selectedApk != null &&
            hasActiveProtection &&
            !isLoadingApk &&
            !isRefreshing &&
            !isProcessing
}

class MainViewModel(
    private val analyzerEngine: ApkAnalyzerEngine,
    private val protectionProcessor: ApkProtectionProcessor,
    private val nativePackRepository: NativePackRepository? = null,
) : ViewModel() {

    private val _uiState = MutableStateFlow(DsProUiState())
    val uiState: StateFlow<DsProUiState> = _uiState.asStateFlow()
    private var apkLoadJob: Job? = null
    private var nativeDownloadJob: Job? = null
    private var toastSequence: Long = 1L

    init {
        nativePackRepository?.let { repo ->
            _uiState.update { it.copy(nativePackStatus = repo.loadStatus()) }
        }
    }

    private fun nextToast(message: String): ToastEvent {
        toastSequence += 1L
        return ToastEvent(id = toastSequence, message = message)
    }

    fun onApkUriSelected(uri: Uri) {
        if (_uiState.value.isProcessing) return
        apkLoadJob?.cancel()
        apkLoadJob = viewModelScope.launch {
            _uiState.update {
                it.copy(
                    selectedApkUri = uri.toString(),
                    isLoadingApk = true,
                    selectedApk = null,
                    apkError = null,
                    runResult = null,
                    steps = emptyList(),
                    progress = 0,
                    activeStageDetail = null,
                    isExported = false,
                    exportedSizeBytes = null,
                    exportedFileName = null,
                    exportedFolderLabel = null,
                )
            }
            val loadResult = analyzerEngine.loadApkFromUri(uri)
            loadResult
                .onSuccess { result ->
                    _uiState.update {
                        it.copy(
                            isLoadingApk = false,
                            selectedApk = result,
                            apkError = null,
                        )
                    }
                }
                .onFailure { err ->
                    if (err is CancellationException) throw err
                    _uiState.update {
                        it.copy(
                            selectedApkUri = null,
                            isLoadingApk = false,
                            selectedApk = null,
                            apkError = err.message ?: "Failed to load APK.",
                        )
                    }
                }
        }
    }

    fun updateConfig(transform: (ProtectionConfig) -> ProtectionConfig) {
        _uiState.update { it.copy(config = transform(it.config)) }
    }

    fun toggleNativeProtection(enabled: Boolean) {
        val state = _uiState.value
        if (enabled && !state.nativePackStatus.isInstalled) {
            _uiState.update {
                it.copy(
                    toastEvent = nextToast("Import or download the Native C++ Engine (.so) pack first."),
                )
            }
            return
        }
        _uiState.update { it.copy(config = it.config.copy(nativeProtection = enabled)) }
    }

    fun importNativePack(uri: Uri) {
        val repo = nativePackRepository ?: return
        val cur = _uiState.value
        if (cur.isProcessing || cur.isImportingNativePack || cur.isDownloadingNativePack) return

        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isImportingNativePack = true,
                    nativePackError = null,
                )
            }
            repo.importFromUri(uri)
                .onSuccess { status ->
                    _uiState.update {
                        it.copy(
                            isImportingNativePack = false,
                            nativePackStatus = status,
                            nativePackError = null,
                            toastEvent = nextToast("Native C++ Engine installed (${status.abis.joinToString(", ")})"),
                        )
                    }
                }
                .onFailure { err ->
                    if (err is CancellationException) throw err
                    val msg = err.message ?: "Failed to import native .so pack."
                    _uiState.update {
                        it.copy(
                            isImportingNativePack = false,
                            nativePackError = msg,
                            toastEvent = nextToast(msg),
                        )
                    }
                }
        }
    }

    fun downloadNativePack(url: String, expectedSha256: String? = null) {
        val repo = nativePackRepository ?: return
        val cur = _uiState.value
        if (cur.isProcessing || cur.isImportingNativePack || cur.isDownloadingNativePack) return

        nativeDownloadJob?.cancel()
        nativeDownloadJob = viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isDownloadingNativePack = true,
                    nativeDownloadProgress = 0,
                    nativeDownloadDetail = "Starting HTTPS download...",
                    nativePackError = null,
                )
            }
            repo.downloadFromUrl(
                rawUrl = url,
                expectedSha256 = expectedSha256,
            ) { pct, detail ->
                _uiState.update {
                    it.copy(
                        nativeDownloadProgress = pct,
                        nativeDownloadDetail = detail,
                    )
                }
            }.onSuccess { status ->
                _uiState.update {
                    it.copy(
                        isDownloadingNativePack = false,
                        nativeDownloadProgress = 100,
                        nativeDownloadDetail = null,
                        nativePackStatus = status,
                        nativePackError = null,
                        toastEvent = nextToast("Native C++ Engine downloaded (${status.abis.joinToString(", ")})"),
                    )
                }
            }.onFailure { err ->
                if (err is CancellationException) throw err
                val msg = err.message ?: "Native pack download failed."
                _uiState.update {
                    it.copy(
                        isDownloadingNativePack = false,
                        nativeDownloadProgress = 0,
                        nativeDownloadDetail = null,
                        nativePackError = msg,
                        toastEvent = nextToast(msg),
                    )
                }
            }
        }
    }

    fun clearNativePack() {
        val repo = nativePackRepository ?: return
        val cur = _uiState.value
        if (cur.isProcessing || cur.isImportingNativePack || cur.isDownloadingNativePack) return
        val status = repo.clearPack()
        _uiState.update {
            it.copy(
                nativePackStatus = status,
                nativePackError = null,
                config = it.config.copy(nativeProtection = false),
                toastEvent = nextToast("Native C++ Engine removed."),
            )
        }
    }

    fun refreshWorkspace() {
        val currentState = _uiState.value
        if (currentState.isProcessing || currentState.isRefreshing) return

        apkLoadJob?.cancel()
        apkLoadJob = null

        viewModelScope.launch {
            val startedAt = System.currentTimeMillis()
            _uiState.update { it.copy(isRefreshing = true) }
            protectionProcessor.clearWorkCache()
            val refreshedPackStatus = nativePackRepository?.loadStatus() ?: currentState.nativePackStatus
            val elapsed = System.currentTimeMillis() - startedAt
            if (elapsed < 340L) {
                delay(340L - elapsed)
            }
            _uiState.value = DsProUiState(
                isRefreshing = false,
                toastEvent = null,
                nativePackStatus = refreshedPackStatus,
            )
        }
    }

    fun startProtection() {
        val state = _uiState.value
        val apk = state.selectedApk
        if (state.selectedApkUri == null || apk == null) {
            _uiState.update { it.copy(toastEvent = nextToast("Please select an APK file first.")) }
            return
        }
        if (!state.hasActiveProtection) {
            _uiState.update { it.copy(toastEvent = nextToast("Enable at least one protection option first.")) }
            return
        }
        if (state.isProcessing) return

        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isProcessing = true,
                    progress = 4,
                    activeStageDetail = "Preparing protection pipeline...",
                    steps = emptyList(),
                    runResult = null,
                    isExported = false,
                    exportedSizeBytes = null,
                    exportedFileName = null,
                    exportedFolderLabel = null,
                )
            }
            val result = protectionProcessor.processApk(apk, state.config) { pct, stageDetail, steps ->
                _uiState.update {
                    it.copy(
                        progress = pct,
                        activeStageDetail = stageDetail,
                        steps = steps,
                    )
                }
            }
            _uiState.update {
                it.copy(
                    isProcessing = false,
                    progress = 100,
                    activeStageDetail = result.summary,
                    steps = result.steps,
                    runResult = result,
                    toastEvent = if (result.isValidBuild) null else nextToast(result.summary),
                )
            }
        }
    }

    fun exportUnsignedApk(destinationUri: Uri) {
        val path = _uiState.value.runResult?.outputApkPath ?: return
        viewModelScope.launch {
            protectionProcessor.exportUnsignedApkDetailed(path, destinationUri)
                .onSuccess { info ->
                    val toastMsg = "APK saved (${formatBytes(info.sizeBytes)})"
                    _uiState.update {
                        it.copy(
                            isExported = true,
                            exportedSizeBytes = info.sizeBytes,
                            exportedFileName = info.fileName,
                            exportedFolderLabel = info.folderLabel,
                            statusMessage = toastMsg,
                            toastEvent = nextToast(toastMsg),
                        )
                    }
                }
                .onFailure { err ->
                    _uiState.update {
                        it.copy(toastEvent = nextToast("Save failed: ${err.message}"))
                    }
                }
        }
    }

    fun consumeToastEvent(eventId: Long) {
        _uiState.update { state ->
            if (state.toastEvent?.id == eventId) {
                state.copy(toastEvent = null, statusMessage = null)
            } else {
                state
            }
        }
    }

    fun clearStatusMessage() {
        _uiState.update { it.copy(statusMessage = null) }
    }

    class Factory(
        private val analyzerEngine: ApkAnalyzerEngine,
        private val protectionProcessor: ApkProtectionProcessor,
        private val nativePackRepository: NativePackRepository? = null,
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return MainViewModel(analyzerEngine, protectionProcessor, nativePackRepository) as T
        }
    }
}
