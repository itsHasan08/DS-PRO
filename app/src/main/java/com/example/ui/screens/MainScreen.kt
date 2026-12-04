package com.example.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.grid.rememberLazyGridState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.CloudDownload
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.material3.pulltorefresh.PullToRefreshDefaults.Indicator
import androidx.compose.material3.pulltorefresh.rememberPullToRefreshState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.R
import com.example.domain.engine.formatBytes
import com.example.domain.model.ApkAnalysisResult
import com.example.domain.model.NativePackStatus
import com.example.domain.model.ProtectionConfig
import com.example.domain.model.ProtectionFeatureInfo
import com.example.domain.model.ProtectionSection
import com.example.ui.components.CenteredToastHost
import com.example.ui.components.DeveloperInfoDialog
import com.example.ui.components.DsProTopBar
import com.example.ui.components.FeatureInfoDialog
import com.example.ui.components.GridGroupHeader
import com.example.ui.components.GridToggleTile
import com.example.ui.components.KeyValueLine
import com.example.ui.components.ProtectionPipelineCard
import com.example.ui.components.SectionCard
import com.example.ui.components.StatusPill
import com.example.ui.theme.BorderSubtle
import com.example.ui.theme.CharcoalText
import com.example.ui.theme.ErrorRed
import com.example.ui.theme.ErrorTint
import com.example.ui.theme.ProBlue
import com.example.ui.theme.ProBlueTint
import com.example.ui.theme.PureWhite
import com.example.ui.theme.SuccessEmerald
import com.example.ui.theme.SuccessTint
import com.example.ui.theme.TealAccent
import com.example.ui.theme.TealTint
import com.example.ui.theme.WarningAmber
import com.example.ui.theme.WarningTint
import com.example.ui.viewmodel.DsProUiState
import com.example.ui.viewmodel.MainViewModel
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withTimeoutOrNull

@Immutable
private data class ToggleDescriptor(
    val info: ProtectionFeatureInfo,
    val tag: String,
    val readValue: (ProtectionConfig) -> Boolean,
    val onToggle: (Boolean) -> Unit,
)

@Immutable
private data class MainChromeState(
    val selectedApk: ApkAnalysisResult?,
    val hasSelectedUri: Boolean,
    val isLoadingApk: Boolean,
    val apkError: String?,
    val isRefreshing: Boolean,
    val config: ProtectionConfig,
    val isStartEnabled: Boolean,
    val nativePackStatus: NativePackStatus,
    val isImportingNativePack: Boolean,
    val isDownloadingNativePack: Boolean,
    val nativeDownloadProgress: Int,
    val nativeDownloadDetail: String?,
    val nativePackError: String?,
    val isProcessing: Boolean,
)

@Immutable
private data class PipelineScrollTrigger(
    val isActive: Boolean,
    val isProcessing: Boolean,
    val stepCount: Int,
    val hasResult: Boolean,
    val isExported: Boolean,
)

@OptIn(ExperimentalLayoutApi::class, ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(
    viewModel: MainViewModel,
) {
    val chromeFlow = remember(viewModel) {
        viewModel.uiState
            .map { state ->
                MainChromeState(
                    selectedApk = state.selectedApk,
                    hasSelectedUri = state.selectedApkUri != null,
                    isLoadingApk = state.isLoadingApk,
                    apkError = state.apkError,
                    isRefreshing = state.isRefreshing,
                    config = state.config,
                    isStartEnabled = state.isStartEnabled,
                    nativePackStatus = state.nativePackStatus,
                    isImportingNativePack = state.isImportingNativePack,
                    isDownloadingNativePack = state.isDownloadingNativePack,
                    nativeDownloadProgress = state.nativeDownloadProgress,
                    nativeDownloadDetail = state.nativeDownloadDetail,
                    nativePackError = state.nativePackError,
                    isProcessing = state.isProcessing,
                )
            }
            .distinctUntilChanged()
    }
    val chrome by chromeFlow.collectAsStateWithLifecycle(
        initialValue = MainChromeState(
            selectedApk = viewModel.uiState.value.selectedApk,
            hasSelectedUri = viewModel.uiState.value.selectedApkUri != null,
            isLoadingApk = viewModel.uiState.value.isLoadingApk,
            apkError = viewModel.uiState.value.apkError,
            isRefreshing = viewModel.uiState.value.isRefreshing,
            config = viewModel.uiState.value.config,
            isStartEnabled = viewModel.uiState.value.isStartEnabled,
            nativePackStatus = viewModel.uiState.value.nativePackStatus,
            isImportingNativePack = viewModel.uiState.value.isImportingNativePack,
            isDownloadingNativePack = viewModel.uiState.value.isDownloadingNativePack,
            nativeDownloadProgress = viewModel.uiState.value.nativeDownloadProgress,
            nativeDownloadDetail = viewModel.uiState.value.nativeDownloadDetail,
            nativePackError = viewModel.uiState.value.nativePackError,
            isProcessing = viewModel.uiState.value.isProcessing,
        ),
    )

    val snackbarHostState = remember { SnackbarHostState() }
    var activeInfoDialog by remember { mutableStateOf<Pair<ProtectionFeatureInfo, Boolean>?>(null) }
    var showDeveloperInfo by remember { mutableStateOf(false) }
    var showNativeDownloadDialog by remember { mutableStateOf(false) }
    val pullToRefreshState = rememberPullToRefreshState()
    val gridState = rememberLazyGridState()

    val apkPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            viewModel.onApkUriSelected(uri)
        }
    }

    val nativePackPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            viewModel.importNativePack(uri)
        }
    }

    val exportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/vnd.android.package-archive"),
    ) { uri ->
        if (uri != null) {
            viewModel.exportUnsignedApk(uri)
        }
    }

    val runtimeDescriptors = remember(viewModel) { buildRuntimeDescriptors(viewModel) }
    val binaryDescriptors = remember(viewModel) { buildBinaryDescriptors(viewModel) }
    val onOpenApkPicker = remember(apkPickerLauncher) {
        {
            apkPickerLauncher.launch(
                arrayOf(
                    "application/vnd.android.package-archive",
                    "application/octet-stream",
                    "*/*",
                ),
            )
        }
    }
    val onOpenNativePackPicker = remember(nativePackPickerLauncher) {
        {
            nativePackPickerLauncher.launch(
                arrayOf(
                    "application/zip",
                    "application/vnd.android.package-archive",
                    "application/octet-stream",
                    "*/*",
                ),
            )
        }
    }
    val onStartProtection = remember(viewModel) { { viewModel.startProtection() } }
    val onRefreshWorkspace = remember(viewModel) { { viewModel.refreshWorkspace() } }
    val onShowDeveloperInfo = remember { { showDeveloperInfo = true } }
    val onLaunchExport = remember(exportLauncher, viewModel) {
        {
            val pkg = viewModel.uiState.value.selectedApk?.packageName ?: "app"
            exportLauncher.launch("${pkg}_dspro_protected.apk")
        }
    }

    MainSideEffects(
        uiStateFlow = viewModel.uiState,
        snackbarHostState = snackbarHostState,
        gridState = gridState,
        hasSelectedUri = chrome.hasSelectedUri,
        isRefreshing = chrome.isRefreshing,
        onConsumeToast = { id -> viewModel.consumeToastEvent(id) },
    )

    activeInfoDialog?.let { (info, enabled) ->
        FeatureInfoDialog(
            info = info,
            isEnabled = enabled,
            onDismiss = { activeInfoDialog = null },
        )
    }

    if (showDeveloperInfo) {
        DeveloperInfoDialog(onDismiss = { showDeveloperInfo = false })
    }

    if (showNativeDownloadDialog) {
        NativePackDownloadDialog(
            initialUrl = chrome.nativePackStatus.lastDownloadUrl,
            onDismiss = { showNativeDownloadDialog = false },
            onConfirmDownload = { url, sha ->
                showNativeDownloadDialog = false
                viewModel.downloadNativePack(url, sha)
            },
        )
    }

    val cfg = chrome.config
    val runtimeActiveCount = remember(cfg) { cfg.activeCountFor(ProtectionSection.RUNTIME_GUARD) }
    val binaryActiveCount = remember(cfg) { cfg.activeCountFor(ProtectionSection.BINARY_HARDENING) }

    Box(modifier = Modifier.fillMaxSize()) {
        Scaffold(
            modifier = Modifier
                .fillMaxSize()
                .background(PureWhite),
            containerColor = PureWhite,
            contentWindowInsets = WindowInsets.navigationBars,
            topBar = {
                DsProTopBar(onInfoClick = onShowDeveloperInfo)
            },
        ) { innerPadding ->
            PullToRefreshBox(
                isRefreshing = chrome.isRefreshing,
                onRefresh = onRefreshWorkspace,
                state = pullToRefreshState,
                indicator = {
                    Indicator(
                        modifier = Modifier.align(Alignment.TopCenter),
                        isRefreshing = chrome.isRefreshing,
                        containerColor = PureWhite,
                        color = ProBlue,
                        state = pullToRefreshState,
                    )
                },
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
            ) {
                Box(
                    modifier = Modifier.fillMaxSize(),
                    contentAlignment = Alignment.TopCenter,
                ) {
                    LazyVerticalGrid(
                        state = gridState,
                        columns = GridCells.Adaptive(minSize = 156.dp),
                        modifier = Modifier
                            .fillMaxSize()
                            .widthIn(max = 840.dp),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 14.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        // 1. Select APK + Metadata + Protection Badge (Full Span)
                        item(
                            key = "apk_selector_card",
                            span = { GridItemSpan(maxLineSpan) },
                            contentType = { "apk_card" },
                        ) {
                            ApkSelectorCard(
                                selectedApk = chrome.selectedApk,
                                isLoadingApk = chrome.isLoadingApk,
                                apkError = chrome.apkError,
                                onSelectApkClick = onOpenApkPicker,
                            )
                        }

                        // 1b. Native C++ Engine (.so) Import / Download + Shield Switch (Full Span)
                        item(
                            key = "native_engine_card",
                            span = { GridItemSpan(maxLineSpan) },
                            contentType = { "native_card" },
                        ) {
                            NativeEngineSectionCard(
                                status = chrome.nativePackStatus,
                                isImporting = chrome.isImportingNativePack,
                                isDownloading = chrome.isDownloadingNativePack,
                                downloadProgress = chrome.nativeDownloadProgress,
                                downloadDetail = chrome.nativeDownloadDetail,
                                errorMessage = chrome.nativePackError,
                                isBusy = chrome.isProcessing,
                                nativeShieldEnabled = cfg.nativeProtection,
                                onImportClick = onOpenNativePackPicker,
                                onDownloadClick = { showNativeDownloadDialog = true },
                                onClearClick = { viewModel.clearNativePack() },
                                onToggleNativeShield = { viewModel.toggleNativeProtection(it) },
                                onShowInfoClick = {
                                    activeInfoDialog = INFO_NATIVE_SHIELD to cfg.nativeProtection
                                },
                            )
                        }

                        // 2. Runtime Guard Group (2-column compact grid with ProBlue accent)
                        item(
                            key = "runtime_header",
                            span = { GridItemSpan(maxLineSpan) },
                            contentType = { "header" },
                        ) {
                            GridGroupHeader(
                                title = ProtectionSection.RUNTIME_GUARD.label,
                                icon = Icons.Filled.Security,
                                activeCount = runtimeActiveCount,
                                accentColor = ProBlue,
                                accentTint = ProBlueTint,
                            )
                        }
                        items(
                            items = runtimeDescriptors,
                            key = { it.tag },
                            contentType = { "toggle" },
                        ) { item ->
                            val isChecked = item.readValue(cfg)
                            GridToggleTile(
                                title = item.info.title,
                                checked = isChecked,
                                onCheckedChange = item.onToggle,
                                onInfoClick = { activeInfoDialog = item.info to isChecked },
                                testTag = item.tag,
                                accentColor = ProBlue,
                                accentTint = ProBlueTint,
                            )
                        }

                        // 3. Binary & Manifest Hardening Group (2-column compact grid with TealAccent)
                        item(
                            key = "binary_header",
                            span = { GridItemSpan(maxLineSpan) },
                            contentType = { "header" },
                        ) {
                            GridGroupHeader(
                                title = ProtectionSection.BINARY_HARDENING.label,
                                icon = Icons.Filled.Build,
                                activeCount = binaryActiveCount,
                                accentColor = TealAccent,
                                accentTint = TealTint,
                            )
                        }
                        items(
                            items = binaryDescriptors,
                            key = { it.tag },
                            contentType = { "toggle" },
                        ) { item ->
                            val isChecked = item.readValue(cfg)
                            GridToggleTile(
                                title = item.info.title,
                                checked = isChecked,
                                onCheckedChange = item.onToggle,
                                onInfoClick = { activeInfoDialog = item.info to isChecked },
                                testTag = item.tag,
                                accentColor = TealAccent,
                                accentTint = TealTint,
                            )
                        }

                        // 4. Start + Progress + Save APK Output (Full Span, isolated state collection)
                        item(
                            key = "pipeline_section",
                            span = { GridItemSpan(maxLineSpan) },
                            contentType = { "pipeline" },
                        ) {
                            PipelineSectionContainer(
                                uiStateFlow = viewModel.uiState,
                                isStartEnabled = chrome.isStartEnabled,
                                onStartClick = onStartProtection,
                                onExportClick = onLaunchExport,
                            )
                        }

                        // 5. Bottom scroll anchor so auto-scroll reveals Save APK completely
                        item(
                            key = "bottom_anchor",
                            span = { GridItemSpan(maxLineSpan) },
                            contentType = { "anchor" },
                        ) {
                            Spacer(modifier = Modifier.height(6.dp))
                        }
                    }
                }
            }
        }
        CenteredToastHost(
            hostState = snackbarHostState,
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .navigationBarsPadding()
                .padding(bottom = 18.dp),
        )
    }
}

@Composable
private fun MainSideEffects(
    uiStateFlow: StateFlow<DsProUiState>,
    snackbarHostState: SnackbarHostState,
    gridState: androidx.compose.foundation.lazy.grid.LazyGridState,
    hasSelectedUri: Boolean,
    isRefreshing: Boolean,
    onConsumeToast: (Long) -> Unit,
) {
    val toastEvent by remember(uiStateFlow) {
        uiStateFlow.map { it.toastEvent }.distinctUntilChanged()
    }.collectAsStateWithLifecycle(initialValue = null)

    LaunchedEffect(toastEvent?.id) {
        val event = toastEvent ?: return@LaunchedEffect
        snackbarHostState.currentSnackbarData?.dismiss()
        withTimeoutOrNull(2800L) {
            snackbarHostState.showSnackbar(
                message = event.message,
                duration = SnackbarDuration.Indefinite,
            )
        }
        snackbarHostState.currentSnackbarData?.dismiss()
        onConsumeToast(event.id)
    }

    val scrollTrigger by remember(uiStateFlow) {
        uiStateFlow.map { state ->
            PipelineScrollTrigger(
                isActive = state.isProcessing || state.runResult != null,
                isProcessing = state.isProcessing,
                stepCount = state.steps.size,
                hasResult = state.runResult != null,
                isExported = state.isExported,
            )
        }.distinctUntilChanged()
    }.collectAsStateWithLifecycle(
        initialValue = PipelineScrollTrigger(
            isActive = false,
            isProcessing = false,
            stepCount = 0,
            hasResult = false,
            isExported = false,
        ),
    )

    LaunchedEffect(scrollTrigger) {
        if (scrollTrigger.isActive) {
            withFrameNanos { }
            withFrameNanos { }
            val lastIdx = (gridState.layoutInfo.totalItemsCount - 1).coerceAtLeast(0)
            gridState.animateScrollToItem(lastIdx)
            if (gridState.canScrollForward) {
                gridState.animateScrollToItem(lastIdx)
            }
        }
    }

    LaunchedEffect(isRefreshing, hasSelectedUri) {
        if (!isRefreshing && !hasSelectedUri && gridState.firstVisibleItemIndex > 0) {
            gridState.animateScrollToItem(0)
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ApkSelectorCard(
    selectedApk: ApkAnalysisResult?,
    isLoadingApk: Boolean,
    apkError: String?,
    onSelectApkClick: () -> Unit,
) {
    SectionCard(
        title = "APK File",
        icon = Icons.Filled.FolderOpen,
        accentColor = ProBlue,
        accentTint = ProBlueTint,
    ) {
        Button(
            onClick = onSelectApkClick,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
                .testTag("select_apk_button"),
            shape = RoundedCornerShape(12.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = ProBlue,
                contentColor = PureWhite,
            ),
        ) {
            Icon(Icons.Filled.FolderOpen, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = if (selectedApk == null) "Select APK" else "Change APK",
                fontWeight = FontWeight.SemiBold,
            )
        }

        if (isLoadingApk) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                CircularProgressIndicator(
                    modifier = Modifier.size(20.dp),
                    strokeWidth = 2.dp,
                    color = ProBlue,
                )
                Text(
                    text = "Reading APK...",
                    style = MaterialTheme.typography.bodySmall,
                    color = CharcoalText,
                )
            }
        }

        if (apkError != null) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(10.dp),
                color = ErrorTint,
                border = BorderStroke(1.dp, ErrorRed.copy(alpha = 0.35f)),
            ) {
                Text(
                    text = apkError,
                    style = MaterialTheme.typography.bodySmall,
                    color = ErrorRed,
                    modifier = Modifier.padding(10.dp),
                )
            }
        }

        if (selectedApk != null) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(12.dp),
                color = PureWhite,
                border = BorderStroke(1.dp, BorderSubtle),
            ) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    KeyValueLine("App Name", selectedApk.appName)
                    KeyValueLine("Package", selectedApk.packageName, mono = true)
                    KeyValueLine("Version", "${selectedApk.versionName} (${selectedApk.versionCode})")
                    KeyValueLine("Size", "${formatBytes(selectedApk.fileSizeBytes)} (${selectedApk.dexCount} DEX)")
                    Spacer(modifier = Modifier.size(2.dp))
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        val hasIdentifier = !selectedApk.protectionIdentifier.isNullOrBlank()
                        val isProtected = selectedApk.hasCoreProtection || selectedApk.hasGuardProvider || hasIdentifier
                        StatusPill(
                            text = when {
                                selectedApk.hasCoreProtection && selectedApk.hasGuardProvider -> "DS PRO Protected"
                                selectedApk.hasCoreProtection -> "DS PRO Core"
                                selectedApk.hasGuardProvider -> "DS PRO Guard"
                                hasIdentifier -> "DS PRO Protected"
                                else -> "Unprotected"
                            },
                            containerColor = if (isProtected) SuccessTint else WarningTint,
                            contentColor = if (isProtected) SuccessEmerald else WarningAmber,
                            icon = if (isProtected) Icons.Filled.VerifiedUser else Icons.Outlined.Shield,
                        )
                        selectedApk.protectionIdentifier?.takeIf { it.isNotBlank() }?.let { identifier ->
                            StatusPill(
                                text = identifier,
                                containerColor = SuccessTint,
                                contentColor = SuccessEmerald,
                            )
                        }
                        StatusPill(
                            text = if (selectedApk.isSigned) "Signed" else "Unsigned",
                            containerColor = if (selectedApk.isSigned) ProBlueTint else ErrorTint,
                            contentColor = if (selectedApk.isSigned) ProBlue else ErrorRed,
                        )
                        StatusPill(
                            text = if (selectedApk.isDebuggable) "Debuggable" else "Non-Debuggable",
                            containerColor = if (selectedApk.isDebuggable) ErrorTint else TealTint,
                            contentColor = if (selectedApk.isDebuggable) ErrorRed else TealAccent,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun PipelineSectionContainer(
    uiStateFlow: StateFlow<DsProUiState>,
    isStartEnabled: Boolean,
    onStartClick: () -> Unit,
    onExportClick: () -> Unit,
) {
    val uiState by uiStateFlow.collectAsStateWithLifecycle()

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 8.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Button(
            onClick = onStartClick,
            enabled = isStartEnabled,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 52.dp)
                .testTag("start_protection_button"),
            shape = RoundedCornerShape(12.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = ProBlue,
                contentColor = PureWhite,
            ),
        ) {
            if (uiState.isProcessing) {
                CircularProgressIndicator(
                    modifier = Modifier.size(18.dp),
                    strokeWidth = 2.dp,
                    color = PureWhite,
                )
            } else {
                Icon(Icons.Filled.PlayArrow, contentDescription = null, modifier = Modifier.size(20.dp))
            }
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = if (uiState.isProcessing) "Encrypting (${uiState.progress}%)..." else "Start Encrypt",
                fontWeight = FontWeight.SemiBold,
            )
        }

        if (uiState.isProcessing || uiState.progress > 0 || uiState.steps.isNotEmpty() || uiState.runResult != null) {
            ProtectionPipelineCard(
                isProcessing = uiState.isProcessing,
                progress = uiState.progress,
                activeStageDetail = uiState.activeStageDetail,
                steps = uiState.steps,
                runResult = uiState.runResult,
                isExported = uiState.isExported,
                exportedSizeBytes = uiState.exportedSizeBytes,
                exportedFileName = uiState.exportedFileName,
                exportedFolderLabel = uiState.exportedFolderLabel,
                onExportClick = onExportClick,
            )
        }
    }
}

private val INFO_DETECT_ROOT = ProtectionFeatureInfo(
    id = "detect_root",
    title = "Detect Root",
    fullName = "Root Environment Detection",
    summary = "Stops your app from running on rooted phones.",
    protections = listOf(
        "Blocks devices with root access or root-hiding apps",
        "Blocks uncertified test-keys custom ROM environments",
        "Shows a warning and closes the app immediately on rooted phones",
    ),
)

private val INFO_DETECT_DEBUGGER = ProtectionFeatureInfo(
    id = "detect_debugger",
    title = "Detect Debugger",
    fullName = "Active Debugger Detection",
    summary = "Blocks outsiders from attaching debugging tools to your running app.",
    protections = listOf(
        "Stops live debuggers from inspecting or controlling your app",
        "Keeps checking both at startup and while the app runs",
        "Closes the app immediately if any debugger is attached",
    ),
)

private val INFO_DEVICE_CERTIFICATE = ProtectionFeatureInfo(
    id = "device_certificate",
    title = "Certificate",
    fullName = "Device Certificate & Play Integrity Check",
    summary = "Checks that Google Play Store is active and the device is properly certified.",
    protections = listOf(
        "Blocks rooted phones where Play Store or Play Services are disabled",
        "Detects unlocked bootloaders and uncertified modified devices",
        "Displays a warning popup before closing the app",
    ),
)

private val INFO_ANTI_SCREENSHOT = ProtectionFeatureInfo(
    id = "anti_screenshot",
    title = "Screen Guard",
    fullName = "Anti-Screenshot & Screen Recording Block",
    summary = "Stops anyone from capturing or recording your app's screens.",
    protections = listOf(
        "Blocks screenshots across every screen inside the app",
        "Turns screen recordings and screen casting completely black",
        "Hides sensitive app previews in the Recent Apps list",
    ),
)

private val INFO_ANTI_TAMPERING = ProtectionFeatureInfo(
    id = "anti_tampering",
    title = "Modified Guard",
    fullName = "Anti-Tampering & Network Capture Guard",
    summary = "Prevents APK modification and blocks HttpCanary, Packet Capture, Reqable, VPN sniffers, proxies, and MITM SSL interception.",
    protections = listOf(
        "Detects any unauthorized change to manifest, code, resources, or native libraries",
        "Verifies DEX and native .so library counts to stop injected mod files",
        "Blocks HttpCanary, Packet Capture, PCAPdroid, Reqable, VPN sniffers, proxies, and MITM certificates",
        "Terminates the app immediately with zero network leak if tampering or capture is detected",
    ),
)

private val INFO_ANTI_DUMP = ProtectionFeatureInfo(
    id = "anti_dump",
    title = "Anti Dump",
    fullName = "Anti-Dump & Memory Hook Blocker",
    summary = "Blocks memory dumpers, app cloners, and runtime hooking tools.",
    protections = listOf(
        "Stops tools from copying your app's code out of phone memory",
        "Blocks virtual app cloners and sandbox environments",
        "Detects and stops live hooking frameworks in real time",
    ),
)

private val INFO_DEX_INTEGRITY = ProtectionFeatureInfo(
    id = "dex_integrity",
    title = "DEX Integrity",
    fullName = "DEX Bytecode Integrity Verification",
    summary = "Makes sure no extra mod code or cheat patches were added to your app.",
    protections = listOf(
        "Verifies your app's compiled code files before launch",
        "Detects extra or modified code injected into memory",
        "Stops the app immediately if any unauthorized code is found",
    ),
)

private val INFO_ASSIST_ENCRYPT = ProtectionFeatureInfo(
    id = "assist_encrypt",
    title = "Assist Encrypt",
    fullName = "Assets Folder File Encryption",
    summary = "Locks editable files inside the assets folder so nobody can modify them.",
    protections = listOf(
        "Protects XML, JSON, ZIP, database, and config files in assets",
        "Prevents modders from opening or editing those files inside the APK",
        "Keeps all original app features working smoothly",
    ),
)

private val INFO_DSPRO_ENCRYPT = ProtectionFeatureInfo(
    id = "dspro_dex_encryption",
    title = "DS PRO Encrypt",
    fullName = "DS PRO Core DEX Encryption",
    summary = "Locks and hides your app's main compiled program code.",
    protections = listOf(
        "Hides your app's classes and logic from decompiler tools",
        "Prevents hackers from easily reading or copying app behavior",
        "Loads the protected code safely only while running",
    ),
)

private val INFO_STRING_ENCRYPTION = ProtectionFeatureInfo(
    id = "string_encryption",
    title = "String Encryption",
    fullName = "DEX String Literal Encryption",
    summary = "Hides important text inside your app's code from static scanning.",
    protections = listOf(
        "Hides website links, API endpoints, and server addresses",
        "Masks secret text, messages, and internal keywords in the APK",
        "Restores text automatically when your app needs it",
    ),
)

private val INFO_CONTROL_FLOW = ProtectionFeatureInfo(
    id = "control_flow_obfuscation",
    title = "Obfuscation",
    fullName = "Control Flow Obfuscation",
    summary = "Makes your app's code logic harder for reverse engineers and decompilers to trace.",
    protections = listOf(
        "Inverts conditional branch polarity and flips jump trampolines safely",
        "Threads branches across goto chains and eliminates linear nop sleds",
        "Keeps full ART verifier compatibility and normal runtime speed",
    ),
)

private val INFO_RESOURCE_ENCRYPTION = ProtectionFeatureInfo(
    id = "resource_encryption",
    title = "Resource Encryption",
    fullName = "App Assets & Bundle Encryption",
    summary = "Encrypts all eligible assets including UI artwork, web bundles, configs, and data files.",
    protections = listOf(
        "Seals packaged images, web assets, JSON, text, and binary data inside dspro_res.bin",
        "Prevents outsiders from browsing or extracting files from the assets folder",
        "Unlinks temporary vault descriptors immediately at runtime with zero speed loss",
    ),
)

private val INFO_DISABLE_DEBUGGABLE = ProtectionFeatureInfo(
    id = "disable_debuggable",
    title = "Block Debug",
    fullName = "Disable App Debuggable Mode",
    summary = "Forces the app into strict release mode at the Android system level.",
    protections = listOf(
        "Blocks USB/ADB debugging attachment by Android OS",
        "Stops outsiders from accessing private app storage files",
        "Secures apps that were originally built with debug mode enabled",
    ),
)

private val INFO_STRIP_DEX_DEBUG = ProtectionFeatureInfo(
    id = "strip_dex_debug",
    title = "Strip DEX Debug",
    fullName = "Strip DEX Debug Information",
    summary = "Removes leftover developer debug clues from the compiled app.",
    protections = listOf(
        "Removes original source file names from the compiled code",
        "Clears line numbers and internal variable names",
        "Makes decompiled code much harder to understand without slowing the app",
    ),
)

private val INFO_NATIVE_SHIELD = ProtectionFeatureInfo(
    id = "native_protection",
    title = "Native C++ Shield",
    fullName = "Native C++ (.so) Memory DEX Erasure & Key Binding",
    summary = "Embeds libdspro_native.so to wipe InMemoryDexClassLoader headers in RAM and lock DEX decryption keys to verified native execution.",
    protections = listOf(
        "Erases anonymous/memfd DEX magic headers right after ART maps protected classes",
        "Derives AES-256 DEX decryption keys inside C++ and poisons keys under Frida/ptrace",
        "Runs a continuous C++ background watchdog with prctl(PR_SET_DUMPABLE, 0)",
        "Verifies SHA-256 digests of every injected lib/<abi>/libdspro_native.so binary",
    ),
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun NativeEngineSectionCard(
    status: NativePackStatus,
    isImporting: Boolean,
    isDownloading: Boolean,
    downloadProgress: Int,
    downloadDetail: String?,
    errorMessage: String?,
    isBusy: Boolean,
    nativeShieldEnabled: Boolean,
    onImportClick: () -> Unit,
    onDownloadClick: () -> Unit,
    onClearClick: () -> Unit,
    onToggleNativeShield: (Boolean) -> Unit,
    onShowInfoClick: () -> Unit,
) {
    val busy = isBusy || isImporting || isDownloading
    SectionCard(
        title = stringResource(R.string.native_engine_title),
        icon = Icons.Filled.Memory,
        accentColor = TealAccent,
        accentTint = TealTint,
        headerAction = {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                StatusPill(
                    text = if (status.isInstalled) "Installed" else "Not Installed",
                    containerColor = if (status.isInstalled) SuccessTint else WarningTint,
                    contentColor = if (status.isInstalled) SuccessEmerald else WarningAmber,
                )
                if (status.isInstalled) {
                    IconButton(
                        onClick = onClearClick,
                        enabled = !busy,
                        modifier = Modifier
                            .size(48.dp)
                            .testTag("clear_native_pack_button"),
                    ) {
                        Icon(
                            imageVector = Icons.Filled.DeleteOutline,
                            contentDescription = stringResource(R.string.cd_clear_native_pack),
                            tint = ErrorRed,
                            modifier = Modifier.size(19.dp),
                        )
                    }
                }
            }
        },
    ) {
        if (status.isInstalled) {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                status.abis.forEach { abi ->
                    StatusPill(
                        text = abi,
                        containerColor = TealTint,
                        contentColor = TealAccent,
                    )
                }
                StatusPill(
                    text = formatBytes(status.totalBytes),
                    containerColor = PureWhite,
                    contentColor = CharcoalText,
                )
            }
            if (status.sourceLabel.isNotBlank()) {
                Text(
                    text = "Source: ${status.sourceLabel}",
                    style = MaterialTheme.typography.bodySmall,
                    color = CharcoalText.copy(alpha = 0.72f),
                )
            }
        } else {
            Text(
                text = "Import dspro-native-pack.zip, an APK with native libs, a single .so file, or download via HTTPS to enable native DEX header wiping and C++ key binding.",
                style = MaterialTheme.typography.bodySmall,
                color = CharcoalText.copy(alpha = 0.78f),
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            androidx.compose.material3.OutlinedButton(
                onClick = onImportClick,
                enabled = !busy,
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = 48.dp)
                    .testTag("import_native_pack_button"),
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, TealAccent.copy(alpha = 0.55f)),
            ) {
                Icon(Icons.Filled.FolderOpen, contentDescription = null, modifier = Modifier.size(17.dp), tint = TealAccent)
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = stringResource(R.string.import_native_pack),
                    color = TealAccent,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                )
            }
            Button(
                onClick = onDownloadClick,
                enabled = !busy,
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = 48.dp)
                    .testTag("download_native_pack_button"),
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = TealAccent,
                    contentColor = PureWhite,
                ),
            ) {
                Icon(Icons.Filled.CloudDownload, contentDescription = null, modifier = Modifier.size(17.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = stringResource(R.string.download_native_pack),
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                )
            }
        }

        if (isImporting || isDownloading) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                if (isDownloading) {
                    LinearProgressIndicator(
                        progress = { (downloadProgress.coerceIn(0, 100) / 100f) },
                        modifier = Modifier.fillMaxWidth(),
                        color = TealAccent,
                    )
                } else {
                    LinearProgressIndicator(
                        modifier = Modifier.fillMaxWidth(),
                        color = TealAccent,
                    )
                }
                Text(
                    text = downloadDetail ?: if (isImporting) "Validating ELF & JNI_OnLoad..." else "Downloading...",
                    style = MaterialTheme.typography.bodySmall,
                    color = TealAccent,
                )
            }
        }

        if (errorMessage != null) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(10.dp),
                color = ErrorTint,
                border = BorderStroke(1.dp, ErrorRed.copy(alpha = 0.35f)),
            ) {
                Text(
                    text = errorMessage,
                    style = MaterialTheme.typography.bodySmall,
                    color = ErrorRed,
                    modifier = Modifier.padding(10.dp),
                )
            }
        }

        GridToggleTile(
            title = INFO_NATIVE_SHIELD.title,
            checked = nativeShieldEnabled,
            onCheckedChange = onToggleNativeShield,
            onInfoClick = onShowInfoClick,
            testTag = "switch_native_protection",
            accentColor = TealAccent,
            accentTint = TealTint,
        )
    }
}

@Composable
private fun NativePackDownloadDialog(
    initialUrl: String,
    onDismiss: () -> Unit,
    onConfirmDownload: (String, String?) -> Unit,
) {
    var urlInput by remember(initialUrl) { mutableStateOf(initialUrl) }
    var shaInput by remember { mutableStateOf("") }
    var validationError by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = PureWhite,
        title = {
            Text(
                text = "Download Native C++ Pack",
                style = MaterialTheme.typography.titleMedium,
                color = CharcoalText,
                fontWeight = FontWeight.Bold,
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Enter an HTTPS URL pointing to dspro-native-pack.zip (from GitHub Releases / Actions) or a single .so file.",
                    style = MaterialTheme.typography.bodySmall,
                    color = CharcoalText.copy(alpha = 0.78f),
                )
                OutlinedTextField(
                    value = urlInput,
                    onValueChange = {
                        urlInput = it
                        validationError = null
                    },
                    label = { Text("HTTPS URL") },
                    placeholder = { Text("https://github.com/.../dspro-native-pack.zip") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("native_download_url_input"),
                )
                OutlinedTextField(
                    value = shaInput,
                    onValueChange = {
                        shaInput = it
                        validationError = null
                    },
                    label = { Text("Expected SHA-256 (optional)") },
                    placeholder = { Text("64-char hex digest") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("native_download_sha_input"),
                )
                validationError?.let { err ->
                    Text(
                        text = err,
                        style = MaterialTheme.typography.bodySmall,
                        color = ErrorRed,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    val trimmedUrl = urlInput.trim()
                    val trimmedSha = shaInput.trim().lowercase()
                    when {
                        !trimmedUrl.startsWith("https://", ignoreCase = true) -> {
                            validationError = "URL must start with https://"
                        }
                        trimmedSha.isNotEmpty() && !trimmedSha.matches(Regex("^[0-9a-f]{64}$")) -> {
                            validationError = "SHA-256 must be 64 hex characters."
                        }
                        else -> onConfirmDownload(trimmedUrl, trimmedSha.ifEmpty { null })
                    }
                },
                colors = ButtonDefaults.buttonColors(containerColor = TealAccent, contentColor = PureWhite),
                modifier = Modifier
                    .heightIn(min = 48.dp)
                    .testTag("confirm_native_download_button"),
            ) {
                Text("Download")
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.heightIn(min = 48.dp),
            ) {
                Text("Cancel")
            }
        },
    )
}

private fun buildRuntimeDescriptors(vm: MainViewModel): List<ToggleDescriptor> = listOf(
    ToggleDescriptor(INFO_DETECT_ROOT, "switch_detect_root", { it.detectRoot }) { v -> vm.updateConfig { it.copy(detectRoot = v) } },
    ToggleDescriptor(INFO_DETECT_DEBUGGER, "switch_detect_debugger", { it.detectDebugger }) { v -> vm.updateConfig { it.copy(detectDebugger = v) } },
    ToggleDescriptor(INFO_DEVICE_CERTIFICATE, "switch_device_certificate", { it.deviceCertificate }) { v -> vm.updateConfig { it.copy(deviceCertificate = v) } },
    ToggleDescriptor(INFO_ANTI_SCREENSHOT, "switch_anti_screenshot", { it.antiScreenshot }) { v -> vm.updateConfig { it.copy(antiScreenshot = v) } },
    ToggleDescriptor(INFO_ANTI_TAMPERING, "switch_anti_tampering", { it.antiTampering }) { v -> vm.updateConfig { it.copy(antiTampering = v) } },
    ToggleDescriptor(INFO_ANTI_DUMP, "switch_anti_dump", { it.antiDump }) { v -> vm.updateConfig { it.copy(antiDump = v) } },
    ToggleDescriptor(INFO_DEX_INTEGRITY, "switch_dex_integrity", { it.dexIntegrityProtection }) { v -> vm.updateConfig { it.copy(dexIntegrityProtection = v) } },
    ToggleDescriptor(INFO_ASSIST_ENCRYPT, "switch_assist_encrypt", { it.assistEncrypt }) { v -> vm.updateConfig { it.copy(assistEncrypt = v) } },
)

private fun buildBinaryDescriptors(vm: MainViewModel): List<ToggleDescriptor> = listOf(
    ToggleDescriptor(INFO_DSPRO_ENCRYPT, "switch_dspro_dex_encryption", { it.dsProDexEncryption }) { v -> vm.updateConfig { it.copy(dsProDexEncryption = v) } },
    ToggleDescriptor(INFO_STRING_ENCRYPTION, "switch_string_encryption", { it.stringEncryption }) { v -> vm.updateConfig { it.copy(stringEncryption = v) } },
    ToggleDescriptor(INFO_CONTROL_FLOW, "switch_control_flow", { it.controlFlowObfuscation }) { v -> vm.updateConfig { it.copy(controlFlowObfuscation = v) } },
    ToggleDescriptor(INFO_RESOURCE_ENCRYPTION, "switch_resource_encryption", { it.resourceEncryption }) { v -> vm.updateConfig { it.copy(resourceEncryption = v) } },
    ToggleDescriptor(INFO_DISABLE_DEBUGGABLE, "switch_disable_debuggable", { it.disableDebuggable }) { v -> vm.updateConfig { it.copy(disableDebuggable = v) } },
    ToggleDescriptor(INFO_STRIP_DEX_DEBUG, "switch_strip_dex_debug", { it.stripDexDebug }) { v -> vm.updateConfig { it.copy(stripDexDebug = v) } },
)
