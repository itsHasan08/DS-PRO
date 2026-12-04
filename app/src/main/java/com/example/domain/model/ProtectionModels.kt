package com.example.domain.model

import androidx.compose.runtime.Immutable

enum class ProtectionSection(val label: String) {
    RUNTIME_GUARD("Runtime Guard"),
    BINARY_HARDENING("DS PRO & APK Hardening"),
}

@Immutable
data class ProtectionFeatureInfo(
    val id: String,
    val title: String,
    val fullName: String = title,
    val summary: String,
    val protections: List<String> = emptyList(),
)

@Immutable
data class ProtectionConfig(
    // Runtime Guard & Assist Protection (all OFF by default — enforced via injected DsProGuardProvider DEX)
    val detectRoot: Boolean = false,
    val detectDebugger: Boolean = false,
    val antiScreenshot: Boolean = false,
    val antiTampering: Boolean = false,
    val antiDump: Boolean = false,
    val dexIntegrityProtection: Boolean = false,
    val assistEncrypt: Boolean = false,
    val deviceCertificate: Boolean = false,

    // DS PRO Core & Binary Hardening (DEX/String/Resource encryption, CFO, AXML/DEX hardening)
    val dsProDexEncryption: Boolean = false,
    val stringEncryption: Boolean = false,
    val controlFlowObfuscation: Boolean = false,
    val resourceEncryption: Boolean = false,
    val disableDebuggable: Boolean = false,
    val stripDexDebug: Boolean = false,
    val nativeProtection: Boolean = false,
) {
    val requiresRuntimeGuard: Boolean
        get() = detectRoot ||
            detectDebugger ||
            antiScreenshot ||
            antiTampering ||
            antiDump ||
            dexIntegrityProtection ||
            deviceCertificate

    val requiresAssetVault: Boolean
        get() = resourceEncryption || assistEncrypt

    val requiresGuardDex: Boolean
        get() = requiresRuntimeGuard || requiresAssetVault || nativeProtection

    val requiresCoreDexContainer: Boolean
        get() = dsProDexEncryption || stringEncryption

    val activeToggleCount: Int
        get() = listOf(
            detectRoot,
            detectDebugger,
            antiScreenshot,
            antiTampering,
            antiDump,
            dexIntegrityProtection,
            assistEncrypt,
            deviceCertificate,
            dsProDexEncryption,
            stringEncryption,
            controlFlowObfuscation,
            resourceEncryption,
            disableDebuggable,
            stripDexDebug,
            nativeProtection,
        ).count { it }

    fun activeCountFor(section: ProtectionSection): Int = when (section) {
        ProtectionSection.RUNTIME_GUARD -> listOf(
            detectRoot,
            detectDebugger,
            antiScreenshot,
            antiTampering,
            antiDump,
            dexIntegrityProtection,
            assistEncrypt,
            deviceCertificate,
        ).count { it }

        ProtectionSection.BINARY_HARDENING -> listOf(
            dsProDexEncryption,
            stringEncryption,
            controlFlowObfuscation,
            resourceEncryption,
            disableDebuggable,
            stripDexDebug,
        ).count { it }
    }
}

@Immutable
data class NativePackStatus(
    val isInstalled: Boolean = false,
    val abis: List<String> = emptyList(),
    val totalBytes: Long = 0L,
    val sourceLabel: String = "",
    val installedTimestampMs: Long = 0L,
    val lastDownloadUrl: String = "",
)

@Immutable
data class ApkAnalysisResult(
    val fileName: String,
    val cachedApkPath: String,
    val packageName: String,
    val appName: String,
    val versionName: String,
    val versionCode: Long,
    val minSdk: Int,
    val targetSdk: Int,
    val fileSizeBytes: Long,
    val totalEntries: Int,
    val dexCount: Int,
    val logCallMatches: Int,
    val signingCertSha256: String,
    val isSigned: Boolean,
    val isDebuggable: Boolean = false,
    val allowsBackup: Boolean = true,
    val hasGuardProvider: Boolean = false,
    val hasCoreProtection: Boolean = false,
    val protectionIdentifier: String? = null,
)

enum class StepStatus {
    SUCCESS,
    FAILED,
    SKIPPED,
}

@Immutable
data class ProtectionStepResult(
    val id: String,
    val title: String,
    val status: StepStatus,
    val detail: String,
)

@Immutable
data class ProtectionRunResult(
    val outputApkPath: String?,
    val outputSizeBytes: Long,
    val isValidBuild: Boolean,
    val summary: String,
    val steps: List<ProtectionStepResult>,
)
