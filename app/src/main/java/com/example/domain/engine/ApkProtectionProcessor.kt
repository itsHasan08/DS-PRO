package com.example.domain.engine

import android.content.Context
import android.net.Uri
import com.example.domain.model.ApkAnalysisResult
import com.example.domain.model.ProtectionConfig
import com.example.domain.model.ProtectionRunResult
import com.example.domain.model.ProtectionStepResult
import com.example.domain.model.StepStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.zip.CRC32
import java.util.zip.Deflater
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

data class ArchiveTransformStats(
    val debuggableDisabled: Boolean,
    val guardProviderInjected: Boolean,
    val coreProtectionInjected: Boolean,
    val encryptedDexCount: Int,
    val encryptedStringsCount: Int,
    val encryptedResourceCount: Int,
    val encryptedAssistCount: Int = 0,
    val injectedGuardDexName: String?,
    val dexDebugItemsCleared: Int,
    val integrityCount: Int,
    val fullVerifyCount: Int = 0,
    val playQueriesInjected: Boolean = false,
    val captureQueriesInjected: Boolean = false,
    val protectionIdentifierEmbedded: Boolean = false,
    val injectedNativeAbis: List<String> = emptyList(),
    val inputSizeBytes: Long,
    val outputSizeBytes: Long,
)

class ApkProtectionProcessor(
    private val context: Context,
    private val fileStorageService: ApkFileStorageService = ApkFileStorageService(context),
    private val nativePackRepository: NativePackRepository = NativePackRepository(context),
) {

    private val workDir: File
        get() = File(context.cacheDir, "dspro_work").apply { mkdirs() }

    suspend fun processApk(
        analysis: ApkAnalysisResult,
        config: ProtectionConfig,
        onProgress: (Int, String, List<ProtectionStepResult>) -> Unit,
    ): ProtectionRunResult = withContext(Dispatchers.IO) {
        val steps = mutableListOf<ProtectionStepResult>()
        val inputFile = File(analysis.cachedApkPath)

        if (!inputFile.exists() || !inputFile.canRead()) {
            steps += ProtectionStepResult(
                id = "input",
                title = "Input Validation",
                status = StepStatus.FAILED,
                detail = "Selected APK file is no longer accessible.",
            )
            onProgress(100, "Input APK missing.", steps.toList())
            return@withContext ProtectionRunResult(
                outputApkPath = null,
                outputSizeBytes = 0L,
                isValidBuild = false,
                summary = "Input APK missing.",
                steps = steps.toList(),
            )
        }

        onProgress(8, "Loading protection payloads...", steps.toList())

        val guardDexBytes = if (config.requiresGuardDex) {
            runCatching {
                context.assets.open(GUARD_DEX_ASSET).use { it.readBytes() }
            }.getOrElse { err ->
                steps += ProtectionStepResult(
                    id = "guard_asset",
                    title = "Runtime Guard Payload",
                    status = StepStatus.FAILED,
                    detail = err.message ?: "Missing ds_pro_guard.dex payload.",
                )
                onProgress(100, "Guard DEX asset unavailable.", steps.toList())
                return@withContext ProtectionRunResult(null, 0L, false, "Guard DEX asset unavailable.", steps.toList())
            }
        } else {
            null
        }

        val coreDexBytes = if (config.requiresCoreDexContainer) {
            runCatching {
                context.assets.open(CORE_DEX_ASSET).use { it.readBytes() }
            }.getOrElse { err ->
                steps += ProtectionStepResult(
                    id = "dspro_core",
                    title = "DS PRO Core Payload",
                    status = StepStatus.FAILED,
                    detail = err.message ?: "Missing ds_pro_core.dex payload.",
                )
                onProgress(100, "DS PRO core asset unavailable.", steps.toList())
                return@withContext ProtectionRunResult(null, 0L, false, "DS PRO core asset unavailable.", steps.toList())
            }
        } else {
            null
        }

        val nativeBinaries = if (config.nativeProtection) {
            val loaded = nativePackRepository.loadNativeBinaries()
            if (loaded.isEmpty()) {
                val msg = "C+ZIP (.so) pack is not installed. Import C+ZIP first."
                steps += ProtectionStepResult(
                    id = "native_pack",
                    title = "C+ Guard",
                    status = StepStatus.FAILED,
                    detail = msg,
                )
                onProgress(100, msg, steps.toList())
                return@withContext ProtectionRunResult(null, 0L, false, msg, steps.toList())
            }
            loaded
        } else {
            emptyMap()
        }

        workDir.listFiles()?.filter { it.name.startsWith("protected_unsigned_") }?.forEach { it.delete() }
        val outputFile = File(
            workDir,
            "protected_unsigned_${analysis.packageName.replace('.', '_')}_${System.currentTimeMillis()}.apk",
        )

        steps += ProtectionStepResult(
            id = "input",
            title = "Archive Validation",
            status = StepStatus.SUCCESS,
            detail = "Verified ${analysis.fileName} (${analysis.totalEntries} entries, ${analysis.dexCount} DEX).",
        )
        onProgress(16, "Inspecting APK structure...", steps.toList())

        val transformResult = runCatching {
            transformApkArchive(
                inputFile = inputFile,
                outputFile = outputFile,
                analysis = analysis,
                config = config,
                guardDexBytes = guardDexBytes,
                coreDexBytes = coreDexBytes,
                nativeBinaries = nativeBinaries,
                onStageProgress = { pct, stageLabel ->
                    onProgress(pct, stageLabel, steps.toList())
                },
            )
        }

        val stats = transformResult.getOrNull()
        if (stats == null) {
            val err = transformResult.exceptionOrNull()?.message ?: "APK protection failed."
            outputFile.delete()
            steps += ProtectionStepResult("build", "APK Protection", StepStatus.FAILED, err)
            onProgress(100, err, steps.toList())
            return@withContext ProtectionRunResult(null, 0L, false, err, steps.toList())
        }

        if (config.requiresCoreDexContainer) {
            val parts = buildList {
                if (config.dsProDexEncryption) add("AES-256-GCM V7 Dual-Shard (${stats.encryptedDexCount} DEX)")
                if (config.stringEncryption) add("${stats.encryptedStringsCount} strings encrypted")
            }
            steps += ProtectionStepResult(
                id = "dspro_core",
                title = "DS PRO & String Encryption",
                status = StepStatus.SUCCESS,
                detail = parts.joinToString(" | "),
            )
        }

        if (config.disableDebuggable || config.requiresGuardDex || config.requiresCoreDexContainer || stats.protectionIdentifierEmbedded) {
            val manifestActions = buildList {
                if (stats.coreProtectionInjected) add("DsProComponentFactory + DsProApplication")
                if (stats.debuggableDisabled) add("Block Debug (debuggable=false)")
                if (stats.guardProviderInjected) add("<provider> DsProGuardProvider")
                if (stats.playQueriesInjected) add("<queries> Play Store/GMS")
                if (stats.captureQueriesInjected) add("<queries> Anti-Capture")
                if (stats.protectionIdentifierEmbedded) add("ID (${AxmlManifestPatcher.PROTECTION_IDENTIFIER_VALUE})")
            }
            if (manifestActions.isNotEmpty()) {
                steps += ProtectionStepResult(
                    id = "manifest",
                    title = "Binary Manifest Patched",
                    status = StepStatus.SUCCESS,
                    detail = manifestActions.joinToString(", "),
                )
            }
        }

        if (config.nativeProtection && stats.injectedNativeAbis.isNotEmpty()) {
            steps += ProtectionStepResult(
                id = "native_pack",
                title = "C+ Guard",
                status = StepStatus.SUCCESS,
                detail = "Injected libdspro.so (${stats.injectedNativeAbis.joinToString(", ")}) + native key binding",
            )
        }

        if (config.requiresRuntimeGuard || config.nativeProtection) {
            val guards = buildList {
                if (config.detectRoot) add("Detect Root")
                if (config.detectDebugger) add("Detect Debugger")
                if (config.deviceCertificate) add("Certificate")
                if (config.antiScreenshot) add("Screen Guard")
                if (config.antiTampering) add("Modified Guard(${stats.integrityCount})")
                if (config.antiDump) add("Anti Dump")
                if (config.apkVerify) add("APK Verify(${stats.fullVerifyCount})")
                if (config.nativeProtection) add("C+ Guard")
            }
            steps += ProtectionStepResult(
                id = "guard",
                title = "Runtime Guard Injected",
                status = StepStatus.SUCCESS,
                detail = "${stats.injectedGuardDexName ?: "classes2.dex"} -> encrypted policy (${guards.joinToString(", ")})",
            )
        }

        if (config.apkVerify) {
            steps += ProtectionStepResult(
                id = "apk_verify",
                title = "APK Verify",
                status = StepStatus.SUCCESS,
                detail = "Sealed full APK verification across ${stats.fullVerifyCount} archive entries.",
            )
        }

        if (config.assistEncrypt) {
            steps += ProtectionStepResult(
                id = "assist_encrypt",
                title = "Assist Encrypt",
                status = StepStatus.SUCCESS,
                detail = if (stats.encryptedAssistCount > 0) {
                    "${stats.encryptedAssistCount} assist files (XML/ZIP/config/data) encrypted into dspro_res.bin"
                } else {
                    "No modifiable files found in assets/ folder; app assets preserved."
                },
            )
        }

        if (config.stripDexDebug || config.resourceEncryption) {
            val binaryParts = buildList {
                if (config.stripDexDebug) add("Strip DEX Debug (${stats.dexDebugItemsCleared} symbols)")
                if (config.resourceEncryption) {
                    add("Resource Encryption (${stats.encryptedResourceCount} assets)")
                }
            }
            steps += ProtectionStepResult(
                id = "binary",
                title = "Hardening & Resource Encryption",
                status = StepStatus.SUCCESS,
                detail = binaryParts.joinToString(" | "),
            )
        }

        onProgress(95, "Verifying output APK integrity...", steps.toList())

        val (valid, verifyDetail) = verifyOutputApk(outputFile)
        steps += ProtectionStepResult(
            id = "verify",
            title = "Output Verification",
            status = if (valid) StepStatus.SUCCESS else StepStatus.FAILED,
            detail = verifyDetail,
        )

        if (!valid) {
            outputFile.delete()
        }

        val finalMessage = if (valid) {
            "Protection applied (${formatBytes(outputFile.length())})"
        } else {
            verifyDetail
        }
        onProgress(100, finalMessage, steps.toList())

        ProtectionRunResult(
            outputApkPath = if (valid) outputFile.absolutePath else null,
            outputSizeBytes = if (valid) outputFile.length() else 0L,
            isValidBuild = valid,
            summary = finalMessage,
            steps = steps.toList(),
        )
    }

    suspend fun exportUnsignedApk(outputApkPath: String, destinationUri: Uri): Result<Long> =
        withContext(Dispatchers.IO) {
            val source = File(outputApkPath)
            val (valid, reason) = verifyOutputApk(source)
            if (!valid) {
                return@withContext Result.failure(IllegalStateException(reason))
            }
            fileStorageService.exportCopyToUri(source, destinationUri)
        }

    suspend fun exportUnsignedApkDetailed(outputApkPath: String, destinationUri: Uri): Result<ExportedApkInfo> =
        withContext(Dispatchers.IO) {
            val source = File(outputApkPath)
            val (valid, reason) = verifyOutputApk(source)
            if (!valid) {
                return@withContext Result.failure(IllegalStateException(reason))
            }
            fileStorageService.exportCopyWithDetailsToUri(source, destinationUri)
        }

    suspend fun clearWorkCache() = withContext(Dispatchers.IO) {
        clearCacheDirectories(
            workDir = workDir,
            cacheDir = context.cacheDir,
            codeCacheDir = context.codeCacheDir,
        )
    }

    companion object {
        const val GUARD_DEX_ASSET = "ds_pro_guard.dex"
        const val CORE_DEX_ASSET = "ds_pro_core.dex"
        const val GUARD_POLICY_ASSET = "assets/dspro_guard.bin"
        const val CORE_CONTAINER_ASSET = "assets/dspro_core.bin"
        const val RESOURCE_VAULT_ASSET = "assets/dspro_res.bin"
        private const val GUARD_DESCRIPTOR = "Lcom/dspro/guard/DsProGuardProvider;"
        private const val CORE_DESCRIPTOR = "Lcom/dspro/core/DsProApplication;"

        fun guardConfigAssetPath(packageName: String): String = GUARD_POLICY_ASSET

        fun coreContainerAssetPath(packageName: String): String = CORE_CONTAINER_ASSET

        fun resourceVaultAssetPath(packageName: String): String = RESOURCE_VAULT_ASSET

        private const val CORE_LOADER_CLASS = "com.dspro.core.DsProApplication"

        private fun findGuardDescriptorInDex(dexBytes: ByteArray): String? {
            if (DexPatcher.containsAsciiMarker(dexBytes, GUARD_DESCRIPTOR)) {
                return GUARD_DESCRIPTOR
            }
            val gA = DexPatcher.findStatic32ByteArrayByMethodName(dexBytes, "_g0a")
            if (gA.isNotEmpty() && DexPatcher.findStatic32ByteArrayByMethodName(dexBytes, "_g0b").isNotEmpty()) {
                return gA.first().first
            }
            return null
        }

        val CORE_A_SENTINEL = byteArrayOf(
            0x1A, 0x9C.toByte(), 0x43, 0xE7.toByte(), 0x85.toByte(), 0x20, 0xF1.toByte(), 0x6B,
            0x39, 0xB4.toByte(), 0x72, 0x0D, 0xC8.toByte(), 0x56, 0xAE.toByte(), 0x13,
            0x8F.toByte(), 0x44, 0xD2.toByte(), 0x67, 0x9B.toByte(), 0x05, 0xE0.toByte(), 0x78,
            0x2C, 0xB1.toByte(), 0x5E, 0xA3.toByte(), 0x19, 0x86.toByte(), 0x4F, 0xD7.toByte(),
        )

        val CORE_B_SENTINEL = byteArrayOf(
            0x71, 0x2E, 0xC9.toByte(), 0x54, 0xB8.toByte(), 0x03, 0x96.toByte(), 0xDA.toByte(),
            0x4F, 0x82.toByte(), 0x15, 0xEC.toByte(), 0x63, 0xA7.toByte(), 0x38, 0xF0.toByte(),
            0x29, 0x9D.toByte(), 0x6A, 0x0B, 0xD4.toByte(), 0x51, 0x88.toByte(), 0x3E,
            0xC2.toByte(), 0x47, 0xF5.toByte(), 0x1E, 0x90.toByte(), 0x6C, 0xB3.toByte(), 0x25,
        )

        val GUARD_A_SENTINEL = byteArrayOf(
            0x3B, 0xF2.toByte(), 0x68, 0x14, 0x9D.toByte(), 0xA5.toByte(), 0x41, 0x8C.toByte(),
            0x0E, 0x73, 0xDA.toByte(), 0x26, 0xB9.toByte(), 0x50, 0xE4.toByte(), 0x17,
            0x6F, 0xC0.toByte(), 0x32, 0x98.toByte(), 0x5D, 0x04, 0xEB.toByte(), 0x79,
            0xA2.toByte(), 0x1B, 0x84.toByte(), 0x4C, 0xD1.toByte(), 0x65, 0x37, 0xFA.toByte(),
        )

        val GUARD_B_SENTINEL = byteArrayOf(
            0x8E.toByte(), 0x19, 0x52, 0xC6.toByte(), 0x30, 0x7B, 0xEA.toByte(), 0x43,
            0x95.toByte(), 0x2D, 0x64, 0xF8.toByte(), 0x0A, 0xB1.toByte(), 0x57, 0xDC.toByte(),
            0x48, 0x83.toByte(), 0x1F, 0xA6.toByte(), 0x6E, 0x35, 0xC9.toByte(), 0x12,
            0x74, 0xEB.toByte(), 0x20, 0x9A.toByte(), 0x5B, 0x07, 0xD3.toByte(), 0x61,
        )

        val RES_A_SENTINEL = byteArrayOf(
            0x55, 0xA9.toByte(), 0x1E, 0x83.toByte(), 0xCC.toByte(), 0x37, 0x70, 0xE2.toByte(),
            0x24, 0x91.toByte(), 0x6B, 0x0F, 0xD8.toByte(), 0x46, 0xBA.toByte(), 0x59,
            0x02, 0xFD.toByte(), 0x49, 0x84.toByte(), 0x6E, 0x13, 0xC5.toByte(), 0x3A,
            0x97.toByte(), 0x28, 0xE1.toByte(), 0x5C, 0xB0.toByte(), 0x76, 0x0D, 0xA4.toByte(),
        )

        val RES_B_SENTINEL = byteArrayOf(
            0xC4.toByte(), 0x63, 0x9A.toByte(), 0x08, 0x4D, 0xF1.toByte(), 0x25, 0xB6.toByte(),
            0x7C, 0x30, 0xE9.toByte(), 0x52, 0x1B, 0x8E.toByte(), 0x67, 0xD0.toByte(),
            0x39, 0xA1.toByte(), 0x44, 0xF7.toByte(), 0x12, 0x8B.toByte(), 0x5E, 0x06,
            0xD9.toByte(), 0x73, 0x2A, 0xB4.toByte(), 0x61, 0xE5.toByte(), 0x18, 0x9F.toByte(),
        )

        val MIX_A_SENTINEL = byteArrayOf(
            0x4A, 0xD5.toByte(), 0x21, 0x97.toByte(), 0x0C, 0x68, 0xF3.toByte(), 0x3E,
            0x85.toByte(), 0xB0.toByte(), 0x19, 0x74, 0xCE.toByte(), 0x42, 0xA6.toByte(), 0x5B,
            0x17, 0xE8.toByte(), 0x61, 0x33, 0x9D.toByte(), 0x05, 0xBC.toByte(), 0x4F,
            0x7A, 0xD2.toByte(), 0x26, 0x89.toByte(), 0xEF.toByte(), 0x10, 0x54, 0xC3.toByte(),
        )

        val MIX_B_SENTINEL = byteArrayOf(
            0x92.toByte(), 0x3F, 0x76, 0xE1.toByte(), 0x58, 0x14, 0xAD.toByte(), 0x69,
            0x0B, 0xC2.toByte(), 0x4E, 0x87.toByte(), 0x31, 0xF5.toByte(), 0x6A, 0x1D,
            0xB8.toByte(), 0x23, 0xDF.toByte(), 0x4C, 0x80.toByte(), 0x57, 0x09, 0xE6.toByte(),
            0x64, 0x1F, 0x95.toByte(), 0x3A, 0xC7.toByte(), 0x72, 0xA0.toByte(), 0x2B,
        )

        fun combineShards(partA: ByteArray, partB: ByteArray, domain: Int): ByteArray {
            require(partA.size == 32 && partB.size == 32)
            val out = ByteArray(32)
            for (i in 0 until 32) {
                val a = partA[i].toInt() and 0xFF
                val b = partB[(i * 7 + domain) and 31].toInt() and 0xFF
                val rotB = ((b shl 3) or (b ushr 5)) and 0xFF
                out[i] = (a xor rotB xor ((domain + i * 17) and 0xFF)).toByte()
            }
            return out
        }

        fun splitSeedIntoShards(rng: SecureRandom, targetSeed: ByteArray, domain: Int): Pair<ByteArray, ByteArray> {
            require(targetSeed.size == 32)
            val partA = ByteArray(32).also { rng.nextBytes(it) }
            val partB = ByteArray(32)
            for (i in 0 until 32) {
                val t = targetSeed[i].toInt() and 0xFF
                val a = partA[i].toInt() and 0xFF
                val rotB = t xor a xor ((domain + i * 17) and 0xFF)
                partB[(i * 7 + domain) and 31] = (((rotB ushr 3) or (rotB shl 5)) and 0xFF).toByte()
            }
            return partA to partB
        }

        val CORE_KEY_SENTINEL = combineShards(CORE_A_SENTINEL, CORE_B_SENTINEL, 0x11)
        val GUARD_KEY_SENTINEL = combineShards(GUARD_A_SENTINEL, GUARD_B_SENTINEL, 0x22)
        val RES_KEY_SENTINEL = combineShards(RES_A_SENTINEL, RES_B_SENTINEL, 0x33)
        val MIX_KEY_SENTINEL = combineShards(MIX_A_SENTINEL, MIX_B_SENTINEL, 0x44)

        fun clearCacheDirectories(
            workDir: File,
            cacheDir: File? = null,
            codeCacheDir: File? = null,
        ) {
            runCatching {
                if (workDir.exists()) {
                    workDir.listFiles()?.forEach { it.deleteRecursively() }
                }
            }
            listOfNotNull(cacheDir, codeCacheDir).forEach { dir ->
                runCatching {
                    dir.listFiles()?.forEach { entry ->
                        val lower = entry.name.lowercase()
                        val isStaleCache = entry.name == "dspro_work" ||
                            lower.startsWith("dspro_") ||
                            lower.startsWith("input_") ||
                            lower.startsWith("protected_") ||
                            lower.endsWith(".apk") ||
                            lower.endsWith(".dex") ||
                            lower.endsWith(".bin") ||
                            lower.endsWith(".tmp")
                        if (isStaleCache) {
                            if (entry.isDirectory) {
                                entry.listFiles()?.forEach { it.deleteRecursively() }
                            } else {
                                entry.delete()
                            }
                        }
                    }
                }
            }
        }

        private val NATIVE_SO_ENTRY_REGEX = Regex("""^lib/([^/]+)/([^/]+\.so)$""")
        private val PRIMARY_REQUIRED_ABIS = setOf("arm64-v8a", "armeabi-v7a")

        private val NATIVE_ARMOR_KEY = byteArrayOf(
            0x39, 0xA4.toByte(), 0x1F, 0x72,
            0xC8.toByte(), 0x51, 0x9E.toByte(), 0x06,
            0x4B, 0xE2.toByte(), 0x87.toByte(), 0x2D,
            0xF3.toByte(), 0x69, 0x14, 0xBA.toByte(),
            0x7E, 0x35, 0xD1.toByte(), 0x08,
            0x62, 0xAF.toByte(), 0x44, 0x90.toByte(),
            0x1C, 0xEC.toByte(), 0x59, 0x83.toByte(),
            0x27, 0xC1.toByte(), 0x70, 0xB5.toByte(),
        )

        fun nativeDeriveMix(challenge: ByteArray, mixSeed: ByteArray, domain: Int = 0xA1): ByteArray {
            require(challenge.size >= 16 && mixSeed.size >= 16) {
                "Challenge and mixSeed must be at least 16 bytes."
            }
            val cLen = challenge.size
            val mLen = mixSeed.size
            val s = IntArray(8)
            for (i in 0 until 8) {
                val idx = i * 4
                val a = (NATIVE_ARMOR_KEY[idx].toInt() and 0xFF) or
                    ((NATIVE_ARMOR_KEY[idx + 1].toInt() and 0xFF) shl 8) or
                    ((NATIVE_ARMOR_KEY[idx + 2].toInt() and 0xFF) shl 16) or
                    ((NATIVE_ARMOR_KEY[idx + 3].toInt() and 0xFF) shl 24)
                val c = (challenge[idx % cLen].toInt() and 0xFF) or
                    ((challenge[(idx + 1) % cLen].toInt() and 0xFF) shl 8) or
                    ((challenge[(idx + 2) % cLen].toInt() and 0xFF) shl 16) or
                    ((challenge[(idx + 3) % cLen].toInt() and 0xFF) shl 24)
                val m = (mixSeed[idx % mLen].toInt() and 0xFF) or
                    ((mixSeed[(idx + 1) % mLen].toInt() and 0xFF) shl 8) or
                    ((mixSeed[(idx + 2) % mLen].toInt() and 0xFF) shl 16) or
                    ((mixSeed[(idx + 3) % mLen].toInt() and 0xFF) shl 24)
                s[i] = a xor
                    Integer.rotateLeft(c, (i * 5 + 3) and 31) xor
                    Integer.rotateLeft(m, (i * 7 + 1) and 31) xor
                    (0x9E3779B9.toInt() * (domain + i + 1))
            }
            for (round in 0 until 24) {
                for (i in 0 until 8) {
                    val next = s[(i + 1) and 7]
                    val prev = s[(i + 7) and 7]
                    s[i] = s[i] + Integer.rotateLeft(next xor prev, (round + i * 3) and 31)
                    s[i] = s[i] xor (0x85EBCA6B.toInt() * (round + 1))
                    s[i] = Integer.rotateLeft(s[i], 11)
                }
            }
            val out = ByteArray(32)
            for (i in 0 until 8) {
                val w = s[i]
                out[i * 4 + 0] = (w and 0xFF).toByte()
                out[i * 4 + 1] = ((w ushr 8) and 0xFF).toByte()
                out[i * 4 + 2] = ((w ushr 16) and 0xFF).toByte()
                out[i * 4 + 3] = ((w ushr 24) and 0xFF).toByte()
            }
            for (i in 0 until 32) {
                val cb = challenge[i % cLen].toInt() and 0xFF
                val sh = i and 7
                val rotCb = if (sh == 0) cb else (((cb shl sh) or (cb ushr (8 - sh))) and 0xFF)
                val mb = mixSeed[(i * 3) % mLen].toInt() and 0xFF
                out[i] = (out[i].toInt() xor rotCb xor mb xor (NATIVE_ARMOR_KEY[i].toInt() and 0xFF)).toByte()
            }
            return out
        }

        fun transformApkArchive(
            inputFile: File,
            outputFile: File,
            analysis: ApkAnalysisResult,
            config: ProtectionConfig,
            guardDexBytes: ByteArray? = null,
            coreDexBytes: ByteArray? = null,
            nativeBinaries: Map<String, ByteArray> = emptyMap(),
            onStageProgress: ((Int, String) -> Unit)? = null,
        ): ArchiveTransformStats {
            if (config.requiresGuardDex) {
                require(guardDexBytes != null && DexPatcher.isValidDex(guardDexBytes)) {
                    "Valid guard DEX payload is required for Runtime Guard / Resource Encryption."
                }
            }
            if (config.requiresCoreDexContainer) {
                require(coreDexBytes != null && DexPatcher.isValidDex(coreDexBytes)) {
                    "Valid DS PRO core DEX payload is required for DS PRO / String Encryption."
                }
            }
            if (config.nativeProtection) {
                require(nativeBinaries.isNotEmpty()) {
                    "C+ZIP (.so) pack is required when C+ Guard is enabled."
                }
            }

            val integrityLines = mutableListOf<String>()
            val fullVerifyLines = mutableListOf<String>()
            var dexDebugItemsCleared = 0
            var encryptedStringsCount = 0
            var encryptedResourceCount = 0
            var encryptedAssistCount = 0
            var debuggableDisabled = false
            var guardProviderInjected = false
            var coreProtectionInjected = false
            var playQueriesInjected = false
            var captureQueriesInjected = false
            var protectionIdentifierEmbedded = false
            var originalAppClass = ""
            var originalFactoryClass = ""
            var injectedGuardDexName: String? = null
            val canMountResourceVault = config.requiresGuardDex || config.requiresCoreDexContainer

            val collectedDex = mutableListOf<Pair<String, ByteArray>>()
            val deferredDexoptProfiles = mutableListOf<Pair<String, ByteArray>>()
            val encryptedResourceAssets = mutableListOf<VaultAssetEntry>()
            val existingNativeAbis = linkedSetOf<String>()
            val injectedNativeAbis = mutableListOf<String>()
            var manifestBytes: ByteArray? = null
            var preservedGuardPolicyBytes: ByteArray? = null
            var preservedResVaultBytes: ByteArray? = null
            var previousGuardClass: String? = null

            ZipFile(inputFile).use { zipIn ->
                val countingOut = CountingOutputStream(BufferedOutputStream(FileOutputStream(outputFile), 256 * 1024))
                val copyBuf = ByteArray(256 * 1024)
                ZipOutputStream(countingOut).use { zipOut ->
                    zipOut.setLevel(4)
                    val written = hashSetOf<String>()

                    val rawManifestEntry = zipIn.getEntry("AndroidManifest.xml")
                        ?: error("Selected APK does not contain AndroidManifest.xml.")
                    val rawManifestInitial = zipIn.getInputStream(rawManifestEntry).use { it.readBytes() }
                    val manifestSummary = AxmlManifestPatcher.inspectSecuritySummary(rawManifestInitial)
                    val manifestPkg = manifestSummary?.packageName.orEmpty()
                    val effectivePackageName = manifestPkg.ifBlank {
                        analysis.packageName.takeIf { it.isNotBlank() && it != "unknown.package" }.orEmpty()
                    }
                    val rng = SecureRandom()
                    val guardAuthority = "${effectivePackageName.ifBlank { "app" }}.dspro.guard"
                    val guardAssetName = guardConfigAssetPath(effectivePackageName)
                    val coreAssetName = coreContainerAssetPath(effectivePackageName)
                    val resAssetName = resourceVaultAssetPath(effectivePackageName)
                    val inputHasCoreProtection = manifestSummary?.hasCoreProtection == true || zipIn.getEntry(coreAssetName) != null
                    val inputHasGuardProvider = manifestSummary?.hasGuardProvider == true ||
                        zipIn.getEntry(guardAssetName) != null ||
                        zipIn.getEntry(resAssetName) != null

                    require(!inputHasCoreProtection) {
                        "Input APK is already protected by DS PRO Core Encryption."
                    }
                    val replaceGuardArtifacts = inputHasGuardProvider && config.requiresGuardDex

                    onStageProgress?.invoke(22, "Streaming entries & hardening DEX...")
                    val totalEntries = zipIn.size().coerceAtLeast(1)
                    var processedEntries = 0
                    var lastReportedPct = 22
                    var lastReportedMs = System.currentTimeMillis()

                    val entries = zipIn.entries()
                    while (entries.hasMoreElements()) {
                        val entry = entries.nextElement()
                        processedEntries++
                        if (entry.isDirectory) continue
                        val name = entry.name

                        val streamPct = 22 + ((processedEntries * 28) / totalEntries).coerceIn(0, 28)
                        val nowMs = System.currentTimeMillis()
                        if (streamPct - lastReportedPct >= 6 && (nowMs - lastReportedMs >= 90L || streamPct >= 50)) {
                            lastReportedPct = streamPct
                            lastReportedMs = nowMs
                            onStageProgress?.invoke(
                                streamPct,
                                when {
                                    collectedDex.isNotEmpty() -> "Hardening DEX (${collectedDex.size}) & resources..."
                                    else -> "Reading archive entries ($processedEntries/$totalEntries)..."
                                },
                            )
                        }

                        val soMatch = NATIVE_SO_ENTRY_REGEX.matchEntire(name)
                        if (soMatch != null) {
                            val soAbi = soMatch.groupValues[1]
                            val soFile = soMatch.groupValues[2]
                            if (config.nativeProtection && soFile == NativePackRepository.NATIVE_LIB_FILENAME) {
                                continue
                            }
                            existingNativeAbis += soAbi
                        }

                        if (isV1SignatureEntry(name) ||
                            name == "assets/libjiagu.so" ||
                            (replaceGuardArtifacts && name == guardAssetName) ||
                            (config.requiresAssetVault && name == resAssetName)
                        ) {
                            continue
                        }

                        if (!replaceGuardArtifacts && name == guardAssetName) {
                            preservedGuardPolicyBytes = zipIn.getInputStream(entry).use { it.readBytes() }
                            continue
                        }
                        if (!config.requiresAssetVault && name == resAssetName) {
                            preservedResVaultBytes = zipIn.getInputStream(entry).use { it.readBytes() }
                            continue
                        }

                        val entryLower = name.lowercase()
                        if (entryLower == "assets/dexopt/baseline.prof" || entryLower == "assets/dexopt/baseline.profm") {
                            deferredDexoptProfiles += name to zipIn.getInputStream(entry).use { it.readBytes() }
                            continue
                        }

                        if (isClassesDex(name)) {
                            val rawBytes = zipIn.getInputStream(entry).use { it.readBytes() }
                            if (replaceGuardArtifacts) {
                                val foundGuardDesc = findGuardDescriptorInDex(rawBytes)
                                if (foundGuardDesc != null) {
                                    previousGuardClass = foundGuardDesc.removePrefix("L").removeSuffix(";").replace('/', '.')
                                    continue
                                }
                            }
                            var dexBytes = rawBytes
                            if (config.stripDexDebug) {
                                val (strippedDex, dexStats) = DexPatcher.stripDebugInfo(dexBytes)
                                dexBytes = strippedDex
                                dexDebugItemsCleared += dexStats.sourceFilesCleared + dexStats.debugInfosCleared
                            }
                            collectedDex += name to dexBytes
                            continue
                        }

                        if (name == "AndroidManifest.xml") {
                            manifestBytes = zipIn.getInputStream(entry).use { it.readBytes() }
                            continue
                        }

                        if (name == "resources.arsc") {
                            val trackIntegrity = config.antiTampering && isIntegrityTrackedEntry(name)
                            val trackFullVerify = config.apkVerify && isFullVerifyEntry(name, guardAssetName)
                            if (entry.method == ZipEntry.STORED && entry.size >= 0 && entry.crc >= 0) {
                                val digest = streamStoredZipEntry(
                                    countingOut = countingOut,
                                    zipOut = zipOut,
                                    written = written,
                                    name = name,
                                    size = entry.size,
                                    crc = entry.crc,
                                    zipIn = zipIn,
                                    entry = entry,
                                    copyBuf = copyBuf,
                                    computeSha256 = trackIntegrity || trackFullVerify,
                                )
                                if (digest != null) {
                                    if (trackIntegrity) integrityLines += "$digest|$name"
                                    if (trackFullVerify) fullVerifyLines += "$digest|$name"
                                }
                            } else {
                                val rawArscBytes = zipIn.getInputStream(entry).use { it.readBytes() }
                                if (writeZipBytes(countingOut, zipOut, written, name, rawArscBytes, keepStored = true)) {
                                    val digest = if (trackIntegrity || trackFullVerify) sha256Hex(rawArscBytes) else null
                                    if (digest != null) {
                                        if (trackIntegrity) integrityLines += "$digest|$name"
                                        if (trackFullVerify) fullVerifyLines += "$digest|$name"
                                    }
                                }
                            }
                            continue
                        }

                        val captureForResource = config.resourceEncryption && isEncryptableAsset(name, entry)
                        val captureForAssist = config.assistEncrypt && isAssistEncryptableAsset(name)
                        if (captureForResource || captureForAssist) {
                            val assetData = zipIn.getInputStream(entry).use { it.readBytes() }
                            val wasStored = entry.method == ZipEntry.STORED
                            encryptedResourceAssets += VaultAssetEntry(
                                name = name,
                                bytes = assetData,
                                keepStored = wasStored,
                            )
                            if (captureForResource) encryptedResourceCount++
                            if (captureForAssist) encryptedAssistCount++
                            continue
                        }

                        val shouldPreserveStored = entry.method == ZipEntry.STORED ||
                            name.endsWith(".so")
                        val trackIntegrity = config.antiTampering && isIntegrityTrackedEntry(name)
                        val trackFullVerify = config.apkVerify && isFullVerifyEntry(name, guardAssetName)
                        if (shouldPreserveStored && entry.size >= 0 && entry.crc >= 0) {
                            val digest = streamStoredZipEntry(
                                countingOut = countingOut,
                                zipOut = zipOut,
                                written = written,
                                name = name,
                                size = entry.size,
                                crc = entry.crc,
                                zipIn = zipIn,
                                entry = entry,
                                copyBuf = copyBuf,
                                computeSha256 = trackIntegrity || trackFullVerify,
                            )
                            if (digest != null) {
                                if (trackIntegrity) integrityLines += "$digest|$name"
                                if (trackFullVerify) fullVerifyLines += "$digest|$name"
                            }
                        } else if (shouldPreserveStored) {
                            val rawBytes = zipIn.getInputStream(entry).use { it.readBytes() }
                            if (writeZipBytes(countingOut, zipOut, written, name, rawBytes, keepStored = true)) {
                                val digest = if (trackIntegrity || trackFullVerify) sha256Hex(rawBytes) else null
                                if (digest != null) {
                                    if (trackIntegrity) integrityLines += "$digest|$name"
                                    if (trackFullVerify) fullVerifyLines += "$digest|$name"
                                }
                            }
                        } else {
                            val digest = streamDeflatedZipEntry(
                                zipOut = zipOut,
                                written = written,
                                name = name,
                                zipIn = zipIn,
                                entry = entry,
                                copyBuf = copyBuf,
                                computeSha256 = trackIntegrity || trackFullVerify,
                            )
                            if (digest != null) {
                                if (trackIntegrity) integrityLines += "$digest|$name"
                                if (trackFullVerify) fullVerifyLines += "$digest|$name"
                            }
                        }
                    }

                    val nativeSoDigestPairs = mutableListOf<String>()
                    if (config.nativeProtection) {
                        onStageProgress?.invoke(52, "Injecting 16KB-aligned C+ Guard (.so)...")
                        val targetAbis = if (existingNativeAbis.isNotEmpty()) {
                            val matched = existingNativeAbis.filter { it in nativeBinaries.keys }
                            require(matched.isNotEmpty()) {
                                "APK native ABIs (${existingNativeAbis.joinToString()}) do not match installed Native Pack (${nativeBinaries.keys.joinToString()})."
                            }
                            val missingPrimary = existingNativeAbis.filter {
                                it in PRIMARY_REQUIRED_ABIS && it !in nativeBinaries.keys
                            }
                            require(missingPrimary.isEmpty()) {
                                "Installed Native Pack is missing required ABI(s) present in APK: ${missingPrimary.joinToString()}."
                            }
                            matched
                        } else {
                            nativeBinaries.keys.sorted()
                        }
                        for (abi in targetAbis) {
                            val soBytes = nativeBinaries[abi] ?: continue
                            val entryName = "lib/$abi/${NativePackRepository.NATIVE_LIB_FILENAME}"
                            if (writeZipBytes(countingOut, zipOut, written, entryName, soBytes, keepStored = true)) {
                                val hex = sha256Hex(soBytes)
                                injectedNativeAbis += abi
                                nativeSoDigestPairs += "$abi=$hex"
                                if (config.antiTampering) {
                                    integrityLines += "$hex|$entryName"
                                }
                                if (config.apkVerify && isFullVerifyEntry(entryName, guardAssetName)) {
                                    fullVerifyLines += "$hex|$entryName"
                                }
                            }
                        }
                        require(injectedNativeAbis.isNotEmpty()) {
                            "Failed to inject native protection libraries into APK."
                        }
                    }
                    val nativeSoDigestsSpec = nativeSoDigestPairs.joinToString(",")

                    onStageProgress?.invoke(54, "Patching binary AndroidManifest.xml...")

                    val rawManifest = manifestBytes ?: rawManifestInitial

                    val shouldWriteResourceVault = canMountResourceVault && config.requiresAssetVault && encryptedResourceAssets.isNotEmpty()
                    val effectiveInjectGuard = config.requiresRuntimeGuard || config.nativeProtection || (!config.requiresCoreDexContainer && shouldWriteResourceVault)
                    val shouldEmbedIdentifier = config.activeToggleCount > 0
                    val hasTestOnlyFlag = AxmlManifestPatcher.hasTestOnlyTrue(rawManifest)
                    var entryClassCandidates: List<String> = emptyList()
                    val finalManifest = if (
                        config.disableDebuggable ||
                        effectiveInjectGuard ||
                        config.requiresCoreDexContainer ||
                        config.deviceCertificate ||
                        config.antiTampering ||
                        shouldEmbedIdentifier ||
                        hasTestOnlyFlag
                    ) {
                        val patchResult = AxmlManifestPatcher.patch(
                            axmlBytes = rawManifest,
                            options = AxmlPatchOptions(
                                disableDebuggable = config.disableDebuggable,
                                injectGuardProvider = effectiveInjectGuard,
                                enableCoreProtection = config.requiresCoreDexContainer,
                                ensurePlayQueries = config.deviceCertificate,
                                ensureCaptureQueries = config.antiTampering,
                                protectionIdentifier = if (shouldEmbedIdentifier) AxmlManifestPatcher.PROTECTION_IDENTIFIER_VALUE else "",
                                packageName = effectivePackageName,
                                guardProviderClass = AxmlManifestPatcher.GUARD_PROVIDER_CLASS,
                                guardAuthority = guardAuthority,
                                coreAppClass = AxmlManifestPatcher.CORE_APP_CLASS,
                                coreFactoryClass = AxmlManifestPatcher.CORE_FACTORY_CLASS,
                                clearTestOnly = true,
                                removeProtectionIdentifier = false,
                                replaceGuardProviderClass = previousGuardClass.orEmpty(),
                            ),
                        )
                        debuggableDisabled = patchResult.debuggableDisabled
                        guardProviderInjected = patchResult.guardProviderInjected
                        coreProtectionInjected = patchResult.coreProtectionInjected
                        playQueriesInjected = patchResult.playQueriesInjected
                        captureQueriesInjected = patchResult.captureQueriesInjected
                        protectionIdentifierEmbedded = patchResult.protectionIdentifierEmbedded
                        originalAppClass = patchResult.originalAppClass
                        originalFactoryClass = patchResult.originalFactoryClass
                        entryClassCandidates = patchResult.entryClassCandidates
                        patchResult.manifestBytes
                    } else {
                        entryClassCandidates = AxmlManifestPatcher.extractEntryClassCandidates(rawManifest, effectivePackageName)
                        rawManifest
                    }

                    val manifestSha256 = MessageDigest.getInstance("SHA-256").digest(finalManifest)
                    if (writeZipBytes(countingOut, zipOut, written, "AndroidManifest.xml", finalManifest)) {
                        val manifestHex = toLowerHex(manifestSha256)
                        if (config.antiTampering) {
                            integrityLines += "$manifestHex|AndroidManifest.xml"
                        }
                        if (config.apkVerify) {
                            fullVerifyLines += "$manifestHex|AndroidManifest.xml"
                        }
                    }

                    val candidateCoreSeed = ByteArray(32).also { rng.nextBytes(it) }
                    val candidateGuardSeed = ByteArray(32).also { rng.nextBytes(it) }
                    val candidateResSeed = ByteArray(32).also { rng.nextBytes(it) }
                    val candidateMixSeed = ByteArray(32).also { rng.nextBytes(it) }

                    var workingCoreDex = if (config.requiresCoreDexContainer && coreDexBytes != null) {
                        coreDexBytes
                    } else {
                        null
                    }
                    var workingGuardDex = if (effectiveInjectGuard && guardDexBytes != null) {
                        guardDexBytes
                    } else {
                        null
                    }

                    val hasCoreShards = workingCoreDex != null &&
                        hasPolymorphicSlot(workingCoreDex, CORE_A_SENTINEL) &&
                        hasPolymorphicSlot(workingCoreDex, CORE_B_SENTINEL)
                    val hasGuardShards = workingGuardDex != null &&
                        hasPolymorphicSlot(workingGuardDex, GUARD_A_SENTINEL) &&
                        hasPolymorphicSlot(workingGuardDex, GUARD_B_SENTINEL)
                    val hasSharedResShards =
                        (workingCoreDex != null || workingGuardDex != null) &&
                            (workingCoreDex == null || (hasPolymorphicSlot(workingCoreDex, RES_A_SENTINEL) && hasPolymorphicSlot(workingCoreDex, RES_B_SENTINEL))) &&
                            (workingGuardDex == null || (hasPolymorphicSlot(workingGuardDex, RES_A_SENTINEL) && hasPolymorphicSlot(workingGuardDex, RES_B_SENTINEL)))
                    val hasSharedMixShards =
                        (workingCoreDex != null || workingGuardDex != null) &&
                            (workingCoreDex == null || (hasPolymorphicSlot(workingCoreDex, MIX_A_SENTINEL) && hasPolymorphicSlot(workingCoreDex, MIX_B_SENTINEL))) &&
                            (workingGuardDex == null || (hasPolymorphicSlot(workingGuardDex, MIX_A_SENTINEL) && hasPolymorphicSlot(workingGuardDex, MIX_B_SENTINEL)))

                    val activeCoreSeed = if (hasCoreShards) candidateCoreSeed else CORE_KEY_SENTINEL.copyOf()
                    val activeGuardSeed = if (hasGuardShards) candidateGuardSeed else GUARD_KEY_SENTINEL.copyOf()
                    val activeResSeed = if (hasSharedResShards) candidateResSeed else RES_KEY_SENTINEL.copyOf()
                    val activeMixSeed = if (hasSharedMixShards) candidateMixSeed else MIX_KEY_SENTINEL.copyOf()

                    val coreShards = if (hasCoreShards) splitSeedIntoShards(rng, activeCoreSeed, 0x11) else null
                    val guardShards = if (hasGuardShards) splitSeedIntoShards(rng, activeGuardSeed, 0x22) else null
                    val resShards = if (hasSharedResShards) splitSeedIntoShards(rng, activeResSeed, 0x33) else null
                    val mixShards = if (hasSharedMixShards) splitSeedIntoShards(rng, activeMixSeed, 0x44) else null

                    if (workingCoreDex != null) {
                        val coreSlots = buildList {
                            if (coreShards != null) {
                                add(CORE_A_SENTINEL to coreShards.first)
                                add(CORE_B_SENTINEL to coreShards.second)
                            }
                            if (resShards != null) {
                                add(RES_A_SENTINEL to resShards.first)
                                add(RES_B_SENTINEL to resShards.second)
                            }
                            if (mixShards != null) {
                                add(MIX_A_SENTINEL to mixShards.first)
                                add(MIX_B_SENTINEL to mixShards.second)
                            }
                        }
                        var mutatedCore = if (coreSlots.isNotEmpty()) {
                            DexPatcher.patchPolymorphicKeySlots(workingCoreDex, coreSlots).first
                        } else {
                            workingCoreDex
                        }
                        mutatedCore = DexPatcher.stripDebugInfo(mutatedCore).first
                        workingCoreDex = mutatedCore
                    }

                    if (workingGuardDex != null) {
                        val guardSlots = buildList {
                            if (guardShards != null) {
                                add(GUARD_A_SENTINEL to guardShards.first)
                                add(GUARD_B_SENTINEL to guardShards.second)
                            }
                            if (resShards != null) {
                                add(RES_A_SENTINEL to resShards.first)
                                add(RES_B_SENTINEL to resShards.second)
                            }
                            if (mixShards != null) {
                                add(MIX_A_SENTINEL to mixShards.first)
                                add(MIX_B_SENTINEL to mixShards.second)
                            }
                        }
                        var mutatedGuard = if (guardSlots.isNotEmpty()) {
                            DexPatcher.patchPolymorphicKeySlots(workingGuardDex, guardSlots).first
                        } else {
                            workingGuardDex
                        }
                        mutatedGuard = DexPatcher.stripDebugInfo(mutatedGuard).first
                        workingGuardDex = mutatedGuard
                    }

                    coreShards?.let { it.first.fill(0); it.second.fill(0) }
                    guardShards?.let { it.first.fill(0); it.second.fill(0) }
                    resShards?.let { it.first.fill(0); it.second.fill(0) }
                    mixShards?.let { it.first.fill(0); it.second.fill(0) }

                    if (shouldWriteResourceVault) {
                        onStageProgress?.invoke(63, "Encrypting ${encryptedResourceAssets.size} assist & resource assets...")
                        val resVaultBytes = buildEncryptedResourceVault(
                            rng = rng,
                            packageName = effectivePackageName,
                            resSeed = activeResSeed,
                            mixSeed = activeMixSeed,
                            manifestSha256 = manifestSha256,
                            assetEntries = encryptedResourceAssets,
                        )
                        if (writeZipBytes(countingOut, zipOut, written, resAssetName, resVaultBytes, keepStored = true)) {
                            if (config.antiTampering || config.apkVerify) {
                                val resHex = sha256Hex(resVaultBytes)
                                if (config.antiTampering) integrityLines += "$resHex|$resAssetName"
                                if (config.apkVerify) fullVerifyLines += "$resHex|$resAssetName"
                            }
                        }
                    }

                    val sortedOriginalDex = collectedDex.sortedBy { parseDexIndex(it.first) }.toMutableList()
                    var entryBound = false
                    if (config.requiresCoreDexContainer && workingCoreDex != null) {
                        require(sortedOriginalDex.isNotEmpty()) { "No classes.dex found to protect." }
                        onStageProgress?.invoke(72, "Encrypting ${sortedOriginalDex.size} DEX & string tables (AES-GCM)...")

                        val sha = MessageDigest.getInstance("SHA-256")
                        val coreDexSha256 = sha.digest(workingCoreDex)
                        val guardDexSha256 = if (workingGuardDex != null) {
                            sha.reset()
                            sha.digest(workingGuardDex)
                        } else {
                            ByteArray(32)
                        }
                        val (coreContainerBytes, encStringsTotal) = buildEncryptedCoreContainer(
                            rng = rng,
                            packageName = effectivePackageName,
                            originalAppClass = originalAppClass,
                            originalFactoryClass = originalFactoryClass,
                            requireGuard = config.requiresRuntimeGuard || config.nativeProtection,
                            antiDumpEnabled = config.antiDump,
                            encryptStrings = config.stringEncryption,
                            antiTamperingEnabled = config.antiTampering,
                            guardProviderClass = if (effectiveInjectGuard) AxmlManifestPatcher.GUARD_PROVIDER_CLASS else "",
                            nativeEnabled = config.nativeProtection,
                            nativeSoDigests = nativeSoDigestsSpec,
                            detectRoot = config.detectRoot,
                            detectDebugger = config.detectDebugger,
                            coreDexSha256 = coreDexSha256,
                            guardDexSha256 = guardDexSha256,
                            manifestSha256 = manifestSha256,
                            coreSeed = activeCoreSeed,
                            mixSeed = activeMixSeed,
                            dexPayloads = sortedOriginalDex.map { it.second },
                            onDexProgress = { done, total ->
                                val pct = 72 + ((done * 12) / total.coerceAtLeast(1))
                                onStageProgress?.invoke(pct, "Encrypting DEX $done/$total (AES-256-GCM)...")
                            },
                        )
                        encryptedStringsCount = encStringsTotal
                        if (writeZipBytes(countingOut, zipOut, written, coreAssetName, coreContainerBytes, keepStored = true)) {
                            if (config.antiTampering || config.apkVerify) {
                                val coreBinHex = sha256Hex(coreContainerBytes)
                                if (config.antiTampering) integrityLines += "$coreBinHex|$coreAssetName"
                                if (config.apkVerify) fullVerifyLines += "$coreBinHex|$coreAssetName"
                            }
                        }

                        if (writeZipBytes(countingOut, zipOut, written, "classes.dex", workingCoreDex)) {
                            if (config.antiTampering || config.apkVerify) {
                                val coreDexHex = sha256Hex(workingCoreDex)
                                if (config.antiTampering) integrityLines += "$coreDexHex|classes.dex"
                                if (config.apkVerify) fullVerifyLines += "$coreDexHex|classes.dex"
                            }
                        }

                        if (workingGuardDex != null) {
                            val guardDexName = "classes2.dex"
                            injectedGuardDexName = guardDexName
                            if (writeZipBytes(countingOut, zipOut, written, guardDexName, workingGuardDex)) {
                                if (config.antiTampering || config.apkVerify) {
                                    val guardDexHex = sha256Hex(workingGuardDex)
                                    if (config.antiTampering) integrityLines += "$guardDexHex|$guardDexName"
                                    if (config.apkVerify) fullVerifyLines += "$guardDexHex|$guardDexName"
                                }
                            }
                        }
                    } else {
                        onStageProgress?.invoke(72, "Writing hardened DEX files...")
                        var boundEntriesCount = 0
                        if (effectiveInjectGuard && workingGuardDex != null && entryClassCandidates.isNotEmpty()) {
                            for (candidateDesc in entryClassCandidates.distinct()) {
                                val singleTarget = listOf(candidateDesc)
                                for (idx in sortedOriginalDex.indices) {
                                    val (dName, dBytes) = sortedOriginalDex[idx]
                                    val (patchedDex, ok) = DexPatcher.bindEntryToGuard(
                                        dexBytes = dBytes,
                                        targetClassDescriptors = singleTarget,
                                        guardClassDescriptor = GUARD_DESCRIPTOR,
                                        bootMethodName = "_b",
                                    )
                                    if (ok) {
                                        sortedOriginalDex[idx] = dName to patchedDex
                                        entryBound = true
                                        boundEntriesCount++
                                        break
                                    }
                                }
                                if (boundEntriesCount >= 6) break
                            }
                        }
                        var maxDexIndex = 0
                        sortedOriginalDex.forEach { (dexName, dexBytes) ->
                            maxDexIndex = maxOf(maxDexIndex, parseDexIndex(dexName))
                            if (writeZipBytes(countingOut, zipOut, written, dexName, dexBytes)) {
                                if (config.antiTampering || config.apkVerify) {
                                    val dexHex = sha256Hex(dexBytes)
                                    if (config.antiTampering) integrityLines += "$dexHex|$dexName"
                                    if (config.apkVerify) fullVerifyLines += "$dexHex|$dexName"
                                }
                            }
                        }
                        if (workingGuardDex != null) {
                            val nextIdx = (maxDexIndex + 1).coerceAtLeast(2)
                            val guardDexName = "classes$nextIdx.dex"
                            injectedGuardDexName = guardDexName
                            if (writeZipBytes(countingOut, zipOut, written, guardDexName, workingGuardDex)) {
                                if (config.antiTampering || config.apkVerify) {
                                    val guardDexHex = sha256Hex(workingGuardDex)
                                    if (config.antiTampering) integrityLines += "$guardDexHex|$guardDexName"
                                    if (config.apkVerify) fullVerifyLines += "$guardDexHex|$guardDexName"
                                }
                            }
                        }
                    }

                    val dexModified = (config.requiresCoreDexContainer && workingCoreDex != null) ||
                        (effectiveInjectGuard && workingGuardDex != null) ||
                        config.stripDexDebug ||
                        (previousGuardClass != null) ||
                        entryBound
                    if (!dexModified && deferredDexoptProfiles.isNotEmpty()) {
                        for ((profName, profBytes) in deferredDexoptProfiles) {
                            if (writeZipBytes(countingOut, zipOut, written, profName, profBytes, keepStored = true)) {
                                if (config.apkVerify && isFullVerifyEntry(profName, guardAssetName)) {
                                    fullVerifyLines += "${sha256Hex(profBytes)}|$profName"
                                }
                            }
                        }
                    }

                    val manifestChanged = !rawManifest.contentEquals(finalManifest)
                    var resolvedOldSeeds: Triple<ByteArray, ByteArray, ByteArray>? = null
                    fun getOldSeeds(): Triple<ByteArray, ByteArray, ByteArray> {
                        resolvedOldSeeds?.let { return it }
                        return extractGuardSeedsFromDexList(collectedDex).also { resolvedOldSeeds = it }
                    }

                    var writtenPreservedResBytes: ByteArray? = null
                    preservedResVaultBytes?.takeIf { !shouldWriteResourceVault }?.let { existingRes ->
                        val outResBytes = if (manifestChanged) {
                            val (_, resSeedOld, mixSeedOld) = getOldSeeds()
                            val oldManifestSha256 = MessageDigest.getInstance("SHA-256").digest(rawManifest)
                            rekeyV7VaultOrFallback(
                                rng = rng,
                                blob = existingRes,
                                packageName = effectivePackageName,
                                primarySeed = resSeedOld,
                                mixSeed = mixSeedOld,
                                maskTag = ":RM:",
                                keyTag = ":DSPRO_RES_V7:",
                                streamDomain = 0x31,
                                oldManifestSha256 = oldManifestSha256,
                                newManifestSha256 = manifestSha256,
                            )
                        } else {
                            existingRes
                        }
                        writtenPreservedResBytes = outResBytes
                        if (writeZipBytes(countingOut, zipOut, written, resAssetName, outResBytes, keepStored = true)) {
                            if (config.antiTampering || config.apkVerify) {
                                val resHex = sha256Hex(outResBytes)
                                if (config.antiTampering) integrityLines += "$resHex|$resAssetName"
                                if (config.apkVerify) fullVerifyLines += "$resHex|$resAssetName"
                            }
                        }
                    }

                    if (config.requiresRuntimeGuard || config.nativeProtection) {
                        onStageProgress?.invoke(85, "Sealing encrypted Runtime Guard policy...")
                        val encryptedPolicyBytes = buildEncryptedGuardPolicy(
                            rng = rng,
                            packageName = effectivePackageName,
                            analysis = analysis,
                            config = config,
                            guardSeed = activeGuardSeed,
                            mixSeed = activeMixSeed,
                            manifestSha256 = manifestSha256,
                            integrityEntries = integrityLines,
                            fullVerifyEntries = fullVerifyLines,
                            coreLoaderClass = if (config.requiresCoreDexContainer) CORE_LOADER_CLASS else "NONE",
                            nativeSoDigests = nativeSoDigestsSpec,
                        )
                        writeZipBytes(countingOut, zipOut, written, guardAssetName, encryptedPolicyBytes, keepStored = true)
                    } else preservedGuardPolicyBytes?.let { existingGuard ->
                        val dexUpdated = config.stripDexDebug
                        val outGuardBytes = if (manifestChanged || dexUpdated) {
                            val (guardSeedOld, _, mixSeedOld) = getOldSeeds()
                            val oldManifestSha256 = MessageDigest.getInstance("SHA-256").digest(rawManifest)
                            rekeyV7GuardPolicyOrFallback(
                                rng = rng,
                                blob = existingGuard,
                                packageName = effectivePackageName,
                                guardSeed = guardSeedOld,
                                mixSeed = mixSeedOld,
                                oldManifestSha256 = oldManifestSha256,
                                newManifestSha256 = manifestSha256,
                                resAssetName = resAssetName,
                                newResBytes = writtenPreservedResBytes,
                                updatedDexEntries = if (dexUpdated) sortedOriginalDex else emptyList(),
                            )
                        } else {
                            existingGuard
                        }
                        writeZipBytes(countingOut, zipOut, written, guardAssetName, outGuardBytes, keepStored = true)
                    }

                    resolvedOldSeeds?.let { (g, r, m) ->
                        g.fill(0)
                        r.fill(0)
                        m.fill(0)
                    }
                    manifestSha256.fill(0)
                    activeCoreSeed.fill(0)
                    activeGuardSeed.fill(0)
                    activeResSeed.fill(0)
                    activeMixSeed.fill(0)

                    onStageProgress?.invoke(91, "Finalizing aligned APK archive...")
                    zipOut.flush()
                }
            }

            return ArchiveTransformStats(
                debuggableDisabled = debuggableDisabled,
                guardProviderInjected = guardProviderInjected,
                coreProtectionInjected = coreProtectionInjected,
                encryptedDexCount = if (config.requiresCoreDexContainer) collectedDex.size else 0,
                encryptedStringsCount = encryptedStringsCount,
                encryptedResourceCount = encryptedResourceCount,
                encryptedAssistCount = encryptedAssistCount,
                injectedGuardDexName = injectedGuardDexName,
                dexDebugItemsCleared = dexDebugItemsCleared,
                integrityCount = integrityLines.size,
                fullVerifyCount = if (config.apkVerify) fullVerifyLines.size else 0,
                playQueriesInjected = playQueriesInjected,
                captureQueriesInjected = captureQueriesInjected,
                protectionIdentifierEmbedded = protectionIdentifierEmbedded,
                injectedNativeAbis = injectedNativeAbis.toList(),
                inputSizeBytes = inputFile.length(),
                outputSizeBytes = outputFile.length(),
            )
        }

        private data class VaultAssetEntry(
            val name: String,
            val bytes: ByteArray,
            val keepStored: Boolean,
        )

        private fun isProtectedSystemOrEngineAsset(lower: String): Boolean {
            if (lower.startsWith("assets/dspro_") ||
                lower.startsWith("assets/ds_pro_") ||
                lower.startsWith("assets/flutter_assets/") ||
                lower.startsWith("assets/bin/data/") ||
                lower.startsWith("assets/dexopt/") ||
                lower.startsWith("assets/webkit/")
            ) {
                return true
            }
            return lower.endsWith(".so") ||
                lower.endsWith(".prof") ||
                lower.endsWith(".profm") ||
                lower.endsWith(".tflite") ||
                lower.endsWith(".lite") ||
                lower.endsWith(".onnx") ||
                lower.endsWith(".mp3") ||
                lower.endsWith(".mp4") ||
                lower.endsWith(".ogg") ||
                lower.endsWith(".wav") ||
                lower.endsWith(".m4a") ||
                lower.endsWith(".aac") ||
                lower.endsWith(".webm") ||
                lower.endsWith(".mkv") ||
                lower.endsWith(".ttf") ||
                lower.endsWith(".otf")
        }

        private fun isEncryptableAsset(name: String, entry: ZipEntry): Boolean {
            if (!name.startsWith("assets/")) return false
            return !isProtectedSystemOrEngineAsset(name.lowercase())
        }

        private fun isAssistEncryptableAsset(name: String): Boolean {
            if (!name.startsWith("assets/")) return false
            val lower = name.lowercase()
            if (isProtectedSystemOrEngineAsset(lower)) return false
            val fileName = lower.substringAfterLast('/')
            val dotIdx = fileName.lastIndexOf('.')
            if (dotIdx <= 0) return true
            val ext = fileName.substring(dotIdx + 1)
            return ext in ASSIST_ENCRYPT_EXTENSIONS
        }

        private val ASSIST_ENCRYPT_EXTENSIONS = setOf(
            "xml", "json", "txt", "properties", "ini", "cfg", "conf",
            "yaml", "yml", "toml", "csv", "tsv", "zip", "jar", "apk",
            "db", "sqlite", "sqlite3", "sql", "js", "mjs", "html", "htm",
            "css", "lua", "sh", "key", "pem", "crt", "cer", "p12", "bks",
            "env", "dat", "bin", "plist", "proto", "pb",
        )

        fun findPolymorphicSlotOffset(dexBytes: ByteArray, sentinel: ByteArray): Int {
            if (!DexPatcher.isValidDex(dexBytes) || sentinel.size != 32) return -1
            val header = byteArrayOf(0x00, 0x03, 0x01, 0x00, 0x20, 0x00, 0x00, 0x00)
            val limit = dexBytes.size - 40
            var i = 0x70
            while (i <= limit) {
                var match = true
                for (h in 0 until 8) {
                    if (dexBytes[i + h] != header[h]) {
                        match = false
                        break
                    }
                }
                if (match) {
                    for (k in 0 until 32) {
                        if (dexBytes[i + 8 + k] != sentinel[k]) {
                            match = false
                            break
                        }
                    }
                }
                if (match) return i + 8
                i += 2
            }
            return -1
        }

        private fun hasPolymorphicSlot(dexBytes: ByteArray, sentinel: ByteArray): Boolean =
            findPolymorphicSlotOffset(dexBytes, sentinel) >= 0

        private fun buildEncryptedResourceVault(
            rng: SecureRandom,
            packageName: String,
            resSeed: ByteArray,
            mixSeed: ByteArray,
            manifestSha256: ByteArray,
            assetEntries: List<VaultAssetEntry>,
        ): ByteArray {
            val zipOutBytes = ByteArrayOutputStream()
            val innerCountingOut = CountingOutputStream(zipOutBytes)
            val innerWritten = hashSetOf<String>()
            val vaultPkg = "${packageName.ifBlank { "com.dspro.vault" }}.resvault"
            val vaultManifest = AxmlManifestPatcher.buildMinimalManifestForTest(
                packageName = vaultPkg,
                debuggable = null,
                allowBackup = null,
            )
            ZipOutputStream(innerCountingOut).use { innerZip ->
                innerZip.setLevel(4)
                writeZipBytes(innerCountingOut, innerZip, innerWritten, "AndroidManifest.xml", vaultManifest, keepStored = false)
                for (asset in assetEntries) {
                    writeZipBytes(
                        countingOut = innerCountingOut,
                        zipOut = innerZip,
                        written = innerWritten,
                        name = asset.name,
                        bytes = asset.bytes,
                        keepStored = asset.keepStored,
                    )
                }
            }
            val plainZip = zipOutBytes.toByteArray()
            val salt = ByteArray(16).also { rng.nextBytes(it) }
            val iv = ByteArray(12).also { rng.nextBytes(it) }
            val pkgBytes = packageName.toByteArray(Charsets.UTF_8)

            val md = MessageDigest.getInstance("SHA-256")
            md.update(mixSeed)
            md.update(":RM:".toByteArray(Charsets.UTF_8))
            md.update(pkgBytes)
            md.update(manifestSha256, 0, 16)
            val headerMask = md.digest()

            md.reset()
            md.update(resSeed)
            md.update(pkgBytes)
            md.update(mixSeed)
            md.update(salt)
            md.update(manifestSha256)
            md.update(":DSPRO_RES_V7:".toByteArray(Charsets.UTF_8))
            val key = md.digest()

            DexPatcher.polyStreamXor(plainZip, key, mixSeed, iv, 0x31)
            val cipherText = Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
            }.doFinal(plainZip)
            key.fill(0)
            plainZip.fill(0)

            return ByteArray(salt.size + iv.size + cipherText.size).also { out ->
                for (i in 0 until 16) out[i] = (salt[i].toInt() xor headerMask[i].toInt()).toByte()
                for (i in 0 until 12) out[16 + i] = (iv[i].toInt() xor headerMask[16 + i].toInt()).toByte()
                System.arraycopy(cipherText, 0, out, 28, cipherText.size)
                headerMask.fill(0)
            }
        }

        private fun buildEncryptedCoreContainer(
            rng: SecureRandom,
            packageName: String,
            originalAppClass: String,
            originalFactoryClass: String,
            requireGuard: Boolean,
            antiDumpEnabled: Boolean,
            encryptStrings: Boolean,
            antiTamperingEnabled: Boolean = false,
            guardProviderClass: String = "",
            nativeEnabled: Boolean = false,
            nativeSoDigests: String = "",
            detectRoot: Boolean = false,
            detectDebugger: Boolean = false,
            coreDexSha256: ByteArray,
            guardDexSha256: ByteArray,
            manifestSha256: ByteArray,
            coreSeed: ByteArray,
            mixSeed: ByteArray,
            dexPayloads: List<ByteArray>,
            onDexProgress: ((Int, Int) -> Unit)? = null,
        ): Pair<ByteArray, Int> {
            val rawAesKey = ByteArray(32).also { rng.nextBytes(it) }
            val aesKey = if (nativeEnabled) {
                nativeDeriveMix(rawAesKey, mixSeed, 0xA1)
            } else {
                rawAesKey.copyOf()
            }
            val salt = ByteArray(16).also { rng.nextBytes(it) }
            val pepper = ByteArray(32).also { rng.nextBytes(it) }
            val pkgBytes = packageName.toByteArray(Charsets.UTF_8)

            val sha256 = MessageDigest.getInstance("SHA-256")
            sha256.update(mixSeed)
            sha256.update(":CM:".toByteArray(Charsets.UTF_8))
            sha256.update(pkgBytes)
            sha256.update(coreDexSha256, 0, 16)
            sha256.update(manifestSha256, 0, 16)
            val headerMask = sha256.digest()

            sha256.reset()
            sha256.update(coreSeed)
            sha256.update(pkgBytes)
            sha256.update(mixSeed)
            sha256.update(salt)
            sha256.update(coreDexSha256)
            sha256.update(guardDexSha256)
            sha256.update(manifestSha256)
            sha256.update(":V7M:".toByteArray(Charsets.UTF_8))
            val bindingMask = sha256.digest()
            val maskedPepper = ByteArray(32) { i ->
                (pepper[i].toInt() xor bindingMask[i].toInt()).toByte()
            }
            bindingMask.fill(0)

            sha256.reset()
            sha256.update(pepper)
            sha256.update(coreSeed)
            sha256.update(mixSeed)
            sha256.update(salt)
            sha256.update(coreDexSha256)
            sha256.update(guardDexSha256)
            sha256.update(manifestSha256)
            sha256.update(pkgBytes)
            var metaKey = sha256.digest()
            for (round in 0 until 4096) {
                sha256.reset()
                sha256.update(metaKey)
                sha256.update(pepper)
                sha256.update(mixSeed)
                sha256.update((round and 0xFF).toByte())
                sha256.update(((round ushr 8) and 0xFF).toByte())
                metaKey.fill(0)
                metaKey = sha256.digest()
            }
            pepper.fill(0)

            val aesKeyHex = toLowerHex(rawAesKey)
            rawAesKey.fill(0)
            val metaPlain = buildString {
                appendLine(dexPayloads.size)
                appendLine(originalAppClass)
                appendLine(originalFactoryClass)
                appendLine(aesKeyHex)
                appendLine(if (requireGuard) "1" else "0")
                appendLine("Z1")
                appendLine(if (antiDumpEnabled) "1" else "0")
                appendLine(if (encryptStrings) "S1" else "S0")
                appendLine("")
                appendLine(if (antiTamperingEnabled) "M1" else "M0")
                appendLine(guardProviderClass)
                appendLine(if (nativeEnabled) "N1" else "N0")
                appendLine(nativeSoDigests)
                val extraNativeSubFlags = (if (detectRoot) 1 else 0) or (if (detectDebugger) 16 else 0)
                append(extraNativeSubFlags)
            }.toByteArray(Charsets.UTF_8)

            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val metaIv = ByteArray(12).also { rng.nextBytes(it) }
            DexPatcher.polyStreamXor(metaPlain, metaKey, mixSeed, metaIv, 0x63)
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(metaKey, "AES"), GCMParameterSpec(128, metaIv))
            val metaCipher = cipher.doFinal(metaPlain)
            metaPlain.fill(0)
            metaKey.fill(0)

            val maskedSalt = ByteArray(16) { k -> (salt[k].toInt() xor headerMask[k].toInt()).toByte() }
            val maskedMetaIv = ByteArray(12) { k -> (metaIv[k].toInt() xor headerMask[16 + k].toInt()).toByte() }
            headerMask.fill(0)

            var totalEncryptedStrings = 0
            val out = ByteArrayOutputStream()
            DataOutputStream(out).use { dos ->
                dos.write(maskedSalt)
                dos.write(maskedPepper)
                dos.write(maskedMetaIv)
                dos.writeInt(metaCipher.size)
                dos.write(metaCipher)

                val iv = ByteArray(12)
                dexPayloads.forEachIndexed { idx, rawDexBytes ->
                    rng.nextBytes(iv)
                    val ivHex = toLowerHex(iv)

                    sha256.reset()
                    sha256.update(aesKey)
                    sha256.update(coreSeed)
                    sha256.update(":DEX:$idx:$ivHex".toByteArray(Charsets.UTF_8))
                    sha256.update(mixSeed)
                    sha256.update(coreDexSha256)
                    sha256.update(manifestSha256)
                    val entryKey = sha256.digest()

                    val payloadForCompression: ByteArray
                    var patchCipher: ByteArray = ByteArray(0)
                    if (encryptStrings) {
                        sha256.reset()
                        sha256.update(entryKey)
                        sha256.update(mixSeed)
                        sha256.update(":STR:$idx".toByteArray(Charsets.UTF_8))
                        val strKey = sha256.digest()
                        val strRes = DexPatcher.encryptLiteralStrings(rawDexBytes, strKey)
                        strKey.fill(0)
                        payloadForCompression = strRes.encryptedDexBytes
                        totalEncryptedStrings += strRes.encryptedStringCount
                        if (strRes.compressedPatchBlob.isNotEmpty()) {
                            val patchIv = iv.copyOf().apply { this[0] = (this[0].toInt() xor 0x5A).toByte() }
                            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(entryKey, "AES"), GCMParameterSpec(128, patchIv))
                            patchCipher = cipher.doFinal(strRes.compressedPatchBlob)
                        }
                    } else {
                        payloadForCompression = rawDexBytes
                    }

                    val compressedDex = deflateBytes(payloadForCompression, 4)
                    if (payloadForCompression !== rawDexBytes) {
                        payloadForCompression.fill(0)
                    }
                    DexPatcher.polyStreamXor(compressedDex, entryKey, mixSeed, iv, (0x74 + idx) and 0xFF)
                    cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(entryKey, "AES"), GCMParameterSpec(128, iv))
                    val cipherText = cipher.doFinal(compressedDex)
                    compressedDex.fill(0)
                    entryKey.fill(0)

                    sha256.reset()
                    sha256.update(aesKey)
                    sha256.update(mixSeed)
                    sha256.update((idx and 0xFF).toByte())
                    sha256.update(((idx ushr 8) and 0xFF).toByte())
                    val ivMask = sha256.digest()
                    val maskedIv = ByteArray(12) { k -> (iv[k].toInt() xor ivMask[k].toInt()).toByte() }
                    ivMask.fill(0)

                    dos.write(maskedIv)
                    dos.writeInt(patchCipher.size)
                    if (patchCipher.isNotEmpty()) {
                        dos.write(patchCipher)
                    }
                    dos.writeInt(cipherText.size)
                    dos.write(cipherText)
                    onDexProgress?.invoke(idx + 1, dexPayloads.size)
                }
                aesKey.fill(0)
                dos.flush()
            }
            return out.toByteArray() to totalEncryptedStrings
        }

        private fun deflateBytes(input: ByteArray, level: Int): ByteArray {
            val deflater = Deflater(level)
            try {
                deflater.setInput(input)
                deflater.finish()
                val out = ByteArrayOutputStream((input.size / 2).coerceAtLeast(256))
                val buf = ByteArray(16 * 1024)
                while (!deflater.finished()) {
                    val count = deflater.deflate(buf)
                    if (count <= 0) break
                    out.write(buf, 0, count)
                }
                return out.toByteArray()
            } finally {
                deflater.end()
            }
        }

        private fun buildEncryptedGuardPolicy(
            rng: SecureRandom,
            packageName: String,
            analysis: ApkAnalysisResult,
            config: ProtectionConfig,
            guardSeed: ByteArray,
            mixSeed: ByteArray,
            manifestSha256: ByteArray,
            integrityEntries: List<String>,
            fullVerifyEntries: List<String> = emptyList(),
            coreLoaderClass: String = "NONE",
            nativeSoDigests: String = "",
        ): ByteArray {
            var flags = 0
            if (config.detectRoot) flags = flags or 1
            if (config.detectDebugger) flags = flags or (1 shl 4)
            if (config.antiScreenshot) flags = flags or (1 shl 5)
            if (config.antiTampering) flags = flags or (1 shl 6)
            if (config.antiDump) flags = flags or (1 shl 8)
            if (config.deviceCertificate) flags = flags or (1 shl 10)
            if (config.nativeProtection) flags = flags or (1 shl 11)
            if (config.apkVerify) flags = flags or (1 shl 12)

            val entries = if (config.antiTampering) integrityEntries else emptyList()
            val plain = buildString {
                appendLine(flags)
                appendLine(coreLoaderClass.ifBlank { "NONE" })
                appendLine(entries.size)
                entries.forEach { appendLine(it) }
                if (config.nativeProtection && nativeSoDigests.isNotBlank()) {
                    appendLine("NATIVE:$nativeSoDigests")
                }
                if (config.apkVerify) {
                    fullVerifyEntries.forEach { appendLine("VERIFY:$it") }
                }
            }.toByteArray(Charsets.UTF_8)

            val salt = ByteArray(16).also { rng.nextBytes(it) }
            val iv = ByteArray(12).also { rng.nextBytes(it) }
            val pkgBytes = packageName.toByteArray(Charsets.UTF_8)

            val md = MessageDigest.getInstance("SHA-256")
            md.update(mixSeed)
            md.update(":GM:".toByteArray(Charsets.UTF_8))
            md.update(pkgBytes)
            md.update(manifestSha256, 0, 16)
            val headerMask = md.digest()

            md.reset()
            md.update(guardSeed)
            md.update(pkgBytes)
            md.update(mixSeed)
            md.update(salt)
            md.update(manifestSha256)
            md.update(":DSPRO_GCFG_V7:".toByteArray(Charsets.UTF_8))
            val key = md.digest()

            DexPatcher.polyStreamXor(plain, key, mixSeed, iv, 0x52)
            val cipherText = Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
            }.doFinal(plain)
            key.fill(0)
            plain.fill(0)

            return ByteArray(salt.size + iv.size + cipherText.size).also { out ->
                for (i in 0 until 16) out[i] = (salt[i].toInt() xor headerMask[i].toInt()).toByte()
                for (i in 0 until 12) out[16 + i] = (iv[i].toInt() xor headerMask[16 + i].toInt()).toByte()
                System.arraycopy(cipherText, 0, out, 28, cipherText.size)
                headerMask.fill(0)
            }
        }

        private fun extractGuardSeedsFromDexList(
            dexEntries: List<Pair<String, ByteArray>>,
        ): Triple<ByteArray, ByteArray, ByteArray> {
            for ((_, dexBytes) in dexEntries) {
                val gA = DexPatcher.findStatic32ByteArrayByMethodName(dexBytes, "_g0a").firstOrNull()?.second
                val gB = DexPatcher.findStatic32ByteArrayByMethodName(dexBytes, "_g0b").firstOrNull()?.second
                val rA = DexPatcher.findStatic32ByteArrayByMethodName(dexBytes, "_r0a").firstOrNull()?.second
                val rB = DexPatcher.findStatic32ByteArrayByMethodName(dexBytes, "_r0b").firstOrNull()?.second
                val mA = DexPatcher.findStatic32ByteArrayByMethodName(dexBytes, "_m0a").firstOrNull()?.second
                val mB = DexPatcher.findStatic32ByteArrayByMethodName(dexBytes, "_m0b").firstOrNull()?.second
                if (gA != null && gB != null && rA != null && rB != null && mA != null && mB != null) {
                    return Triple(
                        combineShards(gA, gB, 0x22),
                        combineShards(rA, rB, 0x33),
                        combineShards(mA, mB, 0x44),
                    )
                }
            }
            return Triple(
                GUARD_KEY_SENTINEL.copyOf(),
                RES_KEY_SENTINEL.copyOf(),
                MIX_KEY_SENTINEL.copyOf(),
            )
        }

        private fun decryptV7Blob(
            blob: ByteArray,
            packageName: String,
            primarySeed: ByteArray,
            mixSeed: ByteArray,
            maskTag: String,
            keyTag: String,
            streamDomain: Int,
            manifestSha256: ByteArray,
        ): ByteArray {
            require(blob.size > 28)
            val pkgBytes = packageName.toByteArray(Charsets.UTF_8)
            val md = MessageDigest.getInstance("SHA-256")
            md.update(mixSeed)
            md.update(maskTag.toByteArray(Charsets.UTF_8))
            md.update(pkgBytes)
            md.update(manifestSha256, 0, 16)
            val headerMask = md.digest()

            val salt = ByteArray(16) { i -> (blob[i].toInt() xor headerMask[i].toInt()).toByte() }
            val iv = ByteArray(12) { i -> (blob[16 + i].toInt() xor headerMask[16 + i].toInt()).toByte() }
            headerMask.fill(0)

            md.reset()
            md.update(primarySeed)
            md.update(pkgBytes)
            md.update(mixSeed)
            md.update(salt)
            md.update(manifestSha256)
            md.update(keyTag.toByteArray(Charsets.UTF_8))
            val key = md.digest()

            return try {
                val plain = Cipher.getInstance("AES/GCM/NoPadding").run {
                    init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
                    doFinal(blob, 28, blob.size - 28)
                }
                DexPatcher.polyStreamXor(plain, key, mixSeed, iv, streamDomain)
                plain
            } finally {
                key.fill(0)
            }
        }

        private fun encryptV7Blob(
            rng: SecureRandom,
            plain: ByteArray,
            packageName: String,
            primarySeed: ByteArray,
            mixSeed: ByteArray,
            maskTag: String,
            keyTag: String,
            streamDomain: Int,
            manifestSha256: ByteArray,
        ): ByteArray {
            val salt = ByteArray(16).also { rng.nextBytes(it) }
            val iv = ByteArray(12).also { rng.nextBytes(it) }
            val pkgBytes = packageName.toByteArray(Charsets.UTF_8)

            val md = MessageDigest.getInstance("SHA-256")
            md.update(mixSeed)
            md.update(maskTag.toByteArray(Charsets.UTF_8))
            md.update(pkgBytes)
            md.update(manifestSha256, 0, 16)
            val headerMask = md.digest()

            md.reset()
            md.update(primarySeed)
            md.update(pkgBytes)
            md.update(mixSeed)
            md.update(salt)
            md.update(manifestSha256)
            md.update(keyTag.toByteArray(Charsets.UTF_8))
            val key = md.digest()

            return try {
                val buf = plain.copyOf()
                DexPatcher.polyStreamXor(buf, key, mixSeed, iv, streamDomain)
                val cipherText = Cipher.getInstance("AES/GCM/NoPadding").run {
                    init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
                    doFinal(buf)
                }
                buf.fill(0)
                ByteArray(salt.size + iv.size + cipherText.size).also { out ->
                    for (i in 0 until 16) out[i] = (salt[i].toInt() xor headerMask[i].toInt()).toByte()
                    for (i in 0 until 12) out[16 + i] = (iv[i].toInt() xor headerMask[16 + i].toInt()).toByte()
                    System.arraycopy(cipherText, 0, out, 28, cipherText.size)
                }
            } finally {
                key.fill(0)
                headerMask.fill(0)
            }
        }

        private fun rekeyV7VaultOrFallback(
            rng: SecureRandom,
            blob: ByteArray,
            packageName: String,
            primarySeed: ByteArray,
            mixSeed: ByteArray,
            maskTag: String,
            keyTag: String,
            streamDomain: Int,
            oldManifestSha256: ByteArray,
            newManifestSha256: ByteArray,
        ): ByteArray = runCatching {
            val plain = decryptV7Blob(
                blob = blob,
                packageName = packageName,
                primarySeed = primarySeed,
                mixSeed = mixSeed,
                maskTag = maskTag,
                keyTag = keyTag,
                streamDomain = streamDomain,
                manifestSha256 = oldManifestSha256,
            )
            try {
                encryptV7Blob(
                    rng = rng,
                    plain = plain,
                    packageName = packageName,
                    primarySeed = primarySeed,
                    mixSeed = mixSeed,
                    maskTag = maskTag,
                    keyTag = keyTag,
                    streamDomain = streamDomain,
                    manifestSha256 = newManifestSha256,
                )
            } finally {
                plain.fill(0)
            }
        }.getOrElse { blob }

        private fun rekeyV7GuardPolicyOrFallback(
            rng: SecureRandom,
            blob: ByteArray,
            packageName: String,
            guardSeed: ByteArray,
            mixSeed: ByteArray,
            oldManifestSha256: ByteArray,
            newManifestSha256: ByteArray,
            resAssetName: String,
            newResBytes: ByteArray?,
            updatedDexEntries: List<Pair<String, ByteArray>>,
        ): ByteArray = runCatching {
            val plain = decryptV7Blob(
                blob = blob,
                packageName = packageName,
                primarySeed = guardSeed,
                mixSeed = mixSeed,
                maskTag = ":GM:",
                keyTag = ":DSPRO_GCFG_V7:",
                streamDomain = 0x52,
                manifestSha256 = oldManifestSha256,
            )
            val lines = String(plain, Charsets.UTF_8).split("\n").toMutableList()
            plain.fill(0)
            val manifestHex = toLowerHex(newManifestSha256)
            val resHex = newResBytes?.let { sha256Hex(it) }
            val dexByName = updatedDexEntries.toMap()
            for (i in lines.indices) {
                val line = lines[i]
                val hasVerifyPrefix = line.startsWith("VERIFY:")
                val body = if (hasVerifyPrefix) line.removePrefix("VERIFY:") else line
                val prefix = if (hasVerifyPrefix) "VERIFY:" else ""
                if (body.endsWith("|AndroidManifest.xml")) {
                    lines[i] = "$prefix$manifestHex|AndroidManifest.xml"
                } else if (resHex != null && body.endsWith("|$resAssetName")) {
                    lines[i] = "$prefix$resHex|$resAssetName"
                } else if (dexByName.isNotEmpty()) {
                    val lastPipe = body.lastIndexOf('|')
                    if (lastPipe > 0) {
                        val entryName = body.substring(lastPipe + 1)
                        val updatedDex = dexByName[entryName]
                        if (updatedDex != null) {
                            val parts = body.split('|')
                            if (parts.size == 2) {
                                lines[i] = "$prefix${sha256Hex(updatedDex)}|$entryName"
                            }
                        }
                    }
                }
            }
            val updatedPlain = lines.joinToString("\n").toByteArray(Charsets.UTF_8)
            try {
                encryptV7Blob(
                    rng = rng,
                    plain = updatedPlain,
                    packageName = packageName,
                    primarySeed = guardSeed,
                    mixSeed = mixSeed,
                    maskTag = ":GM:",
                    keyTag = ":DSPRO_GCFG_V7:",
                    streamDomain = 0x52,
                    manifestSha256 = newManifestSha256,
                )
            } finally {
                updatedPlain.fill(0)
            }
        }.getOrElse { blob }

        fun verifyOutputApk(file: File): Pair<Boolean, String> {
            if (!file.exists() || file.length() < 64) return false to "Output APK missing."
            return runCatching {
                var hasManifest = false
                var hasDex = false
                var hasStaleSig = false
                ZipFile(file).use { zip ->
                    val e = zip.entries()
                    while (e.hasMoreElements()) {
                        val entry = e.nextElement()
                        if (entry.name == "AndroidManifest.xml" && entry.size > 0) hasManifest = true
                        if (isClassesDex(entry.name) && entry.size > 0) hasDex = true
                        if (isV1SignatureEntry(entry.name)) hasStaleSig = true
                    }
                }
                when {
                    !hasManifest -> false to "Invalid output: AndroidManifest.xml missing."
                    !hasDex -> false to "Invalid output: classes.dex missing."
                    hasStaleSig -> false to "Invalid output: stale v1 signature entries remain."
                    else -> true to "Valid unsigned APK (${formatBytes(file.length())})."
                }
            }.getOrElse { false to (it.message ?: "Output APK verification failed.") }
        }

        private class CountingOutputStream(
            private val delegate: OutputStream,
        ) : OutputStream() {
            var bytesWritten: Long = 0L
                private set

            override fun write(b: Int) {
                delegate.write(b)
                bytesWritten++
            }

            override fun write(b: ByteArray, off: Int, len: Int) {
                delegate.write(b, off, len)
                bytesWritten += len
            }

            override fun flush() {
                delegate.flush()
            }

            override fun close() {
                delegate.close()
            }
        }

        private const val PAGE_ALIGN_BYTES = 16384
        private const val DATA_ALIGN_BYTES = 4
        private const val ANDROID_ZIPALIGN_EXTRA_TAG = 0xD935.toShort()

        private fun buildAlignmentPaddingExtra(pad: Int): ByteArray {
            if (pad <= 0) return ByteArray(0)
            if (pad < 4) return ByteArray(pad)
            val extra = ByteArray(pad)
            val buf = ByteBuffer.wrap(extra).order(ByteOrder.LITTLE_ENDIAN)
            buf.putShort(ANDROID_ZIPALIGN_EXTRA_TAG)
            buf.putShort((pad - 4).toShort())
            return extra
        }

        private fun streamStoredZipEntry(
            countingOut: CountingOutputStream,
            zipOut: ZipOutputStream,
            written: HashSet<String>,
            name: String,
            size: Long,
            crc: Long,
            zipIn: ZipFile,
            entry: ZipEntry,
            copyBuf: ByteArray,
            computeSha256: Boolean,
        ): String? {
            if (!written.add(name)) return null
            val outEntry = ZipEntry(name)
            val alignment = if (name.endsWith(".so")) PAGE_ALIGN_BYTES else DATA_ALIGN_BYTES
            val nameLen = name.toByteArray(Charsets.UTF_8).size
            val unpaddedDataOffset = countingOut.bytesWritten + 30L + nameLen
            val remainder = (unpaddedDataOffset % alignment).toInt()
            var pad = if (remainder == 0) 0 else alignment - remainder
            if (pad in 1..3) {
                pad += alignment
            }
            if (pad > 0) {
                outEntry.extra = buildAlignmentPaddingExtra(pad)
            }
            outEntry.method = ZipEntry.STORED
            outEntry.size = size
            outEntry.compressedSize = size
            outEntry.crc = crc
            zipOut.putNextEntry(outEntry)
            val md = if (computeSha256) MessageDigest.getInstance("SHA-256") else null
            zipIn.getInputStream(entry).use { input ->
                var read: Int
                while (input.read(copyBuf).also { read = it } != -1) {
                    zipOut.write(copyBuf, 0, read)
                    md?.update(copyBuf, 0, read)
                }
            }
            zipOut.closeEntry()
            return md?.let { toLowerHex(it.digest()) }
        }

        private fun streamDeflatedZipEntry(
            zipOut: ZipOutputStream,
            written: HashSet<String>,
            name: String,
            zipIn: ZipFile,
            entry: ZipEntry,
            copyBuf: ByteArray,
            computeSha256: Boolean,
        ): String? {
            if (!written.add(name)) return null
            val outEntry = ZipEntry(name).apply { method = ZipEntry.DEFLATED }
            zipOut.putNextEntry(outEntry)
            val md = if (computeSha256) MessageDigest.getInstance("SHA-256") else null
            zipIn.getInputStream(entry).use { input ->
                var read: Int
                while (input.read(copyBuf).also { read = it } != -1) {
                    zipOut.write(copyBuf, 0, read)
                    md?.update(copyBuf, 0, read)
                }
            }
            zipOut.closeEntry()
            return md?.let { toLowerHex(it.digest()) }
        }

        private fun writeZipBytes(
            countingOut: CountingOutputStream,
            zipOut: ZipOutputStream,
            written: HashSet<String>,
            name: String,
            bytes: ByteArray,
            keepStored: Boolean = false,
        ): Boolean {
            if (!written.add(name)) return false
            val entry = ZipEntry(name)
            val mustStore = keepStored || name == "resources.arsc" || name.endsWith(".so")
            if (mustStore) {
                val alignment = if (name.endsWith(".so")) PAGE_ALIGN_BYTES else DATA_ALIGN_BYTES
                val nameLen = name.toByteArray(Charsets.UTF_8).size
                val unpaddedDataOffset = countingOut.bytesWritten + 30L + nameLen
                val remainder = (unpaddedDataOffset % alignment).toInt()
                var pad = if (remainder == 0) 0 else alignment - remainder
                if (pad in 1..3) {
                    pad += alignment
                }
                if (pad > 0) {
                    entry.extra = buildAlignmentPaddingExtra(pad)
                }
                entry.method = ZipEntry.STORED
                entry.size = bytes.size.toLong()
                entry.compressedSize = bytes.size.toLong()
                entry.crc = CRC32().apply { update(bytes) }.value
            } else {
                entry.method = ZipEntry.DEFLATED
            }
            zipOut.putNextEntry(entry)
            zipOut.write(bytes)
            zipOut.closeEntry()
            return true
        }

        private fun isClassesDex(name: String): Boolean {
            return name == "classes.dex" ||
                (name.startsWith("classes") && name.endsWith(".dex") && name.indexOf('/') == -1)
        }

        private fun parseDexIndex(name: String): Int {
            if (name == "classes.dex") return 1
            return name.removePrefix("classes").removeSuffix(".dex").toIntOrNull() ?: 1
        }

        private fun isV1SignatureEntry(name: String): Boolean {
            if (!name.startsWith("META-INF/")) return false
            val upper = name.uppercase()
            return upper == "META-INF/MANIFEST.MF" ||
                upper.endsWith(".SF") ||
                upper.endsWith(".RSA") ||
                upper.endsWith(".DSA") ||
                upper.endsWith(".EC")
        }

        private fun isIntegrityTrackedEntry(name: String): Boolean {
            return name == "AndroidManifest.xml" ||
                name == "resources.arsc" ||
                isClassesDex(name) ||
                (name.startsWith("lib/") && name.endsWith(".so"))
        }

        private fun isFullVerifyEntry(name: String, guardAssetName: String): Boolean {
            if (name == guardAssetName) return false
            if (name.startsWith("META-INF/")) return false
            return true
        }

        private val HEX_CHARS = "0123456789abcdef".toCharArray()

        private fun toLowerHex(bytes: ByteArray): String {
            val chars = CharArray(bytes.size * 2)
            for (i in bytes.indices) {
                val v = bytes[i].toInt() and 0xFF
                chars[i * 2] = HEX_CHARS[v ushr 4]
                chars[i * 2 + 1] = HEX_CHARS[v and 0x0F]
            }
            return String(chars)
        }

        private fun sha256Hex(bytes: ByteArray): String =
            toLowerHex(MessageDigest.getInstance("SHA-256").digest(bytes))
    }
}

fun formatBytes(bytes: Long): String {
    if (bytes < 1024) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024) return "%.1f KB".format(kb)
    return "%.2f MB".format(kb / 1024.0)
}
