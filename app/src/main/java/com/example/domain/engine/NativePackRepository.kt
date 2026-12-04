package com.example.domain.engine

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import com.example.domain.model.NativePackStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.zip.ZipFile

class NativePackRepository(private val context: Context) {

    private val packDir: File
        get() = File(context.filesDir, PACK_DIR_NAME).apply { mkdirs() }

    private val prefs
        get() = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun loadStatus(): NativePackStatus {
        return readPackStatus(packDir, prefs.getString(KEY_LAST_URL, "").orEmpty())
    }

    fun loadNativeBinaries(): Map<String, ByteArray> = loadPackBinaries(packDir)

    fun saveLastDownloadUrl(url: String) {
        prefs.edit().putString(KEY_LAST_URL, url.trim()).apply()
    }

    fun clearPack(): NativePackStatus {
        clearPackDirectory(packDir)
        return loadStatus()
    }

    suspend fun importFromUri(uri: Uri): Result<NativePackStatus> = withContext(Dispatchers.IO) {
        runCatching {
            val displayName = resolveDisplayName(uri) ?: "native_pack"
            val tempFile = File.createTempFile("dspro_native_imp_", ".tmp", context.cacheDir)
            try {
                context.contentResolver.openInputStream(uri)?.use { input ->
                    copyLimited(input, tempFile, MAX_DOWNLOAD_BYTES)
                } ?: error("Cannot read selected file.")
                installFromFile(
                    packDir = packDir,
                    sourceFile = tempFile,
                    sourceLabel = displayName,
                    expectedSha256 = null,
                    downloadUrl = prefs.getString(KEY_LAST_URL, "").orEmpty(),
                )
            } finally {
                tempFile.delete()
            }
        }
    }

    suspend fun downloadFromUrl(
        rawUrl: String,
        expectedSha256: String? = null,
        onProgress: (Int, String) -> Unit = { _, _ -> },
    ): Result<NativePackStatus> = withContext(Dispatchers.IO) {
        runCatching {
            val cleanUrl = rawUrl.trim()
            require(cleanUrl.startsWith("https://", ignoreCase = true)) {
                "Download URL must start with https://"
            }
            val parsedUrl = runCatching { URL(cleanUrl) }.getOrNull()
                ?: error("Invalid HTTPS download URL.")
            require(!parsedUrl.host.isNullOrBlank()) { "Download URL is missing a host." }

            val cleanExpectedSha = expectedSha256?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
            if (cleanExpectedSha != null) {
                require(cleanExpectedSha.matches(Regex("^[0-9a-f]{64}$"))) {
                    "Expected SHA-256 must be 64 hex characters."
                }
            }

            onProgress(5, "Connecting to HTTPS server...")
            val tempFile = File.createTempFile("dspro_native_dl_", ".tmp", context.cacheDir)
            try {
                downloadHttpsFollowRedirects(cleanUrl, tempFile, onProgress)
                onProgress(90, "Verifying ELF & JNI exports...")
                val status = installFromFile(
                    packDir = packDir,
                    sourceFile = tempFile,
                    sourceLabel = parsedUrl.host,
                    expectedSha256 = cleanExpectedSha,
                    downloadUrl = cleanUrl,
                )
                saveLastDownloadUrl(cleanUrl)
                onProgress(100, "Native C++ Engine installed.")
                status
            } finally {
                tempFile.delete()
            }
        }
    }

    private fun downloadHttpsFollowRedirects(
        startUrl: String,
        destFile: File,
        onProgress: (Int, String) -> Unit,
    ) {
        var currentUrl = startUrl
        var connection: HttpURLConnection? = null
        try {
            for (hop in 0..MAX_REDIRECTS) {
                require(currentUrl.startsWith("https://", ignoreCase = true)) {
                    "Blocked insecure HTTP redirect."
                }
                val conn = (URL(currentUrl).openConnection() as? HttpURLConnection)
                    ?: error("Unsupported URL protocol.")
                connection = conn
                conn.instanceFollowRedirects = false
                conn.connectTimeout = 15_000
                conn.readTimeout = 30_000
                conn.setRequestProperty("Accept", "application/octet-stream, application/zip, */*")
                conn.setRequestProperty("User-Agent", "DS-PRO-NativeManager/1.0")
                val code = conn.responseCode
                if (code in listOf(301, 302, 303, 307, 308)) {
                    val location = conn.getHeaderField("Location").orEmpty().trim()
                    conn.disconnect()
                    connection = null
                    require(location.isNotEmpty()) { "Redirect response missing Location header." }
                    currentUrl = URL(URL(currentUrl), location).toString()
                    continue
                }
                require(code in 200..299) { "Server returned HTTP $code." }
                val totalLen = conn.contentLengthLong
                if (totalLen > MAX_DOWNLOAD_BYTES) {
                    error("File exceeds maximum allowed 80 MB limit.")
                }
                conn.inputStream.use { rawIn ->
                    BufferedInputStream(rawIn, 64 * 1024).use { input ->
                        BufferedOutputStream(FileOutputStream(destFile), 64 * 1024).use { output ->
                            val buf = ByteArray(64 * 1024)
                            var downloaded = 0L
                            var lastPct = 5
                            while (true) {
                                val n = input.read(buf)
                                if (n <= 0) break
                                downloaded += n
                                if (downloaded > MAX_DOWNLOAD_BYTES) {
                                    error("Download exceeds maximum allowed 80 MB limit.")
                                }
                                output.write(buf, 0, n)
                                val pct = if (totalLen > 0L) {
                                    (10 + ((downloaded * 75L) / totalLen).toInt()).coerceIn(10, 85)
                                } else {
                                    (lastPct + 3).coerceAtMost(82)
                                }
                                if (pct != lastPct) {
                                    lastPct = pct
                                    onProgress(pct, "Downloading (${formatBytes(downloaded)})...")
                                }
                            }
                            output.flush()
                        }
                    }
                }
                return
            }
            error("Too many redirects while downloading native pack.")
        } finally {
            connection?.disconnect()
        }
    }

    private fun resolveDisplayName(uri: Uri): String? = runCatching {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) cursor.getString(idx) else null
                } else {
                    null
                }
            }
    }.getOrNull()

    private fun copyLimited(input: java.io.InputStream, destFile: File, maxBytes: Long) {
        BufferedInputStream(input, 64 * 1024).use { bis ->
            BufferedOutputStream(FileOutputStream(destFile), 64 * 1024).use { bos ->
                val buf = ByteArray(64 * 1024)
                var total = 0L
                while (true) {
                    val n = bis.read(buf)
                    if (n <= 0) break
                    total += n
                    if (total > maxBytes) error("File exceeds 80 MB limit.")
                    bos.write(buf, 0, n)
                }
                bos.flush()
            }
        }
    }

    data class ElfValidationResult(
        val abi: String,
        val sha256: String,
    )

    companion object {
        const val PACK_DIR_NAME = "dspro_native_pack"
        const val NATIVE_LIB_FILENAME = "libdspro_native.so"
        const val NATIVE_SO_LIBRARY_NAME = "dspro_native"
        const val NATIVE_ENGINE_MARKER = "DSPRO_NATIVE_ENGINE_V1"
        private const val META_FILE = "native_pack_meta.json"
        private const val PREFS_NAME = "dspro_native_prefs"
        private const val KEY_LAST_URL = "last_download_url"
        private const val MAX_DOWNLOAD_BYTES = 80L * 1024L * 1024L
        private const val MAX_SINGLE_SO_BYTES = 24 * 1024 * 1024
        private const val MAX_REDIRECTS = 5

        val SUPPORTED_ABIS = listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86")

        fun validateNativeElf(bytes: ByteArray, requireDsProMarker: Boolean = true): ElfValidationResult {
            require(bytes.size >= 4096) { "Native .so file is too small or corrupt." }
            require(
                bytes[0] == 0x7F.toByte() &&
                    bytes[1] == 'E'.code.toByte() &&
                    bytes[2] == 'L'.code.toByte() &&
                    bytes[3] == 'F'.code.toByte(),
            ) { "Invalid native library: ELF header missing." }

            val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
            val eType = buf.getShort(16).toInt() and 0xFFFF
            val eMachine = buf.getShort(18).toInt() and 0xFFFF
            require(eType == 3) { "Native .so must be a shared object (ET_DYN)." }

            val abi = when (eMachine) {
                183 -> "arm64-v8a"     // EM_AARCH64
                40 -> "armeabi-v7a"    // EM_ARM
                62 -> "x86_64"         // EM_X86_64
                3 -> "x86"             // EM_386
                else -> error("Unsupported ELF architecture machine ID: $eMachine")
            }

            require(DexPatcher.containsAsciiMarker(bytes, "JNI_OnLoad")) {
                "Invalid DS PRO native library: missing JNI_OnLoad export."
            }
            if (requireDsProMarker) {
                require(DexPatcher.containsAsciiMarker(bytes, NATIVE_ENGINE_MARKER)) {
                    "Incompatible native library: not compiled with DS PRO Native C++ Engine."
                }
            }

            val sha = sha256Hex(bytes)
            return ElfValidationResult(abi = abi, sha256 = sha)
        }

        fun installFromFile(
            packDir: File,
            sourceFile: File,
            sourceLabel: String,
            expectedSha256: String? = null,
            downloadUrl: String = "",
        ): NativePackStatus {
            require(sourceFile.exists() && sourceFile.length() > 64) {
                "Selected native file is empty or missing."
            }
            if (expectedSha256 != null) {
                val actualSha = sha256FileHex(sourceFile)
                require(actualSha.equals(expectedSha256, ignoreCase = true)) {
                    "SHA-256 verification failed for downloaded file."
                }
            }

            val magic = ByteArray(4)
            sourceFile.inputStream().use { inp ->
                val read = inp.read(magic)
                require(read == 4) { "Unable to read file header." }
            }

            val isElf = magic[0] == 0x7F.toByte() &&
                magic[1] == 'E'.code.toByte() &&
                magic[2] == 'L'.code.toByte() &&
                magic[3] == 'F'.code.toByte()

            val extractedByAbi = linkedMapOf<String, ByteArray>()
            var mergeWithExisting = false

            if (isElf) {
                require(sourceFile.length() <= MAX_SINGLE_SO_BYTES) { "Single .so exceeds 24 MB limit." }
                val elfBytes = sourceFile.readBytes()
                val validated = validateNativeElf(elfBytes, requireDsProMarker = true)
                extractedByAbi[validated.abi] = elfBytes
                mergeWithExisting = true
            } else {
                // Treat as ZIP / APK native pack
                ZipFile(sourceFile).use { zip ->
                    val manifestExpectedShaByAbi = readManifestAbis(zip)
                    val entries = zip.entries()
                    while (entries.hasMoreElements()) {
                        val entry = entries.nextElement()
                        if (entry.isDirectory) continue
                        val normalized = entry.name.replace('\\', '/')
                        require(!normalized.startsWith("/") && !normalized.split('/').contains("..")) {
                            "Rejected unsafe path inside archive: $normalized"
                        }
                        if (!normalized.endsWith(".so")) continue
                        val pathParts = normalized.split('/').filter { it.isNotEmpty() }
                        val abiFromPath = when {
                            pathParts.size >= 3 && pathParts[0] == "lib" && pathParts[1] in SUPPORTED_ABIS -> pathParts[1]
                            pathParts.size >= 2 && pathParts[0] in SUPPORTED_ABIS -> pathParts[0]
                            else -> null
                        } ?: continue

                        val fileName = pathParts.last()
                        val isPreferredName = fileName == NATIVE_LIB_FILENAME
                        // Inside an APK containing multiple unrelated .so libraries, only accept libdspro_native.so
                        // or an .so carrying DSPRO_NATIVE_ENGINE_V1.
                        if (!isPreferredName && extractedByAbi.containsKey(abiFromPath)) continue

                        val bytes = readZipEntryLimited(zip, entry, MAX_SINGLE_SO_BYTES)
                        val elfCheck = runCatching { validateNativeElf(bytes, requireDsProMarker = true) }
                        if (elfCheck.isFailure) {
                            if (isPreferredName) {
                                throw elfCheck.exceptionOrNull()!!
                            }
                            continue
                        }
                        val verified = elfCheck.getOrThrow()
                        require(verified.abi == abiFromPath) {
                            "ABI mismatch in archive: $normalized is compiled for ${verified.abi}."
                        }
                        manifestExpectedShaByAbi[abiFromPath]?.let { expected ->
                            require(verified.sha256.equals(expected, ignoreCase = true)) {
                                "SHA-256 mismatch for $abiFromPath inside manifest.json."
                            }
                        }
                        extractedByAbi[abiFromPath] = bytes
                    }
                }
            }

            require(extractedByAbi.isNotEmpty()) {
                "No valid DS PRO native .so library found. Build dspro-native-pack.zip from native/ or select a valid libdspro_native.so."
            }

            packDir.mkdirs()
            val finalAbis = linkedMapOf<String, ByteArray>()
            if (mergeWithExisting) {
                finalAbis.putAll(loadPackBinaries(packDir))
            } else {
                clearPackDirectory(packDir)
                packDir.mkdirs()
            }
            finalAbis.putAll(extractedByAbi)

            for ((abi, bytes) in finalAbis) {
                val abiDir = File(packDir, abi).apply { mkdirs() }
                val outSo = File(abiDir, NATIVE_LIB_FILENAME)
                outSo.writeBytes(bytes)
            }

            val now = System.currentTimeMillis()
            val metaText = buildMetaJson(
                sourceLabel = sourceLabel,
                installedAt = now,
                downloadUrl = downloadUrl,
                finalAbis = finalAbis,
            )
            File(packDir, META_FILE).writeText(metaText, Charsets.UTF_8)

            return readPackStatus(packDir, downloadUrl)
        }

        fun loadPackBinaries(packDir: File): Map<String, ByteArray> {
            if (!packDir.exists()) return emptyMap()
            val out = linkedMapOf<String, ByteArray>()
            for (abi in SUPPORTED_ABIS) {
                val soFile = File(File(packDir, abi), NATIVE_LIB_FILENAME)
                if (soFile.isFile && soFile.length() >= 4096) {
                    out[abi] = soFile.readBytes()
                }
            }
            return out
        }

        fun readPackStatus(packDir: File, lastDownloadUrl: String = ""): NativePackStatus {
            val binaries = loadPackBinaries(packDir)
            if (binaries.isEmpty()) {
                return NativePackStatus(
                    isInstalled = false,
                    lastDownloadUrl = lastDownloadUrl,
                )
            }
            val metaFile = File(packDir, META_FILE)
            var sourceLabel = "Local Pack"
            var installedAt = 0L
            var savedUrl = lastDownloadUrl
            if (metaFile.isFile) {
                runCatching {
                    val raw = metaFile.readText(Charsets.UTF_8)
                    extractJsonString(raw, "sourceLabel")?.takeIf { it.isNotBlank() }?.let {
                        sourceLabel = it
                    }
                    extractJsonLong(raw, "installedAt")?.let {
                        installedAt = it
                    }
                    if (savedUrl.isBlank()) {
                        extractJsonString(raw, "downloadUrl")?.let { savedUrl = it }
                    }
                }
            }
            val totalBytes = binaries.values.sumOf { it.size.toLong() }
            return NativePackStatus(
                isInstalled = true,
                abis = binaries.keys.toList(),
                totalBytes = totalBytes,
                sourceLabel = sourceLabel,
                installedTimestampMs = installedAt,
                lastDownloadUrl = savedUrl,
            )
        }

        fun clearPackDirectory(packDir: File) {
            if (packDir.exists()) {
                packDir.deleteRecursively()
            }
        }

        private fun escapeJson(value: String): String {
            val sb = StringBuilder(value.length + 8)
            for (ch in value) {
                when (ch) {
                    '\\' -> sb.append("\\\\")
                    '"' -> sb.append("\\\"")
                    '\n' -> sb.append("\\n")
                    '\r' -> sb.append("\\r")
                    '\t' -> sb.append("\\t")
                    else -> sb.append(ch)
                }
            }
            return sb.toString()
        }

        private fun buildMetaJson(
            sourceLabel: String,
            installedAt: Long,
            downloadUrl: String,
            finalAbis: Map<String, ByteArray>,
        ): String = buildString {
            appendLine("{")
            appendLine("""  "sourceLabel": "${escapeJson(sourceLabel)}",""")
            appendLine("""  "installedAt": $installedAt,""")
            appendLine("""  "downloadUrl": "${escapeJson(downloadUrl)}",""")
            appendLine("""  "abis": {""")
            val entries = finalAbis.entries.toList()
            entries.forEachIndexed { idx, (abi, bytes) ->
                val comma = if (idx < entries.lastIndex) "," else ""
                appendLine("""    "${escapeJson(abi)}": { "size": ${bytes.size}, "sha256": "${sha256Hex(bytes)}" }$comma""")
            }
            appendLine("  }")
            append("}")
        }

        private fun extractJsonString(json: String, key: String): String? {
            val regex = Regex(""""${Regex.escape(key)}"\s*:\s*"((?:\\.|[^"\\])*)"""")
            val raw = regex.find(json)?.groupValues?.getOrNull(1) ?: return null
            return raw
                .replace("\\\"", "\"")
                .replace("\\\\", "\\")
                .replace("\\n", "\n")
                .replace("\\r", "\r")
                .replace("\\t", "\t")
        }

        private fun extractJsonLong(json: String, key: String): Long? {
            val regex = Regex(""""${Regex.escape(key)}"\s*:\s*(\d+)""")
            return regex.find(json)?.groupValues?.getOrNull(1)?.toLongOrNull()
        }

        private fun readManifestAbis(zip: ZipFile): Map<String, String> {
            val entry = zip.getEntry("manifest.json") ?: return emptyMap()
            return runCatching {
                val bytes = readZipEntryLimited(zip, entry, 512 * 1024)
                val raw = String(bytes, Charsets.UTF_8)
                val out = linkedMapOf<String, String>()
                for (abi in SUPPORTED_ABIS) {
                    val blockRegex = Regex(
                        """"${Regex.escape(abi)}"\s*:\s*\{[^}]*"sha256"\s*:\s*"([0-9a-fA-F]{64})"""",
                        setOf(RegexOption.DOT_MATCHES_ALL),
                    )
                    val sha = blockRegex.find(raw)?.groupValues?.getOrNull(1)
                    if (sha != null) {
                        out[abi] = sha.lowercase()
                    }
                }
                out
            }.getOrDefault(emptyMap())
        }

        private fun readZipEntryLimited(zip: ZipFile, entry: java.util.zip.ZipEntry, maxBytes: Int): ByteArray {
            zip.getInputStream(entry).use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(16 * 1024)
                var total = 0
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    total += n
                    require(total <= maxBytes) { "Archive entry ${entry.name} exceeds allowed size." }
                    out.write(buf, 0, n)
                }
                return out.toByteArray()
            }
        }

        private fun sha256Hex(bytes: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
            return digest.joinToString("") { "%02x".format(it) }
        }

        private fun sha256FileHex(file: File): String {
            val md = MessageDigest.getInstance("SHA-256")
            file.inputStream().use { inp ->
                val buf = ByteArray(32 * 1024)
                while (true) {
                    val n = inp.read(buf)
                    if (n <= 0) break
                    md.update(buf, 0, n)
                }
            }
            return md.digest().joinToString("") { "%02x".format(it) }
        }
    }
}
