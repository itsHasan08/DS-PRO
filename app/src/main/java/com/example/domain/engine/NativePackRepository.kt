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
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.zip.ZipFile
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class NativePackRepository(private val context: Context) {

    private val packDir: File
        get() = File(context.filesDir, PACK_DIR_NAME).apply { mkdirs() }

    fun loadStatus(): NativePackStatus {
        return readPackStatus(packDir)
    }

    fun loadNativeBinaries(): Map<String, ByteArray> = loadPackBinaries(packDir)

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
                    copyLimited(input, tempFile, MAX_IMPORT_BYTES)
                } ?: error("Cannot read selected file.")
                installFromFile(
                    packDir = packDir,
                    sourceFile = tempFile,
                    sourceLabel = displayName,
                    expectedSha256 = null,
                )
            } finally {
                tempFile.delete()
            }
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

    data class ManifestAbiEntry(
        val file: String,
        val size: Long,
        val sha256: String,
    )

    companion object {
        const val PACK_DIR_NAME = "dspro_native_pack"
        const val NATIVE_LIB_FILENAME = "libdspro.so"
        const val NATIVE_SO_LIBRARY_NAME = "dspro"
        const val NATIVE_ENGINE_MARKER = "DSPRO_NATIVE_ENGINE_V1"
        private const val META_FILE = "native_pack_meta.json"
        private const val MAX_IMPORT_BYTES = 80L * 1024L * 1024L
        private const val MAX_SINGLE_SO_BYTES = 24 * 1024 * 1024

        val SUPPORTED_ABIS = listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86")

        // XOR(0xA7)-masked HMAC-SHA256 pack signing key shared with build-native-pack.yml
        private val MASKED_PACK_HMAC_KEY = byteArrayOf(
            (0x7B xor 0xA7).toByte(), (0x4F xor 0xA7).toByte(), (0x92 xor 0xA7).toByte(), (0xC1 xor 0xA7).toByte(),
            (0x38 xor 0xA7).toByte(), (0xE6 xor 0xA7).toByte(), (0x10 xor 0xA7).toByte(), (0x5D xor 0xA7).toByte(),
            (0x94 xor 0xA7).toByte(), (0xA3 xor 0xA7).toByte(), (0x6F xor 0xA7).toByte(), (0x28 xor 0xA7).toByte(),
            (0xC7 xor 0xA7).toByte(), (0x01 xor 0xA7).toByte(), (0x85 xor 0xA7).toByte(), (0xDE xor 0xA7).toByte(),
            (0x42 xor 0xA7).toByte(), (0xB9 xor 0xA7).toByte(), (0x73 xor 0xA7).toByte(), (0x1A xor 0xA7).toByte(),
            (0xE0 xor 0xA7).toByte(), (0x56 xor 0xA7).toByte(), (0xCF xor 0xA7).toByte(), (0x89 xor 0xA7).toByte(),
            (0x21 xor 0xA7).toByte(), (0xD4 xor 0xA7).toByte(), (0x6A xor 0xA7).toByte(), (0x3B xor 0xA7).toByte(),
            (0x08 xor 0xA7).toByte(), (0xF5 xor 0xA7).toByte(), (0x9E xor 0xA7).toByte(), (0xC2 xor 0xA7).toByte(),
        )

        fun computeManifestSignatureHex(abis: Map<String, ManifestAbiEntry>): String {
            val canonical = buildString {
                append("engine=")
                append(NATIVE_ENGINE_MARKER)
                for (abi in abis.keys.sorted()) {
                    val item = abis[abi] ?: continue
                    append('\n')
                    append(abi)
                    append('|')
                    append(item.file)
                    append('|')
                    append(item.size)
                    append('|')
                    append(item.sha256.lowercase())
                }
            }
            val key = ByteArray(MASKED_PACK_HMAC_KEY.size) { i ->
                (MASKED_PACK_HMAC_KEY[i].toInt() xor 0xA7).toByte()
            }
            return try {
                val mac = Mac.getInstance("HmacSHA256")
                mac.init(SecretKeySpec(key, "HmacSHA256"))
                mac.doFinal(canonical.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
            } finally {
                key.fill(0)
            }
        }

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
                // Treat as signed C+ZIP native pack (reject tampered, unsigned, or modified archives)
                ZipFile(sourceFile).use { zip ->
                    val manifestEntries = readAndVerifySignedManifest(zip)
                    val entries = zip.entries()
                    while (entries.hasMoreElements()) {
                        val entry = entries.nextElement()
                        if (entry.isDirectory) continue
                        val normalized = entry.name.replace('\\', '/')
                        require(!normalized.startsWith("/") && !normalized.split('/').contains("..")) {
                            "Rejected unsafe path inside archive: $normalized"
                        }
                        if (normalized == "manifest.json") continue
                        require(normalized.endsWith(".so")) {
                            "Modified C+ZIP pack: unexpected entry $normalized."
                        }
                        val pathParts = normalized.split('/').filter { it.isNotEmpty() }
                        val abiFromPath = if (
                            pathParts.size == 3 &&
                            pathParts[0] == "lib" &&
                            pathParts[1] in SUPPORTED_ABIS &&
                            pathParts[2] == NATIVE_LIB_FILENAME
                        ) {
                            pathParts[1]
                        } else {
                            error("Modified C+ZIP pack: invalid library path $normalized.")
                        }
                        val manifestItem = manifestEntries[abiFromPath]
                            ?: error("Modified C+ZIP pack: unsigned ABI $abiFromPath.")
                        require(manifestItem.file == normalized) {
                            "Modified C+ZIP pack: path mismatch for $abiFromPath."
                        }

                        val bytes = readZipEntryLimited(zip, entry, MAX_SINGLE_SO_BYTES)
                        require(bytes.size.toLong() == manifestItem.size) {
                            "Modified C+ZIP pack: size mismatch for $abiFromPath."
                        }
                        val verified = validateNativeElf(bytes, requireDsProMarker = true)
                        require(verified.abi == abiFromPath) {
                            "ABI mismatch in archive: $normalized is compiled for ${verified.abi}."
                        }
                        require(verified.sha256.equals(manifestItem.sha256, ignoreCase = true)) {
                            "Modified C+ZIP pack: SHA-256 mismatch for $abiFromPath."
                        }
                        extractedByAbi[abiFromPath] = bytes
                    }
                    require(extractedByAbi.keys == manifestEntries.keys) {
                        "Modified C+ZIP pack: missing signed native binary entry."
                    }
                }
            }

            require(extractedByAbi.isNotEmpty()) {
                "No valid DS PRO native .so library found. Build dspro-native-pack.zip from native/ or select a valid libdspro.so."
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
                finalAbis = finalAbis,
            )
            File(packDir, META_FILE).writeText(metaText, Charsets.UTF_8)

            return readPackStatus(packDir)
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

        fun readPackStatus(packDir: File): NativePackStatus {
            val binaries = loadPackBinaries(packDir)
            if (binaries.isEmpty()) {
                return NativePackStatus(isInstalled = false)
            }
            val metaFile = File(packDir, META_FILE)
            var sourceLabel = "Local Pack"
            var installedAt = 0L
            if (metaFile.isFile) {
                runCatching {
                    val raw = metaFile.readText(Charsets.UTF_8)
                    extractJsonString(raw, "sourceLabel")?.takeIf { it.isNotBlank() }?.let {
                        sourceLabel = it
                    }
                    extractJsonLong(raw, "installedAt")?.let {
                        installedAt = it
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
            finalAbis: Map<String, ByteArray>,
        ): String = buildString {
            appendLine("{")
            appendLine("""  "sourceLabel": "${escapeJson(sourceLabel)}",""")
            appendLine("""  "installedAt": $installedAt,""")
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

        private fun readAndVerifySignedManifest(zip: ZipFile): Map<String, ManifestAbiEntry> {
            val entry = zip.getEntry("manifest.json")
                ?: error("Invalid C+ZIP pack: missing manifest.json signature.")
            val bytes = readZipEntryLimited(zip, entry, 512 * 1024)
            val raw = String(bytes, Charsets.UTF_8)

            val engine = extractJsonString(raw, "engine")
            require(engine == NATIVE_ENGINE_MARKER) {
                "Invalid C+ZIP pack: unsupported engine manifest."
            }
            val sig = extractJsonString(raw, "sig")?.lowercase()
                ?: error("Modified C+ZIP pack: missing manifest signature.")
            require(sig.length == 64 && sig.all { it in '0'..'9' || it in 'a'..'f' }) {
                "Modified C+ZIP pack: malformed manifest signature."
            }

            val out = linkedMapOf<String, ManifestAbiEntry>()
            for (abi in SUPPORTED_ABIS) {
                val blockRegex = Regex(
                    """"${Regex.escape(abi)}"\s*:\s*\{([^}]*)\}""",
                    setOf(RegexOption.DOT_MATCHES_ALL),
                )
                val body = blockRegex.find(raw)?.groupValues?.getOrNull(1) ?: continue
                val file = extractJsonString(body, "file")
                    ?: error("Modified C+ZIP pack: missing file field for $abi.")
                val size = extractJsonLong(body, "size")
                    ?: error("Modified C+ZIP pack: missing size field for $abi.")
                val sha = extractJsonString(body, "sha256")?.lowercase()
                    ?: error("Modified C+ZIP pack: missing sha256 field for $abi.")
                require(sha.length == 64 && sha.all { it in '0'..'9' || it in 'a'..'f' }) {
                    "Modified C+ZIP pack: invalid sha256 for $abi."
                }
                out[abi] = ManifestAbiEntry(file = file, size = size, sha256 = sha)
            }
            require(out.isNotEmpty()) {
                "Invalid C+ZIP pack: no ABI entries found in manifest.json."
            }

            val expectedSig = computeManifestSignatureHex(out)
            val matches = MessageDigest.isEqual(
                sig.toByteArray(Charsets.US_ASCII),
                expectedSig.toByteArray(Charsets.US_ASCII),
            )
            require(matches) {
                "Modified C+ZIP pack: manifest signature verification failed."
            }
            return out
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
