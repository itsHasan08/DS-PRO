package com.example

import com.example.domain.engine.ApkFileStorageService
import com.example.domain.engine.ApkProtectionProcessor
import com.example.domain.engine.ArscSecretShield
import com.example.domain.engine.AxmlManifestPatcher
import com.example.domain.engine.AxmlPatchOptions
import com.example.domain.engine.DexPatcher
import com.example.domain.engine.formatBytes
import com.example.domain.model.ApkAnalysisResult
import com.example.domain.model.ProtectionConfig
import com.example.domain.model.ProtectionSection
import com.example.ui.viewmodel.DsProUiState
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.security.MessageDigest
import java.util.zip.Adler32
import java.util.zip.CRC32
import java.util.zip.Inflater
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class ExampleUnitTest {

    private fun sampleApk(path: String = "/tmp/demo.apk") = ApkAnalysisResult(
        fileName = "demo.apk",
        cachedApkPath = path,
        packageName = "com.demo.app",
        appName = "Demo",
        versionName = "1.0",
        versionCode = 1L,
        minSdk = 26,
        targetSdk = 35,
        fileSizeBytes = 1024L,
        totalEntries = 11,
        dexCount = 1,
        logCallMatches = 3,
        signingCertSha256 = "AB:CD:EF",
        isSigned = true,
    )

    private fun buildSyntheticDex(withDebugInfo: Boolean = true, descriptor: String? = null): ByteArray {
        val totalSize = 256
        val bytes = ByteArray(totalSize)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

        System.arraycopy("dex\n035\u0000".toByteArray(Charsets.US_ASCII), 0, bytes, 0, 8)
        buf.putInt(32, totalSize)
        buf.putInt(36, 112)
        buf.putInt(40, 0x12345678)

        val classDefsOff = 112
        buf.putInt(96, 1)
        buf.putInt(100, classDefsOff)

        buf.putInt(classDefsOff + 16, if (withDebugInfo) 7 else -1)
        val classDataOff = 144
        buf.putInt(classDefsOff + 24, classDataOff)

        val codeOff = 160
        bytes[144] = 0
        bytes[145] = 0
        bytes[146] = 1
        bytes[147] = 0
        bytes[148] = 1
        bytes[149] = 1
        bytes[150] = (0x80 or (codeOff and 0x7F)).toByte()
        bytes[151] = (codeOff shr 7).toByte()

        buf.putInt(codeOff + 8, if (withDebugInfo) 200 else 0)

        if (descriptor != null) {
            val descBytes = descriptor.toByteArray(Charsets.UTF_8)
            System.arraycopy(descBytes, 0, bytes, 200, minOf(descBytes.size, totalSize - 200))
        }

        DexPatcher.recomputeDexChecksums(bytes)
        return bytes
    }

    private fun buildSyntheticDexWithStrings(
        typeDescriptor: String = "Lcom/demo/KeepType;",
        secretLiteral: String = "https://api.secret.dspro.test/v2",
    ): ByteArray {
        val totalSize = 512
        val bytes = ByteArray(totalSize)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

        System.arraycopy("dex\n035\u0000".toByteArray(Charsets.US_ASCII), 0, bytes, 0, 8)
        buf.putInt(32, totalSize)
        buf.putInt(36, 112)
        buf.putInt(40, 0x12345678)

        // string_ids (2 strings) at 112..120
        val stringIdsOff = 112
        buf.putInt(56, 2)
        buf.putInt(60, stringIdsOff)

        // type_ids (1 type referencing string idx 0) at 120..124
        val typeIdsOff = 120
        buf.putInt(64, 1)
        buf.putInt(68, typeIdsOff)
        buf.putInt(typeIdsOff, 0)

        // Place string_data_items at 220 and 300
        val str0Off = 220
        val str1Off = 300
        buf.putInt(stringIdsOff, str0Off)
        buf.putInt(stringIdsOff + 4, str1Off)

        fun writeStringItem(off: Int, value: String) {
            val raw = value.toByteArray(Charsets.US_ASCII)
            var pos = off
            var len = raw.size
            while (len >= 0x80) {
                bytes[pos++] = ((len and 0x7F) or 0x80).toByte()
                len = len ushr 7
            }
            bytes[pos++] = len.toByte()
            System.arraycopy(raw, 0, bytes, pos, raw.size)
            bytes[pos + raw.size] = 0
        }

        writeStringItem(str0Off, typeDescriptor)
        writeStringItem(str1Off, secretLiteral)

        DexPatcher.recomputeDexChecksums(bytes)
        return bytes
    }

    private fun buildSyntheticDexWithControlFlow(): ByteArray {
        val totalSize = 512
        val bytes = ByteArray(totalSize)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

        System.arraycopy("dex\n035\u0000".toByteArray(Charsets.US_ASCII), 0, bytes, 0, 8)
        buf.putInt(32, totalSize)
        buf.putInt(36, 112)
        buf.putInt(40, 0x12345678)

        val classDefsOff = 112
        buf.putInt(96, 1)
        buf.putInt(100, classDefsOff)
        buf.putInt(classDefsOff + 16, -1)
        val classDataOff = 144
        buf.putInt(classDefsOff + 24, classDataOff)

        val codeOff = 160
        bytes[144] = 0
        bytes[145] = 0
        bytes[146] = 1
        bytes[147] = 0
        bytes[148] = 1
        bytes[149] = 1
        bytes[150] = (0x80 or (codeOff and 0x7F)).toByte()
        bytes[151] = (codeOff shr 7).toByte()

        // Instructions (14 units):
        // pc=0: nop (0x0000) -> becomes goto +1 (0x0128)
        // pc=1..2: if-eqz v0, +3 (target pc=4) -> target pc=4 is goto +2 -> threads to pc=6!
        // pc=3: return-void (0x000e)
        // pc=4: goto +2 (0x0228) -> hops to pc=6
        // pc=5: return-void (0x000e)
        // pc=6: return-void (0x000e)
        // pc=7..12: packed-switch-payload (0x0100, size=1, firstKey=0, target=0) - MUST stay untouched!
        val insns = shortArrayOf(
            0x0000.toShort(), // 0: nop
            0x0038.toShort(), // 1: if-eqz v0
            0x0003.toShort(), // 2: +3 -> pc=4
            0x000e.toShort(), // 3: return-void
            0x0228.toShort(), // 4: goto +2 -> pc=6
            0x000e.toShort(), // 5: return-void
            0x000e.toShort(), // 6: return-void
            0x0100.toShort(), // 7: packed-switch-payload ident
            0x0001.toShort(), // 8: size = 1
            0x0000.toShort(), // 9: first_key low (also 0x0000 inside payload)
            0x0000.toShort(), // 10: first_key high
            0x0000.toShort(), // 11: target[0] low
            0x0000.toShort(), // 12: target[0] high
        )
        buf.putInt(codeOff + 12, insns.size)
        for (i in insns.indices) {
            buf.putShort(codeOff + 16 + i * 2, insns[i])
        }

        DexPatcher.recomputeDexChecksums(bytes)
        return bytes
    }

    private fun inflatePlain(compressed: ByteArray): ByteArray {
        val inflater = Inflater()
        return try {
            inflater.setInput(compressed)
            val out = ByteArrayOutputStream()
            val buf = ByteArray(8192)
            while (!inflater.finished()) {
                val n = inflater.inflate(buf)
                if (n <= 0) break
                out.write(buf, 0, n)
            }
            out.toByteArray()
        } finally {
            inflater.end()
        }
    }

    private data class ExtractedPolySeeds(
        val coreSeed: ByteArray,
        val guardSeed: ByteArray,
        val resSeed: ByteArray,
        val mixSeed: ByteArray,
    )

    private fun resolveRealTemplateDex(fileName: String): ByteArray? {
        val candidates = listOf(
            File("build/generated/dspro_guard_assets/debug/$fileName"),
            File("app/build/generated/dspro_guard_assets/debug/$fileName"),
        )
        return candidates.firstOrNull { it.exists() }?.readBytes()
    }

    private fun readSlotOrNull(protectedDex: ByteArray?, templateDex: ByteArray?, sentinel: ByteArray): ByteArray? {
        if (protectedDex == null || templateDex == null) return null
        val offset = ApkProtectionProcessor.findPolymorphicSlotOffset(templateDex, sentinel)
        if (offset < 0 || offset + 32 > protectedDex.size) return null
        return protectedDex.copyOfRange(offset, offset + 32)
    }

    private fun extractPolymorphicSeeds(
        zip: ZipFile,
        templateCoreDex: ByteArray? = null,
        templateGuardDex: ByteArray? = null,
    ): ExtractedPolySeeds {
        val dexEntries = zip.entries().asSequence()
            .filter { it.name.matches(Regex("""classes\d*\.dex""")) }
            .associate { it.name to zip.getInputStream(it).use { s -> s.readBytes() } }

        val protectedGuardDex = dexEntries.values.firstOrNull {
            DexPatcher.findStatic32ByteArrayByMethodName(it, "_g0a").isNotEmpty() ||
                (it.size <= 4096 && DexPatcher.containsAsciiMarker(it, "Lcom/dspro/guard/DsProGuardProvider;"))
        }
        val protectedCoreDex = dexEntries.values.firstOrNull {
            DexPatcher.findStatic32ByteArrayByMethodName(it, "_k0a").isNotEmpty() ||
                (it.size <= 4096 && DexPatcher.containsAsciiMarker(it, "Lcom/dspro/core/DsProApplication;")) ||
                (it !== protectedGuardDex &&
                    zip.getEntry(ApkProtectionProcessor.CORE_CONTAINER_ASSET) != null &&
                    ApkProtectionProcessor.findPolymorphicSlotOffset(it, ApkProtectionProcessor.CORE_A_SENTINEL) >= 0)
        }

        val effTemplateCore = templateCoreDex ?: if (protectedCoreDex != null && protectedCoreDex.size > 4096) {
            resolveRealTemplateDex("ds_pro_core.dex")
        } else {
            null
        }
        val effTemplateGuard = templateGuardDex ?: if (protectedGuardDex != null && protectedGuardDex.size > 4096) {
            resolveRealTemplateDex("ds_pro_guard.dex")
        } else {
            null
        }

        val coreA = readSlotOrNull(protectedCoreDex, effTemplateCore, ApkProtectionProcessor.CORE_A_SENTINEL)
        val coreB = readSlotOrNull(protectedCoreDex, effTemplateCore, ApkProtectionProcessor.CORE_B_SENTINEL)
        val coreSeed = if (coreA != null && coreB != null) {
            ApkProtectionProcessor.combineShards(coreA, coreB, 0x11)
        } else {
            ApkProtectionProcessor.CORE_KEY_SENTINEL.copyOf()
        }

        val guardA = readSlotOrNull(protectedGuardDex, effTemplateGuard, ApkProtectionProcessor.GUARD_A_SENTINEL)
        val guardB = readSlotOrNull(protectedGuardDex, effTemplateGuard, ApkProtectionProcessor.GUARD_B_SENTINEL)
        val guardSeed = if (guardA != null && guardB != null) {
            ApkProtectionProcessor.combineShards(guardA, guardB, 0x22)
        } else {
            ApkProtectionProcessor.GUARD_KEY_SENTINEL.copyOf()
        }

        val coreResA = readSlotOrNull(protectedCoreDex, effTemplateCore, ApkProtectionProcessor.RES_A_SENTINEL)
        val coreResB = readSlotOrNull(protectedCoreDex, effTemplateCore, ApkProtectionProcessor.RES_B_SENTINEL)
        val coreResSeed = if (coreResA != null && coreResB != null) {
            ApkProtectionProcessor.combineShards(coreResA, coreResB, 0x33)
        } else {
            null
        }
        val guardResA = readSlotOrNull(protectedGuardDex, effTemplateGuard, ApkProtectionProcessor.RES_A_SENTINEL)
        val guardResB = readSlotOrNull(protectedGuardDex, effTemplateGuard, ApkProtectionProcessor.RES_B_SENTINEL)
        val guardResSeed = if (guardResA != null && guardResB != null) {
            ApkProtectionProcessor.combineShards(guardResA, guardResB, 0x33)
        } else {
            null
        }
        if (coreResSeed != null && guardResSeed != null) {
            assertArrayEquals("RES key slot mismatch between core and guard dex", coreResSeed, guardResSeed)
        }
        val resSeed = coreResSeed ?: guardResSeed ?: ApkProtectionProcessor.RES_KEY_SENTINEL.copyOf()

        val coreMixA = readSlotOrNull(protectedCoreDex, effTemplateCore, ApkProtectionProcessor.MIX_A_SENTINEL)
        val coreMixB = readSlotOrNull(protectedCoreDex, effTemplateCore, ApkProtectionProcessor.MIX_B_SENTINEL)
        val coreMixSeed = if (coreMixA != null && coreMixB != null) {
            ApkProtectionProcessor.combineShards(coreMixA, coreMixB, 0x44)
        } else {
            null
        }
        val guardMixA = readSlotOrNull(protectedGuardDex, effTemplateGuard, ApkProtectionProcessor.MIX_A_SENTINEL)
        val guardMixB = readSlotOrNull(protectedGuardDex, effTemplateGuard, ApkProtectionProcessor.MIX_B_SENTINEL)
        val guardMixSeed = if (guardMixA != null && guardMixB != null) {
            ApkProtectionProcessor.combineShards(guardMixA, guardMixB, 0x44)
        } else {
            null
        }
        if (coreMixSeed != null && guardMixSeed != null) {
            assertArrayEquals("MIX key slot mismatch between core and guard dex", coreMixSeed, guardMixSeed)
        }
        val mixSeed = coreMixSeed ?: guardMixSeed ?: ApkProtectionProcessor.MIX_KEY_SENTINEL.copyOf()

        return ExtractedPolySeeds(
            coreSeed = coreSeed,
            guardSeed = guardSeed,
            resSeed = resSeed,
            mixSeed = mixSeed,
        )
    }

    private fun decryptCorePayloads(
        zip: ZipFile,
        packageName: String,
        templateCoreDex: ByteArray? = null,
        templateGuardDex: ByteArray? = null,
    ): Pair<List<String>, List<ByteArray>> {
        val containerName = ApkProtectionProcessor.coreContainerAssetPath(packageName)
        val entry = zip.getEntry(containerName)
            ?: throw AssertionError("Missing encrypted DS PRO container $containerName")
        val seeds = extractPolymorphicSeeds(zip, templateCoreDex, templateGuardDex)
        val coreDexBytes = zip.getInputStream(zip.getEntry("classes.dex")).use { it.readBytes() }
        val manifestBytes = zip.getInputStream(zip.getEntry("AndroidManifest.xml")).use { it.readBytes() }
        val sha256 = MessageDigest.getInstance("SHA-256")
        val manifestSha256 = sha256.digest(manifestBytes)
        sha256.reset()
        val coreDexSha256 = sha256.digest(coreDexBytes)
        val guardEntry = zip.getEntry(ApkProtectionProcessor.guardConfigAssetPath(packageName))
        val guardDexSha256 = if (guardEntry != null) {
            val gBytes = zip.getInputStream(zip.getEntry("classes2.dex")).use { it.readBytes() }
            sha256.reset()
            sha256.digest(gBytes)
        } else {
            ByteArray(32)
        }

        zip.getInputStream(entry).use { rawIn ->
            DataInputStream(rawIn).use { dis ->
                val maskedSalt = ByteArray(16).also { dis.readFully(it) }
                val maskedPepper = ByteArray(32).also { dis.readFully(it) }
                val maskedMetaIv = ByteArray(12).also { dis.readFully(it) }
                val metaLen = dis.readInt()
                val metaCipher = ByteArray(metaLen).also { dis.readFully(it) }

                val pkgBytes = packageName.toByteArray(Charsets.UTF_8)
                sha256.reset()
                sha256.update(seeds.mixSeed)
                sha256.update(":CM:".toByteArray(Charsets.UTF_8))
                sha256.update(pkgBytes)
                sha256.update(coreDexSha256, 0, 16)
                sha256.update(manifestSha256, 0, 16)
                val headerMask = sha256.digest()
                val salt = ByteArray(16) { k -> (maskedSalt[k].toInt() xor headerMask[k].toInt()).toByte() }
                val metaIv = ByteArray(12) { k -> (maskedMetaIv[k].toInt() xor headerMask[16 + k].toInt()).toByte() }

                sha256.reset()
                sha256.update(seeds.coreSeed)
                sha256.update(pkgBytes)
                sha256.update(seeds.mixSeed)
                sha256.update(salt)
                sha256.update(coreDexSha256)
                sha256.update(guardDexSha256)
                sha256.update(manifestSha256)
                sha256.update(":V7M:".toByteArray(Charsets.UTF_8))
                val bindingMask = sha256.digest()
                val pepper = ByteArray(32) { i ->
                    (maskedPepper[i].toInt() xor bindingMask[i].toInt()).toByte()
                }

                sha256.reset()
                sha256.update(pepper)
                sha256.update(seeds.coreSeed)
                sha256.update(seeds.mixSeed)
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
                    sha256.update(seeds.mixSeed)
                    sha256.update((round and 0xFF).toByte())
                    sha256.update(((round ushr 8) and 0xFF).toByte())
                    metaKey = sha256.digest()
                }

                val metaCipherObj = Cipher.getInstance("AES/GCM/NoPadding")
                metaCipherObj.init(Cipher.DECRYPT_MODE, SecretKeySpec(metaKey, "AES"), GCMParameterSpec(128, metaIv))
                val metaBytes = metaCipherObj.doFinal(metaCipher)
                DexPatcher.polyStreamXor(metaBytes, metaKey, seeds.mixSeed, metaIv, 0x63)
                val metaPlain = String(metaBytes, Charsets.UTF_8)

                val lines = metaPlain.split("\n")
                val dexCount = lines[0].trim().toInt()
                val aesKeyHex = lines[3].trim()
                val aesKey = ByteArray(aesKeyHex.length / 2) { i ->
                    ((Character.digit(aesKeyHex[i * 2], 16) shl 4) +
                        Character.digit(aesKeyHex[i * 2 + 1], 16)).toByte()
                }
                val isCompressed = lines.size >= 6 && lines[5].trim() == "Z1"
                val expectedDigests = if (lines.size >= 9 && lines[8].trim().isNotEmpty()) {
                    lines[8].trim().split(",")
                } else {
                    emptyList()
                }

                val dexList = (0 until dexCount).map { idx ->
                    val maskedIv = ByteArray(12).also { dis.readFully(it) }
                    val patchLen = dis.readInt()
                    val patchCipher = if (patchLen > 0) ByteArray(patchLen).also { dis.readFully(it) } else null
                    val cLen = dis.readInt()
                    val enc = ByteArray(cLen).also { dis.readFully(it) }

                    sha256.reset()
                    sha256.update(aesKey)
                    sha256.update(seeds.mixSeed)
                    sha256.update((idx and 0xFF).toByte())
                    sha256.update(((idx ushr 8) and 0xFF).toByte())
                    val ivMask = sha256.digest()
                    val iv = ByteArray(12) { k -> (maskedIv[k].toInt() xor ivMask[k].toInt()).toByte() }

                    val ivHex = iv.joinToString("") { "%02x".format(it) }
                    sha256.reset()
                    sha256.update(aesKey)
                    sha256.update(seeds.coreSeed)
                    sha256.update(":DEX:$idx:$ivHex".toByteArray(Charsets.UTF_8))
                    sha256.update(seeds.mixSeed)
                    sha256.update(coreDexSha256)
                    sha256.update(manifestSha256)
                    val entryKey = sha256.digest()
                    val entryKeySpec = SecretKeySpec(entryKey, "AES")

                    val patchPlain = patchCipher?.let { pc ->
                        val patchIv = iv.copyOf().apply { this[0] = (this[0].toInt() xor 0x5A).toByte() }
                        val compressedPatch = Cipher.getInstance("AES/GCM/NoPadding").run {
                            init(Cipher.DECRYPT_MODE, entryKeySpec, GCMParameterSpec(128, patchIv))
                            doFinal(pc)
                        }
                        inflatePlain(compressedPatch)
                    }

                    val plain = Cipher.getInstance("AES/GCM/NoPadding").run {
                        init(Cipher.DECRYPT_MODE, entryKeySpec, GCMParameterSpec(128, iv))
                        doFinal(enc)
                    }
                    DexPatcher.polyStreamXor(plain, entryKey, seeds.mixSeed, iv, (0x74 + idx) and 0xFF)
                    val restoredDex = if (!isCompressed) plain else inflatePlain(plain)

                    if (patchPlain != null) {
                        sha256.reset()
                        sha256.update(entryKey)
                        sha256.update(seeds.mixSeed)
                        sha256.update(":STR:$idx".toByteArray(Charsets.UTF_8))
                        val strKey = sha256.digest()
                        DataInputStream(ByteArrayInputStream(patchPlain)).use { pdis ->
                            val count = pdis.readInt()
                            for (p in 0 until count) {
                                val off = pdis.readInt()
                                val len = pdis.readUnsignedShort()
                                DexPatcher.applyAsciiStreamXor(restoredDex, off, len, strKey, sha256)
                            }
                        }
                    }

                    if (idx < expectedDigests.size && expectedDigests[idx].isNotBlank()) {
                        sha256.reset()
                        val actualHex = sha256.digest(restoredDex).joinToString("") { "%02x".format(it) }
                        assertEquals(expectedDigests[idx].trim(), actualHex)
                    }

                    restoredDex
                }
                return lines to dexList
            }
        }
    }

    private fun decryptGuardPolicy(
        zip: ZipFile,
        packageName: String,
        templateCoreDex: ByteArray? = null,
        templateGuardDex: ByteArray? = null,
    ): List<String> {
        val guardName = ApkProtectionProcessor.guardConfigAssetPath(packageName)
        val entry = zip.getEntry(guardName)
            ?: throw AssertionError("Missing encrypted Guard policy $guardName")
        val blob = zip.getInputStream(entry).use { it.readBytes() }
        assertTrue(blob.size > 28)
        val manifestBytes = zip.getInputStream(zip.getEntry("AndroidManifest.xml")).use { it.readBytes() }
        val seeds = extractPolymorphicSeeds(zip, templateCoreDex, templateGuardDex)
        val pkgBytes = packageName.toByteArray(Charsets.UTF_8)
        val md = MessageDigest.getInstance("SHA-256")
        val manifestSha256 = md.digest(manifestBytes)
        md.reset()
        md.update(seeds.mixSeed)
        md.update(":GM:".toByteArray(Charsets.UTF_8))
        md.update(pkgBytes)
        md.update(manifestSha256, 0, 16)
        val headerMask = md.digest()

        val salt = ByteArray(16) { i -> (blob[i].toInt() xor headerMask[i].toInt()).toByte() }
        val iv = ByteArray(12) { i -> (blob[16 + i].toInt() xor headerMask[16 + i].toInt()).toByte() }

        md.reset()
        md.update(seeds.guardSeed)
        md.update(pkgBytes)
        md.update(seeds.mixSeed)
        md.update(salt)
        md.update(manifestSha256)
        md.update(":DSPRO_GCFG_V7:".toByteArray(Charsets.UTF_8))
        val key = md.digest()

        val plainBytes = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
            doFinal(blob, 28, blob.size - 28)
        }
        DexPatcher.polyStreamXor(plainBytes, key, seeds.mixSeed, iv, 0x52)
        return String(plainBytes, Charsets.UTF_8).trimEnd('\n').split("\n")
    }

    private fun decryptResourceVaultBytes(
        zip: ZipFile,
        packageName: String,
        templateCoreDex: ByteArray? = null,
        templateGuardDex: ByteArray? = null,
    ): ByteArray {
        val vaultPath = ApkProtectionProcessor.resourceVaultAssetPath(packageName)
        val entry = zip.getEntry(vaultPath)
            ?: throw AssertionError("Missing encrypted Resource Vault $vaultPath")
        val blob = zip.getInputStream(entry).use { it.readBytes() }
        assertTrue(blob.size > 28)
        val manifestBytes = zip.getInputStream(zip.getEntry("AndroidManifest.xml")).use { it.readBytes() }
        val seeds = extractPolymorphicSeeds(zip, templateCoreDex, templateGuardDex)
        val pkgBytes = packageName.toByteArray(Charsets.UTF_8)
        val md = MessageDigest.getInstance("SHA-256")
        val manifestSha256 = md.digest(manifestBytes)
        md.reset()
        md.update(seeds.mixSeed)
        md.update(":RM:".toByteArray(Charsets.UTF_8))
        md.update(pkgBytes)
        md.update(manifestSha256, 0, 16)
        val headerMask = md.digest()

        val salt = ByteArray(16) { i -> (blob[i].toInt() xor headerMask[i].toInt()).toByte() }
        val iv = ByteArray(12) { i -> (blob[16 + i].toInt() xor headerMask[16 + i].toInt()).toByte() }

        md.reset()
        md.update(seeds.resSeed)
        md.update(pkgBytes)
        md.update(seeds.mixSeed)
        md.update(salt)
        md.update(manifestSha256)
        md.update(":DSPRO_RES_V7:".toByteArray(Charsets.UTF_8))
        val key = md.digest()

        val plainZip = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
            doFinal(blob, 28, blob.size - 28)
        }
        DexPatcher.polyStreamXor(plainZip, key, seeds.mixSeed, iv, 0x31)
        return plainZip
    }

    private fun decryptResourceVault(
        zip: ZipFile,
        packageName: String,
        templateCoreDex: ByteArray? = null,
        templateGuardDex: ByteArray? = null,
    ): Map<String, ByteArray> {
        val plainZip = decryptResourceVaultBytes(zip, packageName, templateCoreDex, templateGuardDex)
        val out = linkedMapOf<String, ByteArray>()
        ZipInputStream(ByteArrayInputStream(plainZip)).use { zis ->
            var ze = zis.nextEntry
            while (ze != null) {
                out[ze.name] = zis.readBytes()
                zis.closeEntry()
                ze = zis.nextEntry
            }
        }
        return out
    }

    @Test
    fun `default config starts with zero active options and start disabled`() {
        val defaultCfg = ProtectionConfig()
        assertEquals(0, defaultCfg.activeToggleCount)
        assertFalse(defaultCfg.requiresRuntimeGuard)
        assertFalse(defaultCfg.requiresGuardDex)
        assertFalse(defaultCfg.requiresCoreDexContainer)
        assertFalse(DsProUiState().isStartEnabled)
        assertFalse(
            DsProUiState(
                selectedApkUri = "content://downloads/demo.apk",
                selectedApk = sampleApk(),
                config = defaultCfg,
            ).isStartEnabled,
        )
    }

    @Test
    fun `start button disabled until both apk uri and protection toggle active`() {
        assertFalse(DsProUiState(config = ProtectionConfig()).isStartEnabled)
        assertFalse(DsProUiState(config = ProtectionConfig(dsProDexEncryption = true)).isStartEnabled)
        assertTrue(
            DsProUiState(
                selectedApkUri = "content://downloads/demo.apk",
                selectedApk = sampleApk(),
                config = ProtectionConfig(dsProDexEncryption = true),
            ).isStartEnabled,
        )
        assertTrue(
            DsProUiState(
                selectedApkUri = "content://downloads/demo.apk",
                selectedApk = sampleApk(),
                config = ProtectionConfig(stringEncryption = true),
            ).isStartEnabled,
        )
        assertTrue(
            DsProUiState(
                selectedApkUri = "content://downloads/demo.apk",
                selectedApk = sampleApk(),
                config = ProtectionConfig(resourceEncryption = true),
            ).isStartEnabled,
        )
        assertFalse(
            DsProUiState(
                selectedApkUri = "content://downloads/demo.apk",
                selectedApk = sampleApk(),
                config = ProtectionConfig(dsProDexEncryption = true),
                isProcessing = true,
            ).isStartEnabled,
        )
    }

    @Test
    fun `section active counts match 8 upper section and 6 lower section toggles`() {
        val allOn = ProtectionConfig(
            detectRoot = true,
            detectDebugger = true,
            antiScreenshot = true,
            antiTampering = true,
            antiDump = true,
            dexIntegrityProtection = true,
            assistEncrypt = true,
            deviceCertificate = true,
            dsProDexEncryption = true,
            stringEncryption = true,
            controlFlowObfuscation = true,
            resourceEncryption = true,
            disableDebuggable = true,
            stripDexDebug = true,
        )
        assertEquals(8, allOn.activeCountFor(ProtectionSection.RUNTIME_GUARD))
        assertEquals(6, allOn.activeCountFor(ProtectionSection.BINARY_HARDENING))
        assertEquals(14, allOn.activeToggleCount)
        assertTrue(allOn.requiresRuntimeGuard)
        assertTrue(allOn.requiresGuardDex)
        assertTrue(allOn.requiresCoreDexContainer)
        assertFalse(ProtectionConfig(assistEncrypt = true).requiresRuntimeGuard)
        assertTrue(ProtectionConfig(assistEncrypt = true).requiresGuardDex)
        assertTrue(ProtectionConfig(deviceCertificate = true).requiresRuntimeGuard)
        assertTrue(ProtectionConfig(deviceCertificate = true).requiresGuardDex)
    }

    @Test
    fun `axml manifest patcher disables debuggable preserves allowBackup and injects guard plus dspro core`() {
        val rawManifest = AxmlManifestPatcher.buildMinimalManifestForTest(
            packageName = "com.demo.app",
            debuggable = true,
            allowBackup = true,
        )
        val patched = AxmlManifestPatcher.patch(
            rawManifest,
            AxmlPatchOptions(
                disableDebuggable = true,
                injectGuardProvider = true,
                enableCoreProtection = true,
                protectionIdentifier = AxmlManifestPatcher.PROTECTION_IDENTIFIER_VALUE,
                packageName = "com.demo.app",
            ),
        )
        assertTrue(patched.debuggableDisabled)
        assertTrue(patched.guardProviderInjected)
        assertTrue(patched.coreProtectionInjected)
        assertTrue(patched.protectionIdentifierEmbedded)

        val verified = AxmlManifestPatcher.inspectForTest(patched.manifestBytes)
        assertEquals(false, verified.first)
        assertEquals(true, verified.second)
        assertTrue(verified.third)

        val (appName, factoryName) = AxmlManifestPatcher.inspectCoreForTest(patched.manifestBytes)
        assertEquals(AxmlManifestPatcher.CORE_APP_CLASS, appName)
        assertEquals(AxmlManifestPatcher.CORE_FACTORY_CLASS, factoryName)

        val summary = AxmlManifestPatcher.inspectSecuritySummary(patched.manifestBytes)
        assertEquals(AxmlManifestPatcher.PROTECTION_IDENTIFIER_VALUE, summary?.protectionIdentifier)
    }

    @Test
    fun `dex patcher strips source file and debug info and updates checksums`() {
        val dex = buildSyntheticDex(withDebugInfo = true)
        dex[200] = 1
        dex[201] = 0
        dex[202] = 0
        DexPatcher.recomputeDexChecksums(dex)

        val (stripped, stats) = DexPatcher.stripDebugInfo(dex)

        assertEquals(1, stats.sourceFilesCleared)
        assertEquals(1, stats.debugInfosCleared)

        val buf = ByteBuffer.wrap(stripped).order(ByteOrder.LITTLE_ENDIAN)
        assertEquals(-1, buf.getInt(112 + 16))
        assertEquals(0, buf.getInt(160 + 8))
        assertEquals(0, stripped[200].toInt())
        assertEquals(0, stripped[201].toInt())
        assertEquals(0, stripped[202].toInt())

        val (_, secondStats) = DexPatcher.stripDebugInfo(stripped)
        assertEquals(0, secondStats.sourceFilesCleared)
        assertEquals(0, secondStats.debugInfosCleared)
    }

    @Test
    fun `dex string encryption masks literal strings while preserving structural descriptors and decrypts losslessly`() {
        val rawDex = buildSyntheticDexWithStrings(
            typeDescriptor = "Lcom/demo/KeepType;",
            secretLiteral = "https://api.secret.dspro.test/v2",
        )
        val strKey = MessageDigest.getInstance("SHA-256").digest("test-str-key".toByteArray())

        val res = DexPatcher.encryptLiteralStrings(rawDex, strKey)
        assertEquals(1, res.encryptedStringCount)
        assertTrue(res.compressedPatchBlob.isNotEmpty())
        assertTrue(DexPatcher.containsAsciiMarker(res.encryptedDexBytes, "Lcom/demo/KeepType;"))
        assertFalse(DexPatcher.containsAsciiMarker(res.encryptedDexBytes, "api.secret.dspro.test"))

        val inflatedPatch = inflatePlain(res.compressedPatchBlob)
        val unlocked = res.encryptedDexBytes.copyOf()
        DataInputStream(ByteArrayInputStream(inflatedPatch)).use { pdis ->
            val count = pdis.readInt()
            assertEquals(1, count)
            val off = pdis.readInt()
            val len = pdis.readUnsignedShort()
            DexPatcher.applyAsciiStreamXor(unlocked, off, len, strKey)
        }
        assertArrayEquals(rawDex, unlocked)
    }

    @Test
    fun `control flow obfuscation transforms nop and threads branches without touching switch payloads`() {
        val rawDex = buildSyntheticDexWithControlFlow()
        val (cfoDex, stats) = DexPatcher.obfuscateControlFlow(rawDex)

        assertTrue(DexPatcher.isValidDex(cfoDex))
        assertEquals(1, stats.methodsScanned)
        assertTrue(stats.transformedUnits >= 2)

        val buf = ByteBuffer.wrap(cfoDex).order(ByteOrder.LITTLE_ENDIAN)
        val insnsOff = 160 + 16
        // pc=0: nop (0x0000) -> goto +1 (0x0128)
        assertEquals(0x0128, buf.getShort(insnsOff).toInt() and 0xFFFF)
        // pc=1..2: if-eqz offset +3 (to pc=4 goto +2) -> threaded directly to pc=6 (+5 relative to pc=1)
        assertEquals(5, buf.getShort(insnsOff + 2 * 2).toInt())
        // pc=7..12 packed-switch-payload unchanged (0x0100 ident, 0x0000 inside payload untouched)
        assertEquals(0x0100, buf.getShort(insnsOff + 7 * 2).toInt() and 0xFFFF)
        assertEquals(0x0000, buf.getShort(insnsOff + 9 * 2).toInt() and 0xFFFF)

        // Verify recomputed Adler32 matches bytes[12..end)
        val headerAdler = buf.getInt(8).toLong() and 0xFFFFFFFFL
        val computedAdler = Adler32().apply { update(cfoDex, 12, cfoDex.size - 12) }.value
        assertEquals(computedAdler, headerAdler)
    }

    @Test
    fun `dspro core string resource cfo and dex integrity encrypt and roundtrip cleanly`() {
        val tempDir = Files.createTempDirectory("dspro_core_test").toFile()
        try {
            val inputApk = File(tempDir, "sample.apk")
            val rawManifest = AxmlManifestPatcher.buildMinimalManifestForTest("com.demo.app", debuggable = true, allowBackup = true)
            val appDex1 = buildSyntheticDexWithStrings(
                typeDescriptor = "Lcom/demo/app/Main;",
                secretLiteral = "https://endpoint.hidden.example/token",
            )
            val appDex2 = buildSyntheticDexWithControlFlow()
            val guardDex = buildSyntheticDex(withDebugInfo = false, descriptor = "Lcom/dspro/guard/DsProGuardProvider;")
            val coreDex = buildSyntheticDex(withDebugInfo = false, descriptor = "Lcom/dspro/core/DsProApplication;")
            val arscBytes = ByteArray(64) { 0x42 }
            val soBytes = ByteArray(64) { 0x7F }
            val jsonAsset = """{"secret":"value","mode":"prod"}""".toByteArray(Charsets.UTF_8)
            val txtAsset = "confidential-config-line".toByteArray(Charsets.UTF_8)

            ZipOutputStream(FileOutputStream(inputApk)).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(rawManifest)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(appDex1)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("classes2.dex"))
                zip.write(appDex2)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("assets/config/app.json"))
                zip.write(jsonAsset)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("assets/secret.txt"))
                zip.write(txtAsset)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("resources.arsc").apply {
                    method = ZipEntry.STORED
                    size = arscBytes.size.toLong()
                    compressedSize = arscBytes.size.toLong()
                    crc = CRC32().apply { update(arscBytes) }.value
                })
                zip.write(arscBytes)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("lib/arm64-v8a/libnative.so").apply {
                    method = ZipEntry.STORED
                    size = soBytes.size.toLong()
                    compressedSize = soBytes.size.toLong()
                    crc = CRC32().apply { update(soBytes) }.value
                })
                zip.write(soBytes)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("META-INF/CERT.RSA"))
                zip.write(byteArrayOf(7, 8, 9))
                zip.closeEntry()
            }

            val dsProFolder = File(tempDir, ApkFileStorageService.PROTECTED_FOLDER_NAME)
            val stagingApk = File(tempDir, "staging.apk")
            val fullConfig = ProtectionConfig(
                detectRoot = true,
                detectDebugger = true,
                antiScreenshot = true,
                antiTampering = true,
                antiDump = true,
                dexIntegrityProtection = true,
                assistEncrypt = true,
                deviceCertificate = true,
                dsProDexEncryption = true,
                stringEncryption = true,
                controlFlowObfuscation = true,
                resourceEncryption = true,
                disableDebuggable = true,
                stripDexDebug = true,
            )

            val stats = ApkProtectionProcessor.transformApkArchive(
                inputFile = inputApk,
                outputFile = stagingApk,
                analysis = sampleApk(inputApk.absolutePath),
                config = fullConfig,
                guardDexBytes = guardDex,
                coreDexBytes = coreDex,
            )

            val outputApk = ApkFileStorageService.saveFileToDirectory(
                sourceApk = stagingApk,
                targetDirectory = dsProFolder,
                fileName = ApkFileStorageService.buildProtectedFileName("com.demo.app", 123456L),
            ).getOrThrow()

            assertTrue(stats.coreProtectionInjected)
            assertEquals(2, stats.encryptedDexCount)
            assertEquals(1, stats.encryptedStringsCount)
            assertEquals(2, stats.encryptedResourceCount)
            assertEquals(2, stats.encryptedAssistCount)
            assertTrue(stats.cfoTransformedUnits >= 2)
            assertEquals(2, stats.dexIntegrityCount)
            assertEquals("classes2.dex", stats.injectedGuardDexName)
            // manifest + arsc + lib + dspro_res.bin + dspro_core.bin + core classes.dex + guard classes2.dex = 7
            assertEquals(7, stats.integrityCount)

            val (valid, _) = ApkProtectionProcessor.verifyOutputApk(outputApk)
            assertTrue(valid)

            ZipFile(outputApk).use { outZip ->
                assertArrayEquals(coreDex, outZip.getInputStream(outZip.getEntry("classes.dex")).readBytes())
                assertArrayEquals(guardDex, outZip.getInputStream(outZip.getEntry("classes2.dex")).readBytes())
                assertTrue(outZip.getEntry("classes3.dex") == null)
                assertTrue(outZip.getEntry("assets/config/app.json") == null)
                assertTrue(outZip.getEntry("assets/secret.txt") == null)
                assertTrue(outZip.getEntry("assets/dspro_res.bin") != null)
                assertTrue(outZip.entries().asSequence().none { it.name.contains("dpt", ignoreCase = true) })

                val decryptedAssets = decryptResourceVault(outZip, "com.demo.app")
                assertTrue(decryptedAssets.containsKey("AndroidManifest.xml"))
                assertEquals(3, decryptedAssets.size)
                assertArrayEquals(jsonAsset, decryptedAssets["assets/config/app.json"])
                assertArrayEquals(txtAsset, decryptedAssets["assets/secret.txt"])

                val (metaLines, decryptedList) = decryptCorePayloads(outZip, "com.demo.app")
                assertEquals("1", metaLines[4].trim()) // guard anti-removal binding enabled
                assertEquals("Z1", metaLines[5].trim()) // pre-encryption DEX compression enabled
                assertEquals("1", metaLines[6].trim()) // strict pre-decrypt anti-dump enabled
                assertEquals("S1", metaLines[7].trim()) // string encryption enabled
                assertEquals(2, metaLines[8].trim().split(",").size) // 2 inner DEX SHA-256 digests
                assertEquals("M1", metaLines[9].trim()) // pre-decrypt zero-delay anti-capture enabled
                val stealthGuardInCoreMeta = metaLines[10].trim()
                assertTrue(stealthGuardInCoreMeta.isNotEmpty())
                assertFalse(stealthGuardInCoreMeta.contains("dspro", ignoreCase = true))
                assertEquals(2, decryptedList.size)
                assertArrayEquals(appDex1, decryptedList[0])
                assertArrayEquals(DexPatcher.obfuscateControlFlow(appDex2).first, decryptedList[1])

                val guardBlob = outZip.getInputStream(
                    outZip.getEntry(ApkProtectionProcessor.guardConfigAssetPath("com.demo.app")),
                ).use { it.readBytes() }
                val rawText = String(guardBlob, Charsets.ISO_8859_1)
                assertFalse(rawText.contains("detectRoot"))
                assertFalse(rawText.contains("AndroidManifest.xml"))

                val guardLines = decryptGuardPolicy(outZip, "com.demo.app")
                // 1 + 16 + 32 + 64 + 256 + 512 + 1024 = 1905
                assertEquals("1905", guardLines[0])
                val stealthCoreLoader = guardLines[1]
                assertTrue(stealthCoreLoader != "NONE" && stealthCoreLoader.isNotBlank())
                assertFalse(stealthCoreLoader.contains("dspro", ignoreCase = true))
                assertEquals("7", guardLines[2])
                val dexCountLine = guardLines[3 + 7]
                assertEquals("2", dexCountLine)
                val dexRow0 = guardLines[3 + 7 + 1]
                assertTrue(dexRow0.endsWith("|classes.dex"))

                val patchedManifest = outZip.getInputStream(outZip.getEntry("AndroidManifest.xml")).readBytes()
                val (appName, factoryName) = AxmlManifestPatcher.inspectCoreForTest(patchedManifest)
                assertTrue(appName.isNotBlank() && appName != AxmlManifestPatcher.CORE_APP_CLASS)
                assertTrue(factoryName.isNotBlank() && factoryName != AxmlManifestPatcher.CORE_FACTORY_CLASS)
                assertFalse(appName.contains("dspro", ignoreCase = true))
                assertFalse(factoryName.contains("dspro", ignoreCase = true))
                assertEquals(appName.substringBeforeLast('.'), stealthCoreLoader.substringBeforeLast('.'))
                val providers = AxmlManifestPatcher.inspectProviderNamesForTest(patchedManifest)
                assertEquals(listOf(stealthGuardInCoreMeta), providers)
                assertFalse(DexPatcher.containsAsciiMarker(patchedManifest, "DS 专业版"))
                assertNull(AxmlManifestPatcher.inspectSecuritySummary(patchedManifest)?.protectionIdentifier)
                val queries = AxmlManifestPatcher.inspectPlayQueriesForTest(patchedManifest)
                assertTrue(queries.contains("com.android.vending"))
                assertTrue(queries.contains("com.google.android.gms"))
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `real compiled app-debug apk transforms cleanly with real dspro core dex guard dex and aapt2 axml`() {
        val candidateApks = listOf(
            File("build/outputs/apk/debug/app-debug.apk"),
            File("app/build/outputs/apk/debug/app-debug.apk"),
        )
        val realApk = candidateApks.firstOrNull { it.exists() }
        val candidateGuardDex = listOf(
            File("build/generated/dspro_guard_assets/debug/ds_pro_guard.dex"),
            File("app/build/generated/dspro_guard_assets/debug/ds_pro_guard.dex"),
        )
        val realGuardDex = candidateGuardDex.firstOrNull { it.exists() }
        val candidateCoreDex = listOf(
            File("build/generated/dspro_guard_assets/debug/ds_pro_core.dex"),
            File("app/build/generated/dspro_guard_assets/debug/ds_pro_core.dex"),
        )
        val realCoreDex = candidateCoreDex.firstOrNull { it.exists() }
        if (realApk == null || realGuardDex == null || realCoreDex == null) return

        val guardBytes = realGuardDex.readBytes()
        val coreBytes = realCoreDex.readBytes()
        assertTrue(DexPatcher.isValidDex(guardBytes))
        assertTrue(DexPatcher.isValidDex(coreBytes))
        assertTrue(DexPatcher.containsAsciiMarker(guardBytes, "Lcom/dspro/guard/DsProGuardProvider;"))
        assertTrue(DexPatcher.containsAsciiMarker(coreBytes, "Lcom/dspro/core/DsProComponentFactory;"))
        assertTrue(DexPatcher.containsAsciiMarker(coreBytes, "Lcom/dspro/core/DsProApplication;"))
        assertTrue(DexPatcher.containsAsciiMarker(coreBytes, "Lcom/dspro/core/DsProHostClassLoader;"))
        assertTrue(DexPatcher.containsAsciiMarker(coreBytes, "Lcom/dspro/core/DsProHostClassLoader\$ResourceBridgeClassLoader;"))
        assertFalse(DexPatcher.containsAsciiMarker(coreBytes, "Lcom/stub/StubApp;"))
        assertFalse(DexPatcher.containsAsciiMarker(guardBytes, "isEmulator"))
        assertFalse(DexPatcher.containsAsciiMarker(guardBytes, "XposedBridge"))
        // Verify compile-time xorshift XOR obfuscation hid sensitive runtime strings & domain separators from plaintext DEX inspection
        assertFalse(DexPatcher.containsAsciiMarker(coreBytes, "blackdex"))
        assertFalse(DexPatcher.containsAsciiMarker(coreBytes, "/proc/self/maps"))
        assertFalse(DexPatcher.containsAsciiMarker(coreBytes, "/proc/self/wchan"))
        assertFalse(DexPatcher.containsAsciiMarker(coreBytes, "ptrace_stop"))
        assertFalse(DexPatcher.containsAsciiMarker(coreBytes, "lspatch"))
        assertFalse(DexPatcher.containsAsciiMarker(coreBytes, "frida-gadget"))
        assertFalse(DexPatcher.containsAsciiMarker(coreBytes, "sPackageManager"))
        assertFalse(DexPatcher.containsAsciiMarker(coreBytes, ":V7M:"))
        assertFalse(DexPatcher.containsAsciiMarker(coreBytes, ":CM:"))
        assertFalse(DexPatcher.containsAsciiMarker(coreBytes, ":RM:"))
        assertFalse(DexPatcher.containsAsciiMarker(coreBytes, ":DSPRO_RES_V7:"))
        assertFalse(DexPatcher.containsAsciiMarker(guardBytes, "blackdex"))
        assertFalse(DexPatcher.containsAsciiMarker(guardBytes, "/proc/self/maps"))
        assertFalse(DexPatcher.containsAsciiMarker(guardBytes, "/proc/self/wchan"))
        assertFalse(DexPatcher.containsAsciiMarker(guardBytes, "ptrace_stop"))
        assertFalse(DexPatcher.containsAsciiMarker(guardBytes, "lspatch"))
        assertFalse(DexPatcher.containsAsciiMarker(guardBytes, "frida-gadget"))
        assertFalse(DexPatcher.containsAsciiMarker(guardBytes, "sPackageManager"))
        assertFalse(DexPatcher.containsAsciiMarker(guardBytes, ":GM:"))
        assertFalse(DexPatcher.containsAsciiMarker(guardBytes, ":RM:"))
        assertFalse(DexPatcher.containsAsciiMarker(guardBytes, ":DSPRO_GCFG_V7:"))
        assertFalse(DexPatcher.containsAsciiMarker(guardBytes, ":DSPRO_RES_V7:"))
        assertFalse(DexPatcher.containsAsciiMarker(guardBytes, "com.android.vending"))
        assertFalse(DexPatcher.containsAsciiMarker(guardBytes, "ro.boot.verifiedbootstate"))
        assertFalse("Stop-the-world getAllStackTraces must not remain in core dex", DexPatcher.containsAsciiMarker(coreBytes, "getAllStackTraces"))
        assertFalse("Stop-the-world getAllStackTraces must not remain in guard dex", DexPatcher.containsAsciiMarker(guardBytes, "getAllStackTraces"))

        val tempDir = Files.createTempDirectory("dspro_real_apk_core_test").toFile()
        try {
            val outApk = File(tempDir, "dspro_core_protected_unsigned.apk")
            val analysis = ApkAnalysisResult(
                fileName = realApk.name,
                cachedApkPath = realApk.absolutePath,
                packageName = "com.dspro.protection",
                appName = "DS PRO",
                versionName = "1.0",
                versionCode = 1L,
                minSdk = 26,
                targetSdk = 36,
                fileSizeBytes = realApk.length(),
                totalEntries = 100,
                dexCount = 1,
                logCallMatches = 0,
                signingCertSha256 = "AA:BB:CC:DD",
                isSigned = true,
            )
            val config = ProtectionConfig(
                detectRoot = true,
                detectDebugger = true,
                antiScreenshot = true,
                antiTampering = true,
                antiDump = true,
                dexIntegrityProtection = true,
                assistEncrypt = true,
                deviceCertificate = true,
                dsProDexEncryption = true,
                stringEncryption = true,
                controlFlowObfuscation = true,
                resourceEncryption = true,
                disableDebuggable = true,
                stripDexDebug = true,
            )

            val stats = ApkProtectionProcessor.transformApkArchive(
                inputFile = realApk,
                outputFile = outApk,
                analysis = analysis,
                config = config,
                guardDexBytes = guardBytes,
                coreDexBytes = coreBytes,
            )

            assertTrue(stats.debuggableDisabled)
            assertTrue(stats.guardProviderInjected)
            assertTrue(stats.coreProtectionInjected)
            assertTrue(stats.encryptedDexCount >= 1)
            assertTrue(stats.encryptedStringsCount > 100)
            assertTrue(stats.cfoTransformedUnits > 100)
            assertTrue(stats.dexDebugItemsCleared > 0)
            assertTrue(stats.integrityCount > 0)
            assertEquals(2, stats.dexIntegrityCount)
            assertFalse(stats.protectionIdentifierEmbedded)

            val (valid, msg) = ApkProtectionProcessor.verifyOutputApk(outApk)
            assertTrue(msg, valid)

            ZipFile(outApk).use { zip ->
                val manifestBytes = zip.getInputStream(zip.getEntry("AndroidManifest.xml")).readBytes()
                val (dbg, bkp, _) = AxmlManifestPatcher.inspectForTest(manifestBytes)
                assertEquals(false, dbg)
                assertEquals(false, bkp) // source app manifest already has allowBackup="false"

                val (shellApp, shellFactory) = AxmlManifestPatcher.inspectCoreForTest(manifestBytes)
                assertTrue(shellApp.isNotBlank() && shellApp != AxmlManifestPatcher.CORE_APP_CLASS)
                assertTrue(shellFactory.isNotBlank() && shellFactory != AxmlManifestPatcher.CORE_FACTORY_CLASS)
                assertFalse(shellApp.contains("dspro", ignoreCase = true))
                assertFalse(shellFactory.contains("dspro", ignoreCase = true))

                val (metaLines, decryptedDexes) = decryptCorePayloads(zip, "com.dspro.protection", coreBytes, guardBytes)
                assertEquals("androidx.core.app.CoreComponentFactory", metaLines[2].trim())
                assertEquals("1", metaLines[4].trim())
                assertEquals("S1", metaLines[7].trim())
                assertEquals("M1", metaLines[9].trim())
                val stealthGuardClass = metaLines[10].trim()
                assertTrue(stealthGuardClass.isNotBlank() && !stealthGuardClass.contains("dspro", ignoreCase = true))
                val providers = AxmlManifestPatcher.inspectProviderNamesForTest(manifestBytes)
                assertEquals(stealthGuardClass, providers.firstOrNull())
                assertTrue(providers.none { it.contains("dspro", ignoreCase = true) })
                assertEquals(stats.encryptedDexCount, decryptedDexes.size)
                decryptedDexes.forEach { assertTrue(DexPatcher.isValidDex(it)) }

                val summary = AxmlManifestPatcher.inspectSecuritySummary(manifestBytes)
                assertTrue(summary != null && !summary.isDebuggable)
                assertNull(summary?.protectionIdentifier)
                assertFalse(DexPatcher.containsAsciiMarker(manifestBytes, "dspro"))
                assertFalse(DexPatcher.containsAsciiMarker(manifestBytes, "DS 专业版"))

                val outCoreDex = zip.getInputStream(zip.getEntry("classes.dex")).readBytes()
                val outGuardDex = zip.getInputStream(zip.getEntry("classes2.dex")).readBytes()
                assertTrue(DexPatcher.isValidDex(outCoreDex))
                assertTrue(DexPatcher.isValidDex(outGuardDex))
                assertTrue(DexPatcher.isStringAndTypeOrderValid(outCoreDex))
                assertTrue(DexPatcher.isStringAndTypeOrderValid(outGuardDex))
                assertFalse("Stealth core DEX must strip com/dspro/", DexPatcher.containsAsciiMarker(outCoreDex, "com/dspro/"))
                assertFalse("Stealth guard DEX must strip com/dspro/", DexPatcher.containsAsciiMarker(outGuardDex, "com/dspro/"))
                assertFalse("Stealth core DEX must strip DsPro", DexPatcher.containsAsciiMarker(outCoreDex, "DsPro"))
                assertFalse("Stealth guard DEX must strip DsPro", DexPatcher.containsAsciiMarker(outGuardDex, "DsPro"))
                assertFalse("Protected core DEX must be polymorphic/hardened vs template", outCoreDex.contentEquals(coreBytes))
                assertFalse("Protected guard DEX must be polymorphic/hardened vs template", outGuardDex.contentEquals(guardBytes))
                assertEquals(-1, ApkProtectionProcessor.findPolymorphicSlotOffset(outCoreDex, ApkProtectionProcessor.CORE_A_SENTINEL))
                assertEquals(-1, ApkProtectionProcessor.findPolymorphicSlotOffset(outCoreDex, ApkProtectionProcessor.CORE_B_SENTINEL))
                assertEquals(-1, ApkProtectionProcessor.findPolymorphicSlotOffset(outCoreDex, ApkProtectionProcessor.MIX_A_SENTINEL))
                assertEquals(-1, ApkProtectionProcessor.findPolymorphicSlotOffset(outCoreDex, ApkProtectionProcessor.MIX_B_SENTINEL))
                assertEquals(-1, ApkProtectionProcessor.findPolymorphicSlotOffset(outGuardDex, ApkProtectionProcessor.GUARD_A_SENTINEL))
                assertEquals(-1, ApkProtectionProcessor.findPolymorphicSlotOffset(outGuardDex, ApkProtectionProcessor.GUARD_B_SENTINEL))
                assertEquals(-1, ApkProtectionProcessor.findPolymorphicSlotOffset(outGuardDex, ApkProtectionProcessor.MIX_A_SENTINEL))
                assertEquals(-1, ApkProtectionProcessor.findPolymorphicSlotOffset(outGuardDex, ApkProtectionProcessor.MIX_B_SENTINEL))
                val (_, extraStripCore) = DexPatcher.stripDebugInfo(outCoreDex)
                val (_, extraStripGuard) = DexPatcher.stripDebugInfo(outGuardDex)
                assertEquals(0, extraStripCore.debugInfosCleared + extraStripCore.sourceFilesCleared)
                assertEquals(0, extraStripGuard.debugInfosCleared + extraStripGuard.sourceFilesCleared)

                // Critical regression check: self-protected DS PRO must preserve its own bundled assets/ds_pro_*.dex
                val preservedCoreEntry = zip.getEntry("assets/ds_pro_core.dex")
                val preservedGuardEntry = zip.getEntry("assets/ds_pro_guard.dex")
                assertTrue("Protected DS PRO lost assets/ds_pro_core.dex", preservedCoreEntry != null)
                assertTrue("Protected DS PRO lost assets/ds_pro_guard.dex", preservedGuardEntry != null)
                val extractedCore = zip.getInputStream(preservedCoreEntry).readBytes()
                val extractedGuard = zip.getInputStream(preservedGuardEntry).readBytes()
                assertArrayEquals(coreBytes, extractedCore)
                assertArrayEquals(guardBytes, extractedGuard)

                // Verify the self-protected DS PRO can protect another APK cleanly using those preserved assets
                val secondInput = File(tempDir, "second_target.apk")
                ZipOutputStream(FileOutputStream(secondInput)).use { targetZip ->
                    targetZip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                    targetZip.write(AxmlManifestPatcher.buildMinimalManifestForTest("com.second.app", debuggable = true, allowBackup = true))
                    targetZip.closeEntry()
                    targetZip.putNextEntry(ZipEntry("classes.dex"))
                    targetZip.write(buildSyntheticDexWithStrings("Lcom/second/app/Main;", "https://second.target.example/v1"))
                    targetZip.closeEntry()
                }
                val secondOut = File(tempDir, "second_protected.apk")
                val secondStats = ApkProtectionProcessor.transformApkArchive(
                    inputFile = secondInput,
                    outputFile = secondOut,
                    analysis = sampleApk(secondInput.absolutePath).copy(packageName = "com.second.app"),
                    config = config,
                    guardDexBytes = extractedGuard,
                    coreDexBytes = extractedCore,
                )
                assertTrue(secondStats.coreProtectionInjected)
                assertTrue(secondStats.guardProviderInjected)
                assertFalse(secondStats.protectionIdentifierEmbedded)
                assertTrue(ApkProtectionProcessor.verifyOutputApk(secondOut).first)
                ZipFile(secondOut).use { secondZip ->
                    val secondManifest = secondZip.getInputStream(secondZip.getEntry("AndroidManifest.xml")).readBytes()
                    assertNull(AxmlManifestPatcher.inspectSecuritySummary(secondManifest)?.protectionIdentifier)
                    assertFalse(DexPatcher.containsAsciiMarker(secondManifest, "dspro"))
                    assertFalse(DexPatcher.containsAsciiMarker(secondManifest, "DS 专业版"))
                }
            }

            // Re-protecting an already Core-protected APK must reject cleanly without corrupting
            val doubleOut = File(tempDir, "double_protected.apk")
            val reprotectErr = runCatching {
                ApkProtectionProcessor.transformApkArchive(
                    inputFile = outApk,
                    outputFile = doubleOut,
                    analysis = analysis.copy(cachedApkPath = outApk.absolutePath),
                    config = ProtectionConfig(disableDebuggable = true),
                )
            }.exceptionOrNull()
            assertTrue(reprotectErr is IllegalArgumentException)
            assertTrue(reprotectErr?.message?.contains("already protected", ignoreCase = true) == true)
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `output apk preserves 16kb so alignment 4b resource alignment stored assets and kotlin runtime metadata`() {
        val tempDir = Files.createTempDirectory("dspro_align_test").toFile()
        try {
            val inputApk = File(tempDir, "aligned_input.apk")
            val rawManifest = AxmlManifestPatcher.buildMinimalManifestForTest("com.real.target", debuggable = true, allowBackup = true)
            val appDex = buildSyntheticDex(withDebugInfo = true)
            val guardDex = buildSyntheticDex(withDebugInfo = false, descriptor = "Lcom/dspro/guard/DsProGuardProvider;")
            val coreDex = buildSyntheticDex(withDebugInfo = false, descriptor = "Lcom/dspro/core/DsProApplication;")
            val arscBytes = ByteArray(123) { 0x42 }
            val tfliteBytes = ByteArray(77) { 0x33 }
            val soBytes = ByteArray(256) { 0x7F }
            val kotlinBuiltinBytes = byteArrayOf(10, 20, 30, 40)
            val kotlinModuleBytes = byteArrayOf(50, 60, 70)

            ZipOutputStream(FileOutputStream(inputApk)).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(rawManifest)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(appDex)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("assets/odd_name_1.txt"))
                zip.write("hello-world".toByteArray())
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("resources.arsc").apply {
                    method = ZipEntry.STORED
                    size = arscBytes.size.toLong()
                    compressedSize = arscBytes.size.toLong()
                    crc = CRC32().apply { update(arscBytes) }.value
                })
                zip.write(arscBytes)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("assets/model.tflite").apply {
                    method = ZipEntry.STORED
                    size = tfliteBytes.size.toLong()
                    compressedSize = tfliteBytes.size.toLong()
                    crc = CRC32().apply { update(tfliteBytes) }.value
                })
                zip.write(tfliteBytes)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("lib/arm64-v8a/libnative.so").apply {
                    method = ZipEntry.STORED
                    size = soBytes.size.toLong()
                    compressedSize = soBytes.size.toLong()
                    crc = CRC32().apply { update(soBytes) }.value
                })
                zip.write(soBytes)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("kotlin/kotlin.kotlin_builtins"))
                zip.write(kotlinBuiltinBytes)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("META-INF/app.kotlin_module"))
                zip.write(kotlinModuleBytes)
                zip.closeEntry()
            }

            val outApk = File(tempDir, "aligned_output.apk")
            val analysisWithFallbackPkg = sampleApk(inputApk.absolutePath).copy(packageName = "unknown.package")
            val config = ProtectionConfig(
                detectRoot = true,
                antiTampering = true,
                dsProDexEncryption = true,
                resourceEncryption = true,
                disableDebuggable = true,
                stripDexDebug = true,
            )

            ApkProtectionProcessor.transformApkArchive(
                inputFile = inputApk,
                outputFile = outApk,
                analysis = analysisWithFallbackPkg,
                config = config,
                guardDexBytes = guardDex,
                coreDexBytes = coreDex,
            )

            val (valid, msg) = ApkProtectionProcessor.verifyOutputApk(outApk)
            assertTrue(msg, valid)

            val offsets = readLocalEntryDataOffsets(outApk)
            assertEquals(0L, offsets.getValue("resources.arsc") % 4L)
            assertEquals(0L, offsets.getValue("assets/model.tflite") % 4L)
            assertEquals(0L, offsets.getValue("lib/arm64-v8a/libnative.so") % 16384L)

            ZipFile(outApk).use { zip ->
                assertEquals(ZipEntry.STORED, zip.getEntry("resources.arsc").method)
                assertEquals(ZipEntry.STORED, zip.getEntry("assets/model.tflite").method)
                assertEquals(ZipEntry.STORED, zip.getEntry("lib/arm64-v8a/libnative.so").method)
                assertArrayEquals(kotlinBuiltinBytes, zip.getInputStream(zip.getEntry("kotlin/kotlin.kotlin_builtins")).readBytes())
                assertArrayEquals(kotlinModuleBytes, zip.getInputStream(zip.getEntry("META-INF/app.kotlin_module")).readBytes())

                val (_, decrypted) = decryptCorePayloads(zip, "com.real.target")
                assertEquals(1, decrypted.size)
                assertTrue(DexPatcher.isValidDex(decrypted[0]))

                // odd_name_1.txt was moved into encrypted dspro_res.bin; STORED model.tflite stays in APK
                val assetNames = zip.entries().asSequence().map { it.name }.filter { it.startsWith("assets/") }.toList()
                assertEquals(
                    listOf(
                        "assets/model.tflite",
                        "assets/dspro_core.bin",
                        "assets/dspro_guard.bin",
                        "assets/dspro_res.bin",
                    ).sorted(),
                    assetNames.sorted(),
                )
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `binary hardening without core or resource encryption adds zero files to assets folder`() {
        val tempDir = Files.createTempDirectory("dspro_zero_assets_test").toFile()
        try {
            val inputApk = File(tempDir, "plain.apk")
            val rawManifest = AxmlManifestPatcher.buildMinimalManifestForTest("com.clean.app", debuggable = true, allowBackup = true)
            val appDex = buildSyntheticDexWithControlFlow()

            ZipOutputStream(FileOutputStream(inputApk)).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(rawManifest)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(appDex)
                zip.closeEntry()
            }

            val outApk = File(tempDir, "hardened_only.apk")
            val stats = ApkProtectionProcessor.transformApkArchive(
                inputFile = inputApk,
                outputFile = outApk,
                analysis = sampleApk(inputApk.absolutePath).copy(packageName = "com.clean.app"),
                config = ProtectionConfig(
                    controlFlowObfuscation = true,
                    disableDebuggable = true,
                    stripDexDebug = true,
                ),
            )

            assertFalse(stats.protectionIdentifierEmbedded)
            ZipFile(outApk).use { zip ->
                val assetEntries = zip.entries().asSequence().filter { it.name.startsWith("assets/") }.toList()
                assertTrue(assetEntries.isEmpty())
                val manifestBytes = zip.getInputStream(zip.getEntry("AndroidManifest.xml")).readBytes()
                val summary = AxmlManifestPatcher.inspectSecuritySummary(manifestBytes)
                assertNull(summary?.protectionIdentifier)
                assertFalse(DexPatcher.containsAsciiMarker(manifestBytes, "dspro"))
                assertFalse(DexPatcher.containsAsciiMarker(manifestBytes, "DS 专业版"))
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `protection identifier updates cleanly on repatch without breaking manifest or duplicating metadata`() {
        val rawManifest = AxmlManifestPatcher.buildMinimalManifestForTest(
            packageName = "com.demo.identifier",
            debuggable = true,
            allowBackup = true,
        )
        val firstPatch = AxmlManifestPatcher.patch(
            rawManifest,
            AxmlPatchOptions(
                protectionIdentifier = "DS Legacy",
                packageName = "com.demo.identifier",
            ),
        )
        assertTrue(firstPatch.protectionIdentifierEmbedded)
        assertEquals(
            "DS Legacy",
            AxmlManifestPatcher.inspectSecuritySummary(firstPatch.manifestBytes)?.protectionIdentifier,
        )

        val secondPatch = AxmlManifestPatcher.patch(
            firstPatch.manifestBytes,
            AxmlPatchOptions(
                disableDebuggable = true,
                protectionIdentifier = AxmlManifestPatcher.PROTECTION_IDENTIFIER_VALUE,
                packageName = "com.demo.identifier",
            ),
        )
        assertTrue(secondPatch.protectionIdentifierEmbedded)
        assertTrue(secondPatch.debuggableDisabled)
        val summary = AxmlManifestPatcher.inspectSecuritySummary(secondPatch.manifestBytes)
        assertEquals("com.demo.identifier", summary?.packageName)
        assertEquals(false, summary?.isDebuggable)
        assertEquals("DS 专业版", summary?.protectionIdentifier)
    }

    private fun readLocalEntryDataOffsets(apkFile: File): Map<String, Long> {
        val bytes = apkFile.readBytes()
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        var eocdOff = -1
        for (i in (bytes.size - 22) downTo 0) {
            if (buf.getInt(i) == 0x06054b50) {
                eocdOff = i
                break
            }
        }
        assertTrue("Missing EOCD", eocdOff >= 0)
        val cdSize = buf.getInt(eocdOff + 12)
        val cdOffset = buf.getInt(eocdOff + 16)
        val result = linkedMapOf<String, Long>()
        var pos = cdOffset
        while (pos < cdOffset + cdSize) {
            assertEquals(0x02014b50, buf.getInt(pos))
            val cdNameLen = buf.getShort(pos + 28).toInt() and 0xFFFF
            val cdExtraLen = buf.getShort(pos + 30).toInt() and 0xFFFF
            val cdCommentLen = buf.getShort(pos + 32).toInt() and 0xFFFF
            val lfhOffset = buf.getInt(pos + 42)
            val name = String(bytes, pos + 46, cdNameLen, Charsets.UTF_8)

            assertEquals(0x04034b50, buf.getInt(lfhOffset))
            val lfhNameLen = buf.getShort(lfhOffset + 26).toInt() and 0xFFFF
            val lfhExtraLen = buf.getShort(lfhOffset + 28).toInt() and 0xFFFF
            assertTrue("Truncated LFH extra for $name", lfhExtraLen == 0 || lfhExtraLen >= 4)
            result[name] = lfhOffset.toLong() + 30L + lfhNameLen + lfhExtraLen

            pos += 46 + cdNameLen + cdExtraLen + cdCommentLen
        }
        return result
    }

    @Test
    fun `formatBytes renders readable sizes`() {
        assertEquals("512 B", formatBytes(512))
        assertTrue(formatBytes(2048).contains("KB"))
        assertTrue(formatBytes(4 * 1024 * 1024L).contains("MB"))
    }

    @Test
    fun `refresh state disables start temporarily and preserves selected apk and toggles`() {
        val activeState = DsProUiState(
            selectedApkUri = "content://downloads/demo.apk",
            selectedApk = sampleApk(),
            config = ProtectionConfig(
                detectRoot = true,
                dsProDexEncryption = true,
                disableDebuggable = true,
                antiTampering = true,
            ),
            progress = 100,
        )
        assertTrue(activeState.isStartEnabled)
        assertEquals(4, activeState.config.activeToggleCount)

        val refreshingState = activeState.copy(
            isRefreshing = true,
            progress = 0,
            steps = emptyList(),
            runResult = null,
        )
        assertFalse(refreshingState.isStartEnabled)
        assertEquals("content://downloads/demo.apk", refreshingState.selectedApkUri)
        assertEquals(4, refreshingState.config.activeToggleCount)

        val completedRefresh = refreshingState.copy(
            isRefreshing = false,
            statusMessage = "Reloaded demo.apk",
        )
        assertTrue(completedRefresh.isStartEnabled)
        assertEquals("Reloaded demo.apk", completedRefresh.statusMessage)
    }

    @Test
    fun `runtime guard toggles emit exact policy bitmasks and guard-plus-resource survives subsequent hardening`() {
        val tempDir = Files.createTempDirectory("dspro_guard_bitmask_test").toFile()
        try {
            val inputApk = File(tempDir, "input.apk")
            val rawManifest = AxmlManifestPatcher.buildMinimalManifestForTest("com.guard.bitmask", debuggable = true, allowBackup = true)
            val appDex = buildSyntheticDex(withDebugInfo = false)
            val guardDex = buildSyntheticDex(withDebugInfo = false, descriptor = "Lcom/dspro/guard/DsProGuardProvider;")
            val txtAsset = "guard-secret-asset".toByteArray(Charsets.UTF_8)

            ZipOutputStream(FileOutputStream(inputApk)).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(rawManifest)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(appDex)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("assets/secret.txt"))
                zip.write(txtAsset)
                zip.closeEntry()
            }

            val bitmaskCases = listOf(
                ProtectionConfig(detectRoot = true) to "1",
                ProtectionConfig(detectDebugger = true) to "16",
                ProtectionConfig(antiScreenshot = true) to "32",
                ProtectionConfig(antiTampering = true) to "64",
                ProtectionConfig(antiDump = true) to "256",
                ProtectionConfig(dexIntegrityProtection = true) to "512",
                ProtectionConfig(deviceCertificate = true) to "1024",
            )

            bitmaskCases.forEachIndexed { idx, (cfg, expectedMask) ->
                val out = File(tempDir, "mask_$idx.apk")
                ApkProtectionProcessor.transformApkArchive(
                    inputFile = inputApk,
                    outputFile = out,
                    analysis = sampleApk(inputApk.absolutePath).copy(packageName = "com.guard.bitmask"),
                    config = cfg,
                    guardDexBytes = guardDex,
                )
                ZipFile(out).use { zip ->
                    val guardLines = decryptGuardPolicy(zip, "com.guard.bitmask")
                    assertEquals("Mismatch for case #$idx", expectedMask, guardLines[0])
                }
            }

            val assistOnlyOut = File(tempDir, "mask_assist_only.apk")
            ApkProtectionProcessor.transformApkArchive(
                inputFile = inputApk,
                outputFile = assistOnlyOut,
                analysis = sampleApk(inputApk.absolutePath).copy(packageName = "com.guard.bitmask"),
                config = ProtectionConfig(assistEncrypt = true),
                guardDexBytes = guardDex,
            )
            ZipFile(assistOnlyOut).use { zip ->
                assertNull(zip.getEntry(ApkProtectionProcessor.guardConfigAssetPath("com.guard.bitmask")))
                assertNotNull(zip.getEntry(ApkProtectionProcessor.resourceVaultAssetPath("com.guard.bitmask")))
                val decryptedAssets = decryptResourceVault(zip, "com.guard.bitmask")
                assertArrayEquals(txtAsset, decryptedAssets["assets/secret.txt"])
            }

            val guardPlusResApk = File(tempDir, "guard_res.apk")
            ApkProtectionProcessor.transformApkArchive(
                inputFile = inputApk,
                outputFile = guardPlusResApk,
                analysis = sampleApk(inputApk.absolutePath).copy(packageName = "com.guard.bitmask"),
                config = ProtectionConfig(detectRoot = true, resourceEncryption = true),
                guardDexBytes = guardDex,
            )

            val hardenedFollowupApk = File(tempDir, "guard_res_hardened.apk")
            val followupStats = ApkProtectionProcessor.transformApkArchive(
                inputFile = guardPlusResApk,
                outputFile = hardenedFollowupApk,
                analysis = sampleApk(guardPlusResApk.absolutePath).copy(packageName = "com.guard.bitmask"),
                config = ProtectionConfig(disableDebuggable = true),
            )

            assertTrue(followupStats.debuggableDisabled)
            assertTrue(ApkProtectionProcessor.verifyOutputApk(hardenedFollowupApk).first)
            ZipFile(hardenedFollowupApk).use { zip ->
                assertTrue(zip.getEntry("classes2.dex") != null)
                assertTrue(zip.getEntry(ApkProtectionProcessor.guardConfigAssetPath("com.guard.bitmask")) != null)
                assertTrue(zip.getEntry(ApkProtectionProcessor.resourceVaultAssetPath("com.guard.bitmask")) != null)
                val guardLines = decryptGuardPolicy(zip, "com.guard.bitmask")
                assertEquals("1", guardLines[0])
                val decryptedAssets = decryptResourceVault(zip, "com.guard.bitmask")
                assertArrayEquals(txtAsset, decryptedAssets["assets/secret.txt"])
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `every individual protection toggle increments its exact section count and dependency flags`() {
        val upperCases = listOf(
            ProtectionConfig(detectRoot = true) to Pair(true, true),
            ProtectionConfig(detectDebugger = true) to Pair(true, true),
            ProtectionConfig(antiScreenshot = true) to Pair(true, true),
            ProtectionConfig(antiTampering = true) to Pair(true, true),
            ProtectionConfig(antiDump = true) to Pair(true, true),
            ProtectionConfig(dexIntegrityProtection = true) to Pair(true, true),
            ProtectionConfig(deviceCertificate = true) to Pair(true, true),
            ProtectionConfig(assistEncrypt = true) to Pair(false, true),
        )
        upperCases.forEach { (cfg, expected) ->
            val (needsRuntimeGuard, needsGuardDex) = expected
            assertEquals(1, cfg.activeToggleCount)
            assertEquals(1, cfg.activeCountFor(ProtectionSection.RUNTIME_GUARD))
            assertEquals(0, cfg.activeCountFor(ProtectionSection.BINARY_HARDENING))
            assertEquals(needsRuntimeGuard, cfg.requiresRuntimeGuard)
            assertEquals(needsGuardDex, cfg.requiresGuardDex)
            assertFalse(cfg.requiresCoreDexContainer)
        }

        val lowerCases = listOf(
            Triple(ProtectionConfig(dsProDexEncryption = true), false, true),
            Triple(ProtectionConfig(stringEncryption = true), false, true),
            Triple(ProtectionConfig(controlFlowObfuscation = true), false, false),
            Triple(ProtectionConfig(resourceEncryption = true), true, false),
            Triple(ProtectionConfig(disableDebuggable = true), false, false),
            Triple(ProtectionConfig(stripDexDebug = true), false, false),
        )
        lowerCases.forEach { (cfg, needsGuardDex, needsCoreDex) ->
            assertEquals(1, cfg.activeToggleCount)
            assertEquals(0, cfg.activeCountFor(ProtectionSection.RUNTIME_GUARD))
            assertEquals(1, cfg.activeCountFor(ProtectionSection.BINARY_HARDENING))
            assertFalse(cfg.requiresRuntimeGuard)
            assertEquals(needsGuardDex, cfg.requiresGuardDex)
            assertEquals(needsCoreDex, cfg.requiresCoreDexContainer)
        }
    }

    @Test
    fun `assist encrypt seals stored xml zip json and db files while keeping flutter and native assets untouched`() {
        val tempDir = Files.createTempDirectory("dspro_assist_encrypt_test").toFile()
        try {
            val inputApk = File(tempDir, "assist_target.apk")
            val rawManifest = AxmlManifestPatcher.buildMinimalManifestForTest("com.assist.target", debuggable = true, allowBackup = true)
            val appDex = buildSyntheticDex(withDebugInfo = false)
            val guardDex = buildSyntheticDex(withDebugInfo = false, descriptor = "Lcom/dspro/guard/DsProGuardProvider;")

            val storedXml = "<config><feature enabled=\"true\"/></config>".toByteArray(Charsets.UTF_8)
            val nestedZipBytes = ByteArrayOutputStream().apply {
                ZipOutputStream(this).use { inner ->
                    inner.putNextEntry(ZipEntry("rules/patch.json"))
                    inner.write("""{"unlock":false}""".toByteArray(Charsets.UTF_8))
                    inner.closeEntry()
                }
            }.toByteArray()
            val deflatedJson = """{"endpoint":"https://config.target/v1"}""".toByteArray(Charsets.UTF_8)
            val deflatedDb = byteArrayOf(0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6F, 0x72, 0x6D, 0x61, 0x74, 0x20, 0x33, 0x00)
            val flutterBlob = byteArrayOf(0x01, 0x02, 0x03, 0x04)
            val tfliteBlob = byteArrayOf(0x11, 0x22, 0x33, 0x44)

            ZipOutputStream(FileOutputStream(inputApk)).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(rawManifest)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(appDex)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("assets/config/rules.xml").apply {
                    method = ZipEntry.STORED
                    size = storedXml.size.toLong()
                    compressedSize = storedXml.size.toLong()
                    crc = CRC32().apply { update(storedXml) }.value
                })
                zip.write(storedXml)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("assets/bundle/patch.zip").apply {
                    method = ZipEntry.STORED
                    size = nestedZipBytes.size.toLong()
                    compressedSize = nestedZipBytes.size.toLong()
                    crc = CRC32().apply { update(nestedZipBytes) }.value
                })
                zip.write(nestedZipBytes)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("assets/settings.json"))
                zip.write(deflatedJson)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("assets/data/game.db"))
                zip.write(deflatedDb)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("assets/flutter_assets/kernel_blob.bin"))
                zip.write(flutterBlob)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("assets/model.tflite").apply {
                    method = ZipEntry.STORED
                    size = tfliteBlob.size.toLong()
                    compressedSize = tfliteBlob.size.toLong()
                    crc = CRC32().apply { update(tfliteBlob) }.value
                })
                zip.write(tfliteBlob)
                zip.closeEntry()
            }

            val outApk = File(tempDir, "assist_protected.apk")
            val stats = ApkProtectionProcessor.transformApkArchive(
                inputFile = inputApk,
                outputFile = outApk,
                analysis = sampleApk(inputApk.absolutePath).copy(packageName = "com.assist.target"),
                config = ProtectionConfig(assistEncrypt = true),
                guardDexBytes = guardDex,
            )

            assertEquals(4, stats.encryptedAssistCount)
            assertTrue(stats.guardProviderInjected)
            assertTrue(ApkProtectionProcessor.verifyOutputApk(outApk).first)

            ZipFile(outApk).use { zip ->
                // Plain editable files are no longer exposed in assets/
                assertTrue(zip.getEntry("assets/config/rules.xml") == null)
                assertTrue(zip.getEntry("assets/bundle/patch.zip") == null)
                assertTrue(zip.getEntry("assets/settings.json") == null)
                assertTrue(zip.getEntry("assets/data/game.db") == null)

                // Engine / ML assets remain untouched in APK
                assertArrayEquals(flutterBlob, zip.getInputStream(zip.getEntry("assets/flutter_assets/kernel_blob.bin")).readBytes())
                assertArrayEquals(tfliteBlob, zip.getInputStream(zip.getEntry("assets/model.tflite")).readBytes())
                assertTrue(zip.getEntry("assets/dspro_res.bin") != null)

                // Manifest keeps original allowBackup intact and embeds stealth Guard provider
                val outManifest = zip.getInputStream(zip.getEntry("AndroidManifest.xml")).readBytes()
                val summary = AxmlManifestPatcher.inspectSecuritySummary(outManifest)
                assertTrue(summary?.allowsBackup == true)
                val providers = AxmlManifestPatcher.inspectProviderNamesForTest(outManifest)
                assertEquals(1, providers.size)
                assertFalse(providers[0].contains("dspro", ignoreCase = true))
                assertNull(summary?.protectionIdentifier)

                // Decrypt the dspro_res.bin vault APK using V7 polymorphic helper and verify STORED methods + contents
                val plainVaultApk = decryptResourceVaultBytes(zip, "com.assist.target")
                val vaultFile = File(tempDir, "decrypted_vault.apk").apply { writeBytes(plainVaultApk) }
                ZipFile(vaultFile).use { vaultZip ->
                    assertTrue(vaultZip.getEntry("AndroidManifest.xml") != null)
                    assertEquals(ZipEntry.STORED, vaultZip.getEntry("assets/config/rules.xml").method)
                    assertEquals(ZipEntry.STORED, vaultZip.getEntry("assets/bundle/patch.zip").method)
                    assertEquals(ZipEntry.DEFLATED, vaultZip.getEntry("assets/settings.json").method)
                    assertEquals(ZipEntry.DEFLATED, vaultZip.getEntry("assets/data/game.db").method)
                    assertArrayEquals(storedXml, vaultZip.getInputStream(vaultZip.getEntry("assets/config/rules.xml")).readBytes())
                    assertArrayEquals(nestedZipBytes, vaultZip.getInputStream(vaultZip.getEntry("assets/bundle/patch.zip")).readBytes())
                    assertArrayEquals(deflatedJson, vaultZip.getInputStream(vaultZip.getEntry("assets/settings.json")).readBytes())
                    assertArrayEquals(deflatedDb, vaultZip.getInputStream(vaultZip.getEntry("assets/data/game.db")).readBytes())
                }
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `transform emits monotonically increasing stage progress and manual export state defaults clean`() {
        val tempDir = Files.createTempDirectory("dspro_stage_progress_test").toFile()
        try {
            val inputApk = File(tempDir, "target.apk")
            val rawManifest = AxmlManifestPatcher.buildMinimalManifestForTest("com.stage.progress", debuggable = true, allowBackup = true)
            val appDex = buildSyntheticDexWithStrings("Lcom/stage/progress/App;", "https://stage.example/api")
            val coreDex = buildSyntheticDex(withDebugInfo = false, descriptor = "Lcom/dspro/core/DsProApplication;")
            val guardDex = buildSyntheticDex(withDebugInfo = false, descriptor = "Lcom/dspro/guard/DsProGuardProvider;")

            ZipOutputStream(FileOutputStream(inputApk)).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(rawManifest)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(appDex)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("assets/data.json"))
                zip.write("""{"ok":true}""".toByteArray())
                zip.closeEntry()
            }

            val stages = mutableListOf<Pair<Int, String>>()
            val outApk = File(tempDir, "out.apk")
            ApkProtectionProcessor.transformApkArchive(
                inputFile = inputApk,
                outputFile = outApk,
                analysis = sampleApk(inputApk.absolutePath).copy(packageName = "com.stage.progress"),
                config = ProtectionConfig(
                    detectRoot = true,
                    dsProDexEncryption = true,
                    stringEncryption = true,
                    resourceEncryption = true,
                    disableDebuggable = true,
                ),
                guardDexBytes = guardDex,
                coreDexBytes = coreDex,
                onStageProgress = { pct, label -> stages += pct to label },
            )

            assertTrue("Expected at least 5 live stage callbacks", stages.size >= 5)
            for (i in 1 until stages.size) {
                assertTrue(
                    "Progress must never decrease: ${stages[i - 1]} -> ${stages[i]}",
                    stages[i].first >= stages[i - 1].first,
                )
            }
            assertTrue(stages.all { it.second.isNotBlank() })

            val state = DsProUiState(
                selectedApkUri = "content://demo.apk",
                selectedApk = sampleApk(),
                isProcessing = true,
                progress = 72,
                activeStageDetail = stages.last().second,
            )
            assertFalse(state.isExported)
            assertEquals(null, state.exportedSizeBytes)
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `device certificate injects play store and gms queries without duplicates on repatch`() {
        val rawManifest = AxmlManifestPatcher.buildMinimalManifestForTest(
            packageName = "com.demo.cert",
            debuggable = false,
            allowBackup = false,
        )
        val first = AxmlManifestPatcher.patch(
            rawManifest,
            AxmlPatchOptions(
                injectGuardProvider = true,
                ensurePlayQueries = true,
                packageName = "com.demo.cert",
            ),
        )
        assertTrue(first.playQueriesInjected)
        val q1 = AxmlManifestPatcher.inspectPlayQueriesForTest(first.manifestBytes)
        assertEquals(setOf("com.android.vending", "com.google.android.gms"), q1)

        val second = AxmlManifestPatcher.patch(
            first.manifestBytes,
            AxmlPatchOptions(
                injectGuardProvider = true,
                ensurePlayQueries = true,
                protectionIdentifier = AxmlManifestPatcher.PROTECTION_IDENTIFIER_VALUE,
                packageName = "com.demo.cert",
            ),
        )
        assertTrue(second.playQueriesInjected)
        val q2 = AxmlManifestPatcher.inspectPlayQueriesForTest(second.manifestBytes)
        assertEquals(setOf("com.android.vending", "com.google.android.gms"), q2)
        val summary = AxmlManifestPatcher.inspectSecuritySummary(second.manifestBytes)
        assertTrue(summary?.hasGuardProvider == true)
        assertEquals("DS 专业版", summary?.protectionIdentifier)
    }

    @Test
    fun `resource or assist encryption without encryptable assets adds zero unnecessary guard or asset files`() {
        val tempDir = Files.createTempDirectory("dspro_no_unnecessary_assets_test").toFile()
        try {
            val inputApk = File(tempDir, "no_assets.apk")
            val rawManifest = AxmlManifestPatcher.buildMinimalManifestForTest("com.noassets.app", debuggable = true, allowBackup = true)
            val appDex = buildSyntheticDex(withDebugInfo = false)
            val guardDex = buildSyntheticDex(withDebugInfo = false, descriptor = "Lcom/dspro/guard/DsProGuardProvider;")

            ZipOutputStream(FileOutputStream(inputApk)).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(rawManifest)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(appDex)
                zip.closeEntry()
            }

            val outApk = File(tempDir, "out_no_assets.apk")
            val stats = ApkProtectionProcessor.transformApkArchive(
                inputFile = inputApk,
                outputFile = outApk,
                analysis = sampleApk(inputApk.absolutePath).copy(packageName = "com.noassets.app"),
                config = ProtectionConfig(resourceEncryption = true, assistEncrypt = true),
                guardDexBytes = guardDex,
            )

            assertFalse(stats.guardProviderInjected)
            assertEquals(0, stats.encryptedResourceCount)
            assertEquals(0, stats.encryptedAssistCount)
            ZipFile(outApk).use { zip ->
                val assets = zip.entries().asSequence().filter { it.name.startsWith("assets/") }.toList()
                assertTrue("Expected zero unnecessary assets/ files, found $assets", assets.isEmpty())
                assertTrue(zip.getEntry("classes2.dex") == null)
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `baseline prof and profm assets stay unencrypted under assist and resource encryption`() {
        val tempDir = Files.createTempDirectory("dspro_prof_preserve_test").toFile()
        try {
            val inputApk = File(tempDir, "prof_target.apk")
            val rawManifest = AxmlManifestPatcher.buildMinimalManifestForTest("com.prof.app", debuggable = true, allowBackup = true)
            val appDex = buildSyntheticDex(withDebugInfo = false)
            val guardDex = buildSyntheticDex(withDebugInfo = false, descriptor = "Lcom/dspro/guard/DsProGuardProvider;")
            val profBytes = byteArrayOf(0x70, 0x72, 0x6f, 0x00, 0x01, 0x02, 0x03)
            val profmBytes = byteArrayOf(0x70, 0x72, 0x6d, 0x00, 0x04, 0x05, 0x06)
            val cfgBytes = """{"feature":"active"}""".toByteArray(Charsets.UTF_8)

            ZipOutputStream(FileOutputStream(inputApk)).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(rawManifest)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(appDex)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("assets/custom.prof"))
                zip.write(profBytes)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("assets/custom.profm"))
                zip.write(profmBytes)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("assets/config.json"))
                zip.write(cfgBytes)
                zip.closeEntry()
            }

            val outApk = File(tempDir, "prof_protected.apk")
            val stats = ApkProtectionProcessor.transformApkArchive(
                inputFile = inputApk,
                outputFile = outApk,
                analysis = sampleApk(inputApk.absolutePath).copy(packageName = "com.prof.app"),
                config = ProtectionConfig(assistEncrypt = true, resourceEncryption = true),
                guardDexBytes = guardDex,
            )

            assertEquals(1, stats.encryptedAssistCount)
            assertEquals(1, stats.encryptedResourceCount)
            ZipFile(outApk).use { zip ->
                assertArrayEquals(profBytes, zip.getInputStream(zip.getEntry("assets/custom.prof")).readBytes())
                assertArrayEquals(profmBytes, zip.getInputStream(zip.getEntry("assets/custom.profm")).readBytes())
                assertTrue(zip.getEntry("assets/config.json") == null)
                val vaultAssets = decryptResourceVault(zip, "com.prof.app")
                assertArrayEquals(cfgBytes, vaultAssets["assets/config.json"])
                assertFalse(vaultAssets.containsKey("assets/custom.prof"))
                assertFalse(vaultAssets.containsKey("assets/custom.profm"))
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `long multi-block dex string encryption roundtrips losslessly across sha256 block boundaries`() {
        val longLiteral = "https://edge.dspro.example/v3/tokens/verify?" + "a1b2c3d4e5f6g7h8".repeat(6)
        assertTrue(longLiteral.length > 96)
        val rawDex = buildSyntheticDexWithStrings(
            typeDescriptor = "Lcom/demo/LongStringTest;",
            secretLiteral = longLiteral,
        )
        val strKey = MessageDigest.getInstance("SHA-256").digest("long-str-key".toByteArray())
        val res = DexPatcher.encryptLiteralStrings(rawDex, strKey)
        assertEquals(1, res.encryptedStringCount)
        assertFalse(DexPatcher.containsAsciiMarker(res.encryptedDexBytes, "edge.dspro.example"))

        val inflated = inflatePlain(res.compressedPatchBlob)
        val restored = res.encryptedDexBytes.copyOf()
        DataInputStream(ByteArrayInputStream(inflated)).use { pdis ->
            assertEquals(1, pdis.readInt())
            val off = pdis.readInt()
            val len = pdis.readUnsignedShort()
            assertEquals(longLiteral.length, len)
            DexPatcher.applyAsciiStreamXor(restored, off, len, strKey)
        }
        assertArrayEquals(rawDex, restored)
    }

    @Test
    fun `clearCacheDirectories removes all work files and stale apk or temp cache entries`() {
        val root = Files.createTempDirectory("dspro_cache_clean_test").toFile()
        try {
            val cacheDir = File(root, "cache").apply { mkdirs() }
            val codeCacheDir = File(root, "code_cache").apply { mkdirs() }
            val workDir = File(cacheDir, "dspro_work").apply { mkdirs() }

            val inputApk = File(workDir, "input_123_demo.apk").apply { writeText("apk") }
            val protectedApk = File(workDir, "protected_unsigned_demo.apk").apply { writeText("out") }
            val nestedWork = File(workDir, "nested/sub.bin").apply {
                parentFile?.mkdirs()
                writeText("bin")
            }
            val staleCacheApk = File(cacheDir, "dspro_temp.apk").apply { writeText("stale") }
            val staleTmp = File(codeCacheDir, "input_leftover.tmp").apply { writeText("tmp") }

            ApkProtectionProcessor.clearCacheDirectories(
                workDir = workDir,
                cacheDir = cacheDir,
                codeCacheDir = codeCacheDir,
            )

            assertFalse(inputApk.exists())
            assertFalse(protectedApk.exists())
            assertFalse(nestedWork.exists())
            assertTrue((workDir.listFiles()?.isEmpty() == true))
            assertFalse(staleCacheApk.exists())
            assertFalse(staleTmp.exists())
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun `modified guard injects anti-capture package queries alongside play queries without duplicates`() {
        val tempDir = Files.createTempDirectory("dspro_capture_queries_test").toFile()
        try {
            val inputApk = File(tempDir, "capture_target.apk")
            val rawManifest = AxmlManifestPatcher.buildMinimalManifestForTest(
                packageName = "com.capture.target",
                debuggable = true,
                allowBackup = true,
            )
            val appDex = buildSyntheticDex(withDebugInfo = false)
            val guardDex = buildSyntheticDex(withDebugInfo = false, descriptor = "Lcom/dspro/guard/DsProGuardProvider;")

            ZipOutputStream(FileOutputStream(inputApk)).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(rawManifest)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(appDex)
                zip.closeEntry()
            }

            val outApk = File(tempDir, "capture_protected.apk")
            val stats = ApkProtectionProcessor.transformApkArchive(
                inputFile = inputApk,
                outputFile = outApk,
                analysis = sampleApk(inputApk.absolutePath).copy(packageName = "com.capture.target"),
                config = ProtectionConfig(
                    antiTampering = true,
                    deviceCertificate = true,
                ),
                guardDexBytes = guardDex,
            )

            assertTrue(stats.guardProviderInjected)
            assertTrue(stats.playQueriesInjected)
            assertTrue(stats.captureQueriesInjected)
            assertTrue(ApkProtectionProcessor.verifyOutputApk(outApk).first)

            ZipFile(outApk).use { zip ->
                val outManifest = zip.getInputStream(zip.getEntry("AndroidManifest.xml")).readBytes()
                val queries = AxmlManifestPatcher.inspectPlayQueriesForTest(outManifest)
                assertTrue(queries.contains("com.android.vending"))
                assertTrue(queries.contains("com.google.android.gms"))
                assertTrue(queries.contains("com.guoshi.httpcanary"))
                assertTrue(queries.contains("app.greyshirts.sslcapture"))
                assertTrue(queries.contains("com.emanuelef.remote_capture"))
                assertTrue(queries.contains("com.reqable.android"))

                val repatched = AxmlManifestPatcher.patch(
                    outManifest,
                    AxmlPatchOptions(
                        injectGuardProvider = true,
                        ensurePlayQueries = true,
                        ensureCaptureQueries = true,
                        packageName = "com.capture.target",
                    ),
                )
                assertEquals(queries, AxmlManifestPatcher.inspectPlayQueriesForTest(repatched.manifestBytes))
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `dspro core disables pre-decrypt anti-capture flag when modified guard is off`() {
        val tempDir = Files.createTempDirectory("dspro_core_m0_test").toFile()
        try {
            val inputApk = File(tempDir, "m0_target.apk")
            val rawManifest = AxmlManifestPatcher.buildMinimalManifestForTest("com.m0.app", debuggable = true, allowBackup = true)
            val appDex = buildSyntheticDex(withDebugInfo = false)
            val coreDex = buildSyntheticDex(withDebugInfo = false, descriptor = "Lcom/dspro/core/DsProApplication;")

            ZipOutputStream(FileOutputStream(inputApk)).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(rawManifest)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(appDex)
                zip.closeEntry()
            }

            val outApk = File(tempDir, "m0_protected.apk")
            ApkProtectionProcessor.transformApkArchive(
                inputFile = inputApk,
                outputFile = outApk,
                analysis = sampleApk(inputApk.absolutePath).copy(packageName = "com.m0.app"),
                config = ProtectionConfig(dsProDexEncryption = true, antiTampering = false),
                coreDexBytes = coreDex,
            )

            ZipFile(outApk).use { outZip ->
                val (metaLines, decryptedList) = decryptCorePayloads(outZip, "com.m0.app")
                assertEquals("M0", metaLines[9].trim())
                assertEquals(1, decryptedList.size)
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    private fun buildSyntheticArscWithStrings(
        packageName: String,
        entries: List<Pair<String, String>>,
    ): ByteArray {
        fun encodeUtf8StringPool(values: List<String>): ByteArray {
            val strData = ByteArrayOutputStream()
            val offsets = IntArray(values.size)
            for (i in values.indices) {
                offsets[i] = strData.size()
                val s = values[i]
                val utf8 = s.toByteArray(Charsets.UTF_8)
                strData.write(s.length and 0x7F)
                strData.write(utf8.size and 0x7F)
                strData.write(utf8)
                strData.write(0)
            }
            while (strData.size() % 4 != 0) strData.write(0)
            val dataBytes = strData.toByteArray()
            val headerSize = 28
            val stringsStart = headerSize + values.size * 4
            val totalSize = stringsStart + dataBytes.size
            val pool = ByteArray(totalSize)
            val pBuf = ByteBuffer.wrap(pool).order(ByteOrder.LITTLE_ENDIAN)
            pBuf.putShort(0, 0x0001.toShort()) // RES_STRING_POOL_TYPE
            pBuf.putShort(2, headerSize.toShort())
            pBuf.putInt(4, totalSize)
            pBuf.putInt(8, values.size)
            pBuf.putInt(12, 0) // styleCount
            pBuf.putInt(16, 0x00000100) // UTF8_FLAG
            pBuf.putInt(20, stringsStart)
            pBuf.putInt(24, 0)
            for (i in offsets.indices) pBuf.putInt(headerSize + i * 4, offsets[i])
            System.arraycopy(dataBytes, 0, pool, stringsStart, dataBytes.size)
            return pool
        }

        val globalPool = encodeUtf8StringPool(entries.map { it.second })
        val typePool = encodeUtf8StringPool(listOf("string"))
        val keyPool = encodeUtf8StringPool(entries.map { it.first })

        val typeHeaderSize = 84
        val entryCount = entries.size
        val entriesStart = typeHeaderSize + entryCount * 4
        val typeDataSize = entryCount * 16
        val typeChunkSize = entriesStart + typeDataSize
        val typeChunk = ByteArray(typeChunkSize)
        val tBuf = ByteBuffer.wrap(typeChunk).order(ByteOrder.LITTLE_ENDIAN)
        tBuf.putShort(0, 0x0201.toShort()) // RES_TABLE_TYPE_TYPE
        tBuf.putShort(2, typeHeaderSize.toShort())
        tBuf.putInt(4, typeChunkSize)
        tBuf.put(8, 1.toByte()) // id
        tBuf.put(9, 0.toByte()) // flags = dense
        tBuf.putInt(12, entryCount)
        tBuf.putInt(16, entriesStart)
        tBuf.putInt(20, 64) // ResTable_config.size
        for (i in 0 until entryCount) {
            val eOff = i * 16
            tBuf.putInt(typeHeaderSize + i * 4, eOff)
            val pos = entriesStart + eOff
            tBuf.putShort(pos, 8.toShort()) // ResTable_entry size
            tBuf.putShort(pos + 2, 0.toShort()) // flags
            tBuf.putInt(pos + 4, i) // key.index
            tBuf.putShort(pos + 8, 8.toShort()) // Res_value size
            tBuf.put(pos + 10, 0.toByte())
            tBuf.put(pos + 11, 0x03.toByte()) // TYPE_STRING
            tBuf.putInt(pos + 12, i) // global string index
        }

        val pkgHeaderSize = 288
        val typeStringsOff = pkgHeaderSize
        val keyStringsOff = typeStringsOff + typePool.size
        val pkgSize = pkgHeaderSize + typePool.size + keyPool.size + typeChunk.size
        val pkgChunk = ByteArray(pkgSize)
        val pkgBuf = ByteBuffer.wrap(pkgChunk).order(ByteOrder.LITTLE_ENDIAN)
        pkgBuf.putShort(0, 0x0200.toShort()) // RES_TABLE_PACKAGE_TYPE
        pkgBuf.putShort(2, pkgHeaderSize.toShort())
        pkgBuf.putInt(4, pkgSize)
        pkgBuf.putInt(8, 0x7f)
        val pkgUtf16 = packageName.toByteArray(Charsets.UTF_16LE)
        System.arraycopy(pkgUtf16, 0, pkgChunk, 12, minOf(pkgUtf16.size, 254))
        pkgBuf.putInt(268, typeStringsOff)
        pkgBuf.putInt(272, 1)
        pkgBuf.putInt(276, keyStringsOff)
        pkgBuf.putInt(280, entryCount)
        pkgBuf.putInt(284, 0)
        System.arraycopy(typePool, 0, pkgChunk, typeStringsOff, typePool.size)
        System.arraycopy(keyPool, 0, pkgChunk, keyStringsOff, keyPool.size)
        System.arraycopy(typeChunk, 0, pkgChunk, keyStringsOff + keyPool.size, typeChunk.size)

        val tableSize = 12 + globalPool.size + pkgChunk.size
        val arsc = ByteArray(tableSize)
        val tblBuf = ByteBuffer.wrap(arsc).order(ByteOrder.LITTLE_ENDIAN)
        tblBuf.putShort(0, 0x0002.toShort()) // RES_TABLE_TYPE
        tblBuf.putShort(2, 12.toShort())
        tblBuf.putInt(4, tableSize)
        tblBuf.putInt(8, 1) // packageCount
        System.arraycopy(globalPool, 0, arsc, 12, globalPool.size)
        System.arraycopy(pkgChunk, 0, arsc, 12 + globalPool.size, pkgChunk.size)
        return arsc
    }

    @Test
    fun `firebase arsc secrets properties and raw configs are sealed from static or AI inspection while app_name stays intact`() {
        val tempDir = Files.createTempDirectory("dspro_firebase_shield_test").toFile()
        try {
            val entries = listOf(
                "app_name" to "My Demo App",
                "ic_path" to "res/drawable/ic_launcher.xml",
                "firebase_database_url" to "https://my-secret-prod-default-rtdb.firebaseio.com",
                "google_api_key" to "AIzaSySecretFirebaseKey1234567890",
                "google_app_id" to "1:998877665544:android:deadbeef123456",
                "project_id" to "my-secret-prod-123",
                "google_storage_bucket" to "my-secret-prod-123.firebasestorage.app",
                "gcm_defaultSenderId" to "998877665544",
                "default_web_client_id" to "998877665544-abc.apps.googleusercontent.com",
                "backend_endpoint" to "https://api.internal.secret/v2",
            )
            val rawArsc = buildSyntheticArscWithStrings("com.demo.firebase", entries)
            assertTrue(ArscSecretShield.isValidArsc(rawArsc))

            val inputApk = File(tempDir, "firebase_input.apk")
            val rawManifest = AxmlManifestPatcher.buildMinimalManifestForTest("com.demo.firebase", debuggable = true, allowBackup = true)
            val appDex = buildSyntheticDexWithStrings(
                typeDescriptor = "Lcom/demo/firebase/Api;",
                secretLiteral = "{\n\"firebase\":\"https://dex-secret.firebaseio.com\"\n}",
            )
            val coreDex = buildSyntheticDex(withDebugInfo = false, descriptor = "Lcom/dspro/core/DsProApplication;")
            val guardDex = buildSyntheticDex(withDebugInfo = false, descriptor = "Lcom/dspro/guard/DsProGuardProvider;")
            val googleServicesJson = """{"project_info":{"firebase_url":"https://raw-gs.firebaseio.com"}}""".toByteArray(Charsets.UTF_8)
            val rawCfgJson = """{"api_key":"AIzaSyRawConfigKey1234567890"}""".toByteArray(Charsets.UTF_8)

            ZipOutputStream(FileOutputStream(inputApk)).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(rawManifest)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(appDex)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("resources.arsc").apply {
                    method = ZipEntry.STORED
                    size = rawArsc.size.toLong()
                    compressedSize = rawArsc.size.toLong()
                    crc = CRC32().apply { update(rawArsc) }.value
                })
                zip.write(rawArsc)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("firebase-auth.properties"))
                zip.write("version=22.3.1\n".toByteArray())
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("DebugProbesKt.bin"))
                zip.write(byteArrayOf(1, 2, 3, 4))
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("google-services.json"))
                zip.write(googleServicesJson)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("res/raw/firebase_config.json"))
                zip.write(rawCfgJson)
                zip.closeEntry()
            }

            val outApk = File(tempDir, "firebase_protected.apk")
            val stats = ApkProtectionProcessor.transformApkArchive(
                inputFile = inputApk,
                outputFile = outApk,
                analysis = sampleApk(inputApk.absolutePath).copy(packageName = "com.demo.firebase"),
                config = ProtectionConfig(
                    antiTampering = true,
                    dsProDexEncryption = true,
                    stringEncryption = true,
                    controlFlowObfuscation = true,
                    resourceEncryption = true,
                    disableDebuggable = true,
                    stripDexDebug = true,
                ),
                guardDexBytes = guardDex,
                coreDexBytes = coreDex,
            )

            assertEquals(8, stats.redactedArscStringsCount)
            assertTrue(ApkProtectionProcessor.verifyOutputApk(outApk).first)
            val offsets = readLocalEntryDataOffsets(outApk)
            assertEquals(0L, offsets.getValue("resources.arsc") % 4L)

            ZipFile(outApk).use { outZip ->
                assertTrue(outZip.getEntry("firebase-auth.properties") == null)
                assertTrue(outZip.getEntry("DebugProbesKt.bin") == null)
                assertTrue(outZip.getEntry("google-services.json") == null)
                assertTrue(outZip.getEntry("res/raw/firebase_config.json") == null)

                val outArsc = outZip.getInputStream(outZip.getEntry("resources.arsc")).readBytes()
                assertTrue(ArscSecretShield.isValidArsc(outArsc))
                // UI / app identity and asset paths remain intact
                assertTrue(DexPatcher.containsAsciiMarker(outArsc, "My Demo App"))
                assertTrue(DexPatcher.containsAsciiMarker(outArsc, "res/drawable/ic_launcher.xml"))
                // Zero Firebase secrets or URLs remain anywhere in plaintext resources.arsc
                val leakedMarkers = listOf(
                    "firebaseio.com",
                    "AIzaSySecretFirebaseKey1234567890",
                    "1:998877665544:android:deadbeef123456",
                    "my-secret-prod-123",
                    "firebasestorage.app",
                    "998877665544",
                    "apps.googleusercontent.com",
                    "api.internal.secret",
                )
                for (marker in leakedMarkers) {
                    assertFalse("Leaked $marker in redacted resources.arsc", DexPatcher.containsAsciiMarker(outArsc, marker))
                }

                // Encrypted vault preserves byte-exact original resources.arsc + config files
                val vaultAssets = decryptResourceVault(outZip, "com.demo.firebase")
                assertArrayEquals(rawArsc, vaultAssets["resources.arsc"])
                assertArrayEquals(googleServicesJson, vaultAssets["google-services.json"])
                assertArrayEquals(rawCfgJson, vaultAssets["res/raw/firebase_config.json"])

                // Core container also encrypted multiline JSON inside DEX losslessly
                val (_, decryptedDexes) = decryptCorePayloads(outZip, "com.demo.firebase")
                assertEquals(1, decryptedDexes.size)
                assertArrayEquals(appDex, decryptedDexes[0])
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `dex string encryption handles multiline json and non-ascii utf8 strings losslessly`() {
        val multilineSecret = "{\n  \"title\": \"সুরক্ষিত\",\n  \"url\": \"https://edge.dspro.test/auth\"\n}"
        val rawUtf8 = multilineSecret.toByteArray(Charsets.UTF_8)
        val totalSize = 512
        val bytes = ByteArray(totalSize)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        System.arraycopy("dex\n035\u0000".toByteArray(Charsets.US_ASCII), 0, bytes, 0, 8)
        buf.putInt(32, totalSize)
        buf.putInt(36, 112)
        buf.putInt(40, 0x12345678)
        buf.putInt(56, 1)
        buf.putInt(60, 112)
        buf.putInt(112, 220)
        bytes[220] = multilineSecret.length.toByte()
        System.arraycopy(rawUtf8, 0, bytes, 221, rawUtf8.size)
        bytes[221 + rawUtf8.size] = 0
        DexPatcher.recomputeDexChecksums(bytes)

        val strKey = MessageDigest.getInstance("SHA-256").digest("utf8-str-key".toByteArray())
        val res = DexPatcher.encryptLiteralStrings(bytes, strKey)
        assertEquals(1, res.encryptedStringCount)
        assertFalse(DexPatcher.containsAsciiMarker(res.encryptedDexBytes, "edge.dspro.test"))

        val inflated = inflatePlain(res.compressedPatchBlob)
        val unlocked = res.encryptedDexBytes.copyOf()
        DataInputStream(ByteArrayInputStream(inflated)).use { pdis ->
            assertEquals(1, pdis.readInt())
            val off = pdis.readInt()
            val len = pdis.readUnsignedShort()
            assertEquals(rawUtf8.size, len)
            DexPatcher.applyAsciiStreamXor(unlocked, off, len, strKey)
        }
        assertArrayEquals(bytes, unlocked)
    }

    @Test
    fun `real app-debug apk protected output strips all version and build telemetry metadata`() {
        val candidateApks = listOf(
            File("build/outputs/apk/debug/app-debug.apk"),
            File("app/build/outputs/apk/debug/app-debug.apk"),
        )
        val realApk = candidateApks.firstOrNull { it.exists() } ?: return
        val candidateGuardDex = listOf(
            File("build/generated/dspro_guard_assets/debug/ds_pro_guard.dex"),
            File("app/build/generated/dspro_guard_assets/debug/ds_pro_guard.dex"),
        )
        val realGuardDex = candidateGuardDex.firstOrNull { it.exists() } ?: return
        val candidateCoreDex = listOf(
            File("build/generated/dspro_guard_assets/debug/ds_pro_core.dex"),
            File("app/build/generated/dspro_guard_assets/debug/ds_pro_core.dex"),
        )
        val realCoreDex = candidateCoreDex.firstOrNull { it.exists() } ?: return

        val tempDir = Files.createTempDirectory("dspro_real_audit_test").toFile()
        try {
            val outApk = File(tempDir, "audited.apk")
            ApkProtectionProcessor.transformApkArchive(
                inputFile = realApk,
                outputFile = outApk,
                analysis = sampleApk(realApk.absolutePath).copy(packageName = "com.dspro.protection"),
                config = ProtectionConfig(
                    detectRoot = true,
                    antiTampering = true,
                    antiDump = true,
                    dexIntegrityProtection = true,
                    dsProDexEncryption = true,
                    stringEncryption = true,
                    controlFlowObfuscation = true,
                    resourceEncryption = true,
                    disableDebuggable = true,
                    stripDexDebug = true,
                ),
                guardDexBytes = realGuardDex.readBytes(),
                coreDexBytes = realCoreDex.readBytes(),
            )

            ZipFile(outApk).use { zip ->
                val names = zip.entries().asSequence().map { it.name }.toList()
                assertTrue(
                    "Unexpected .version leak: ${names.filter { it.endsWith(".version") }}",
                    names.none { it.startsWith("META-INF/") && it.endsWith(".version") },
                )
                assertFalse(names.contains("DebugProbesKt.bin"))
                assertFalse(names.contains("kotlin-tooling-metadata.json"))
                assertFalse(names.contains("META-INF/version-control-info.textproto"))
                assertTrue(names.none { it.startsWith("META-INF/proguard/") || it.startsWith("META-INF/maven/") })

                val outArsc = zip.getInputStream(zip.getEntry("resources.arsc")).readBytes()
                assertTrue(ArscSecretShield.isValidArsc(outArsc))
                assertTrue(DexPatcher.containsAsciiMarker(outArsc, "DS PRO"))
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `guard-only protection seals firebase arsc version files res_xml stored flutter env and large js bundles`() {
        val tempDir = Files.createTempDirectory("dspro_full_leak_audit").toFile()
        try {
            val entries = listOf(
                "app_name" to "Demo Firebase App",
                "firebase_database_url" to "https://prod-chat-rtdb.firebaseio.com",
                "google_api_key" to "AIzaSyGuardOnlyKey1234567890",
                "google_app_id" to "1:554433221100:android:cafe12345678",
                "project_id" to "prod-chat-99",
                "google_storage_bucket" to "gs://prod-chat-99.appspot.com",
                "admob_banner_id" to "ca-app-pub-3940256099942544/6300978111",
                "telegram_bot" to "123456789:AAHd1234567890abcdefghijklmnopqr",
                "hosting_host" to "https://prod-chat-99.web.app",
                "raw_server_ip" to "45.77.12.90:8443/api",
            )
            val rawArsc = buildSyntheticArscWithStrings("com.chat.firebase", entries)
            val inputApk = File(tempDir, "leak_target.apk")
            val rawManifest = AxmlManifestPatcher.buildMinimalManifestForTest("com.chat.firebase", debuggable = true, allowBackup = true)
            val appDex = buildSyntheticDexWithStrings("Lcom/chat/firebase/Main;", "https://api.chat.example/auth")
            val guardDex = buildSyntheticDex(withDebugInfo = false, descriptor = "Lcom/dspro/guard/DsProGuardProvider;")

            val remoteCfgXml = "<defaults><entry><key>endpoint</key><value>https://rc.chat.example</value></entry></defaults>".toByteArray()
            val netSecXml = "<network-security-config><base-config/></network-security-config>".toByteArray()
            val largeJsBundle = buildString {
                append("var x = 1;\n".repeat(60000)) // ~600 KB (> 512 KB previous limit)
                append("const firebaseConfig = { databaseURL: \"https://bundle-secret.firebaseio.com\", apiKey: \"AIzaSyBundleKey9999999999999\" };")
            }.toByteArray(Charsets.UTF_8)
            assertTrue(largeJsBundle.size > 512 * 1024)
            val flutterEnv = "API_URL=https://flutter-secret.supabase.co\nAPI_KEY=secret123".toByteArray()
            val flutterKernel = byteArrayOf(0x01, 0x02, 0x03, 0x04)

            ZipOutputStream(FileOutputStream(inputApk)).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(rawManifest)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(appDex)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("resources.arsc").apply {
                    method = ZipEntry.STORED
                    size = rawArsc.size.toLong()
                    compressedSize = rawArsc.size.toLong()
                    crc = CRC32().apply { update(rawArsc) }.value
                })
                zip.write(rawArsc)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("META-INF/com.google.android.gms_play-services-auth.version"))
                zip.write("21.0.0\n".toByteArray())
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("META-INF/version-control-info.textproto"))
                zip.write("repository: https://github.com/private/repo\n".toByteArray())
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("play-services-base.properties"))
                zip.write("version=18.3.0\n".toByteArray())
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("res/xml/remote_config_defaults.xml"))
                zip.write(remoteCfgXml)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("res/xml/network_security_config.xml"))
                zip.write(netSecXml)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("assets/index.android.bundle").apply {
                    method = ZipEntry.STORED
                    size = largeJsBundle.size.toLong()
                    compressedSize = largeJsBundle.size.toLong()
                    crc = CRC32().apply { update(largeJsBundle) }.value
                })
                zip.write(largeJsBundle)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("assets/flutter_assets/.env"))
                zip.write(flutterEnv)
                zip.closeEntry()

                zip.putNextEntry(ZipEntry("assets/flutter_assets/kernel_blob.bin"))
                zip.write(flutterKernel)
                zip.closeEntry()
            }

            val outApk = File(tempDir, "guard_only_sealed.apk")
            // Even when ONLY Runtime Guard (Modified Guard) is active without resourceEncryption or dsProDexEncryption:
            val stats = ApkProtectionProcessor.transformApkArchive(
                inputFile = inputApk,
                outputFile = outApk,
                analysis = sampleApk(inputApk.absolutePath).copy(packageName = "com.chat.firebase"),
                config = ProtectionConfig(antiTampering = true),
                guardDexBytes = guardDex,
            )

            assertEquals(9, stats.redactedArscStringsCount)
            assertTrue(ApkProtectionProcessor.verifyOutputApk(outApk).first)

            ZipFile(outApk).use { outZip ->
                assertTrue(outZip.getEntry("META-INF/com.google.android.gms_play-services-auth.version") == null)
                assertTrue(outZip.getEntry("META-INF/version-control-info.textproto") == null)
                assertTrue(outZip.getEntry("play-services-base.properties") == null)
                assertTrue(outZip.getEntry("res/xml/remote_config_defaults.xml") == null)
                assertTrue(outZip.getEntry("assets/index.android.bundle") == null)
                assertTrue(outZip.getEntry("assets/flutter_assets/.env") == null)

                // Manifest-critical XML and Flutter engine binary remain accessible
                assertArrayEquals(netSecXml, outZip.getInputStream(outZip.getEntry("res/xml/network_security_config.xml")).readBytes())
                assertArrayEquals(flutterKernel, outZip.getInputStream(outZip.getEntry("assets/flutter_assets/kernel_blob.bin")).readBytes())

                val outArsc = outZip.getInputStream(outZip.getEntry("resources.arsc")).readBytes()
                assertTrue(DexPatcher.containsAsciiMarker(outArsc, "Demo Firebase App"))
                listOf(
                    "prod-chat-rtdb.firebaseio.com",
                    "AIzaSyGuardOnlyKey1234567890",
                    "1:554433221100:android:cafe12345678",
                    "prod-chat-99",
                    "ca-app-pub-3940256099942544",
                    "AAHd1234567890",
                    "prod-chat-99.web.app",
                    "45.77.12.90:8443",
                ).forEach { secret ->
                    assertFalse("Leaked $secret in resources.arsc", DexPatcher.containsAsciiMarker(outArsc, secret))
                }

                val vault = decryptResourceVault(outZip, "com.chat.firebase")
                assertArrayEquals(rawArsc, vault["resources.arsc"])
                assertArrayEquals(remoteCfgXml, vault["res/xml/remote_config_defaults.xml"])
                assertArrayEquals(largeJsBundle, vault["assets/index.android.bundle"])
                assertArrayEquals(flutterEnv, vault["assets/flutter_assets/.env"])
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `two protected builds produce distinct polymorphic keys and cross-decryption or legacy v5 keys fail`() {
        val candidateApks = listOf(
            File("build/outputs/apk/debug/app-debug.apk"),
            File("app/build/outputs/apk/debug/app-debug.apk"),
        )
        val realApk = candidateApks.firstOrNull { it.exists() } ?: return
        val coreBytes = resolveRealTemplateDex("ds_pro_core.dex") ?: return
        val guardBytes = resolveRealTemplateDex("ds_pro_guard.dex") ?: return

        val tempDir = Files.createTempDirectory("dspro_v6_polymorphic_test").toFile()
        try {
            val inputCopy = File(tempDir, "poly_input.apk")
            ZipFile(realApk).use { srcZip ->
                ZipOutputStream(FileOutputStream(inputCopy)).use { dstZip ->
                    srcZip.entries().asSequence().forEach { ze ->
                        if (ze.isDirectory) return@forEach
                        dstZip.putNextEntry(ZipEntry(ze.name))
                        srcZip.getInputStream(ze).use { it.copyTo(dstZip) }
                        dstZip.closeEntry()
                    }
                    dstZip.putNextEntry(ZipEntry("assets/secret_endpoint.json"))
                    dstZip.write("""{"endpoint":"https://vault.v6.example/api"}""".toByteArray(Charsets.UTF_8))
                    dstZip.closeEntry()
                }
            }

            val out1 = File(tempDir, "poly_out_1.apk")
            val out2 = File(tempDir, "poly_out_2.apk")
            val analysis = sampleApk(inputCopy.absolutePath).copy(packageName = "com.dspro.protection")
            val config = ProtectionConfig(
                detectRoot = true,
                detectDebugger = true,
                antiTampering = true,
                antiDump = true,
                dexIntegrityProtection = true,
                dsProDexEncryption = true,
                stringEncryption = true,
                controlFlowObfuscation = true,
                resourceEncryption = true,
                disableDebuggable = true,
                stripDexDebug = true,
            )

            ApkProtectionProcessor.transformApkArchive(inputCopy, out1, analysis, config, guardBytes, coreBytes)
            ApkProtectionProcessor.transformApkArchive(inputCopy, out2, analysis, config, guardBytes, coreBytes)

            assertTrue(ApkProtectionProcessor.verifyOutputApk(out1).first)
            assertTrue(ApkProtectionProcessor.verifyOutputApk(out2).first)

            ZipFile(out1).use { zip1 ->
                ZipFile(out2).use { zip2 ->
                    val dex1Core = zip1.getInputStream(zip1.getEntry("classes.dex")).readBytes()
                    val dex2Core = zip2.getInputStream(zip2.getEntry("classes.dex")).readBytes()
                    val dex1Guard = zip1.getInputStream(zip1.getEntry("classes2.dex")).readBytes()
                    val dex2Guard = zip2.getInputStream(zip2.getEntry("classes2.dex")).readBytes()

                    assertFalse("Core DEX should differ across builds", dex1Core.contentEquals(dex2Core))
                    assertFalse("Guard DEX should differ across builds", dex1Guard.contentEquals(dex2Guard))

                    val seeds1 = extractPolymorphicSeeds(zip1, coreBytes, guardBytes)
                    val seeds2 = extractPolymorphicSeeds(zip2, coreBytes, guardBytes)
                    assertFalse(seeds1.coreSeed.contentEquals(seeds2.coreSeed))
                    assertFalse(seeds1.guardSeed.contentEquals(seeds2.guardSeed))
                    assertFalse(seeds1.resSeed.contentEquals(seeds2.resSeed))
                    assertFalse(seeds1.mixSeed.contentEquals(seeds2.mixSeed))

                    // Both builds decrypt cleanly with their own polymorphic seeds
                    assertTrue(decryptGuardPolicy(zip1, "com.dspro.protection", coreBytes, guardBytes)[0].toInt() > 0)
                    assertTrue(decryptCorePayloads(zip1, "com.dspro.protection", coreBytes, guardBytes).second.isNotEmpty())
                    assertTrue(decryptResourceVault(zip1, "com.dspro.protection", coreBytes, guardBytes).isNotEmpty())
                    assertTrue(decryptCorePayloads(zip2, "com.dspro.protection", coreBytes, guardBytes).second.isNotEmpty())
                    assertTrue(decryptGuardPolicy(zip2, "com.dspro.protection", coreBytes, guardBytes).isNotEmpty())
                    assertTrue(decryptResourceVault(zip2, "com.dspro.protection", coreBytes, guardBytes).isNotEmpty())

                    // Cross-build decryption (using build 1's loader DEXes against build 2's vaults) MUST fail
                    val tempCrossApk = File(tempDir, "cross.apk")
                    ZipOutputStream(FileOutputStream(tempCrossApk)).use { zout ->
                        zip2.entries().asSequence().forEach { ze ->
                            if (ze.isDirectory) return@forEach
                            zout.putNextEntry(ZipEntry(ze.name))
                            val bytes = when (ze.name) {
                                "classes.dex" -> dex1Core
                                "classes2.dex" -> dex1Guard
                                else -> zip2.getInputStream(ze).readBytes()
                            }
                            zout.write(bytes)
                            zout.closeEntry()
                        }
                    }
                    ZipFile(tempCrossApk).use { crossZip ->
                        assertTrue(runCatching { decryptCorePayloads(crossZip, "com.dspro.protection", coreBytes, guardBytes) }.isFailure)
                        assertTrue(runCatching { decryptGuardPolicy(crossZip, "com.dspro.protection", coreBytes, guardBytes) }.isFailure)
                        assertTrue(runCatching { decryptResourceVault(crossZip, "com.dspro.protection", coreBytes, guardBytes) }.isFailure)
                    }

                    // Tampering AndroidManifest.xml by 1 byte MUST break V7 decryption of core, guard, and resource vaults
                    val tamperedManifestApk = File(tempDir, "tampered_manifest.apk")
                    val origManifest = zip1.getInputStream(zip1.getEntry("AndroidManifest.xml")).readBytes()
                    val flippedManifest = origManifest.copyOf().apply {
                        this[this.size - 1] = (this[this.size - 1].toInt() xor 0x01).toByte()
                    }
                    ZipOutputStream(FileOutputStream(tamperedManifestApk)).use { zout ->
                        zip1.entries().asSequence().forEach { ze ->
                            if (ze.isDirectory) return@forEach
                            zout.putNextEntry(ZipEntry(ze.name))
                            val bytes = if (ze.name == "AndroidManifest.xml") flippedManifest else zip1.getInputStream(ze).readBytes()
                            zout.write(bytes)
                            zout.closeEntry()
                        }
                    }
                    ZipFile(tamperedManifestApk).use { tamperedZip ->
                        assertTrue(runCatching { decryptCorePayloads(tamperedZip, "com.dspro.protection", coreBytes, guardBytes) }.isFailure)
                        assertTrue(runCatching { decryptGuardPolicy(tamperedZip, "com.dspro.protection", coreBytes, guardBytes) }.isFailure)
                        assertTrue(runCatching { decryptResourceVault(tamperedZip, "com.dspro.protection", coreBytes, guardBytes) }.isFailure)
                    }

                    // Legacy V5 and V6 formulas MUST fail against V7 resource & guard blobs
                    val resBlob1 = zip1.getInputStream(zip1.getEntry(ApkProtectionProcessor.RESOURCE_VAULT_ASSET)).readBytes()
                    val v5ResAttempt = runCatching {
                        val s = resBlob1.copyOfRange(0, 16)
                        val iv = resBlob1.copyOfRange(16, 28)
                        val sHex = s.joinToString("") { "%02x".format(it) }
                        val k = MessageDigest.getInstance("SHA-256").digest("com.dspro.protection:DSPRO_RES_V1:$sHex".toByteArray(Charsets.UTF_8))
                        Cipher.getInstance("AES/GCM/NoPadding").run {
                            init(Cipher.DECRYPT_MODE, SecretKeySpec(k, "AES"), GCMParameterSpec(128, iv))
                            doFinal(resBlob1, 28, resBlob1.size - 28)
                        }
                    }
                    assertTrue(v5ResAttempt.isFailure)

                    val v6ResAttempt = runCatching {
                        val md = MessageDigest.getInstance("SHA-256")
                        val pkgBytes = "com.dspro.protection".toByteArray(Charsets.UTF_8)
                        md.update(seeds1.mixSeed)
                        md.update(":RM:".toByteArray(Charsets.UTF_8))
                        md.update(pkgBytes)
                        val hm = md.digest()
                        val s = ByteArray(16) { i -> (resBlob1[i].toInt() xor hm[i].toInt()).toByte() }
                        val iv = ByteArray(12) { i -> (resBlob1[16 + i].toInt() xor hm[16 + i].toInt()).toByte() }
                        md.reset()
                        md.update(seeds1.resSeed)
                        md.update(pkgBytes)
                        md.update(seeds1.mixSeed)
                        md.update(s)
                        md.update(":DSPRO_RES_V6:".toByteArray(Charsets.UTF_8))
                        val k = md.digest()
                        Cipher.getInstance("AES/GCM/NoPadding").run {
                            init(Cipher.DECRYPT_MODE, SecretKeySpec(k, "AES"), GCMParameterSpec(128, iv))
                            doFinal(resBlob1, 28, resBlob1.size - 28)
                        }
                    }
                    assertTrue(v6ResAttempt.isFailure)

                    val guardBlob1 = zip1.getInputStream(zip1.getEntry(ApkProtectionProcessor.GUARD_POLICY_ASSET)).readBytes()
                    val v5GuardAttempt = runCatching {
                        val s = guardBlob1.copyOfRange(0, 16)
                        val iv = guardBlob1.copyOfRange(16, 28)
                        val sHex = s.joinToString("") { "%02x".format(it) }
                        val k = MessageDigest.getInstance("SHA-256").digest("com.dspro.protection:DSPRO_GCFG_KEY:$sHex".toByteArray(Charsets.UTF_8))
                        Cipher.getInstance("AES/GCM/NoPadding").run {
                            init(Cipher.DECRYPT_MODE, SecretKeySpec(k, "AES"), GCMParameterSpec(128, iv))
                            doFinal(guardBlob1, 28, guardBlob1.size - 28)
                        }
                    }
                    assertTrue(v5GuardAttempt.isFailure)
                }
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `v7 capture queries include VpnService intent and arsc shield preserves ui keys while masking secrets`() {
        val rawManifest = AxmlManifestPatcher.buildMinimalManifestForTest(
            packageName = "com.v7.capture",
            debuggable = false,
            allowBackup = false,
        )
        val patched = AxmlManifestPatcher.patch(
            rawManifest,
            AxmlPatchOptions(
                injectGuardProvider = true,
                ensureCaptureQueries = true,
                packageName = "com.v7.capture",
            ),
        )
        assertTrue(patched.captureQueriesInjected)
        val intentActions = AxmlManifestPatcher.inspectIntentQueriesForTest(patched.manifestBytes)
        assertTrue(intentActions.contains("android.net.VpnService"))
        val pkgQueries = AxmlManifestPatcher.inspectPlayQueriesForTest(patched.manifestBytes)
        assertTrue(pkgQueries.contains("tech.httptoolkit.android"))
        assertTrue(pkgQueries.contains("com.reqable.android"))

        val repatched = AxmlManifestPatcher.patch(
            patched.manifestBytes,
            AxmlPatchOptions(
                injectGuardProvider = true,
                ensureCaptureQueries = true,
                packageName = "com.v7.capture",
            ),
        )
        assertEquals(intentActions, AxmlManifestPatcher.inspectIntentQueriesForTest(repatched.manifestBytes))
        assertEquals(pkgQueries, AxmlManifestPatcher.inspectPlayQueriesForTest(repatched.manifestBytes))

        val arsc = buildSyntheticArscWithStrings(
            packageName = "com.v7.capture",
            entries = listOf(
                "login_hint" to "Enter https:// or email",
                "server_error" to "Connection failed",
                "mongo_dsn" to "mongodb+srv://admin:pass@cluster.mongodb.net/prod",
                "stripe_live" to "sk_live_51N9a8b7c6d5e4f3g2h1",
                "supabase_url" to "https://xyzcompany.supabase.co/rest/v1",
            ),
        )
        val redactRes = ArscSecretShield.redactSensitiveStrings(arsc)
        assertEquals(3, redactRes.redactedCount)
        assertTrue(DexPatcher.containsAsciiMarker(redactRes.redactedArscBytes, "Enter https:// or email"))
        assertTrue(DexPatcher.containsAsciiMarker(redactRes.redactedArscBytes, "Connection failed"))
        assertFalse(DexPatcher.containsAsciiMarker(redactRes.redactedArscBytes, "mongodb.net"))
        assertFalse(DexPatcher.containsAsciiMarker(redactRes.redactedArscBytes, "sk_live_"))
        assertFalse(DexPatcher.containsAsciiMarker(redactRes.redactedArscBytes, "supabase.co"))
    }

    @Test
    fun `unnecessary dspro asset files are omitted and benign webview urls stay intact`() {
        val tempDir = Files.createTempDirectory("dspro_omit_assets").toFile()
        try {
            val rawManifest = AxmlManifestPatcher.buildMinimalManifestForTest("com.test.minimal", debuggable = true, allowBackup = true)
            val appDex = buildSyntheticDex(withDebugInfo = false)
            val guardDex = buildSyntheticDex(withDebugInfo = false, descriptor = "Lcom/dspro/guard/DsProGuardProvider;")
            val coreDex = buildSyntheticDex(withDebugInfo = false, descriptor = "Lcom/dspro/core/DsProApplication;")

            val noAssetsApk = File(tempDir, "no_assets.apk")
            ZipOutputStream(FileOutputStream(noAssetsApk)).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(rawManifest)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(appDex)
                zip.closeEntry()
            }

            // 1. disableDebuggable and assistEncrypt on an APK without assets produce zero assets/ entries
            listOf(
                ProtectionConfig(disableDebuggable = true),
                ProtectionConfig(assistEncrypt = true),
            ).forEachIndexed { idx, cfg ->
                val out = File(tempDir, "empty_assets_$idx.apk")
                ApkProtectionProcessor.transformApkArchive(
                    inputFile = noAssetsApk,
                    outputFile = out,
                    analysis = sampleApk(noAssetsApk.absolutePath).copy(packageName = "com.test.minimal"),
                    config = cfg,
                    guardDexBytes = guardDex,
                )
                ZipFile(out).use { zip ->
                    val assetEntries = zip.entries().toList().map { it.name }.filter { it.startsWith("assets/") }
                    assertTrue("Expected zero assets/ entries for $cfg but found $assetEntries", assetEntries.isEmpty())
                }
            }

            // 2. dsProDexEncryption alone emits assets/dspro_core.bin without unnecessary assets/dspro_guard.bin
            val coreOnlyOut = File(tempDir, "core_only.apk")
            ApkProtectionProcessor.transformApkArchive(
                inputFile = noAssetsApk,
                outputFile = coreOnlyOut,
                analysis = sampleApk(noAssetsApk.absolutePath).copy(packageName = "com.test.minimal"),
                config = ProtectionConfig(dsProDexEncryption = true),
                coreDexBytes = coreDex,
                guardDexBytes = guardDex,
            )
            ZipFile(coreOnlyOut).use { zip ->
                assertNotNull(zip.getEntry(ApkProtectionProcessor.coreContainerAssetPath("com.test.minimal")))
                assertNull(zip.getEntry(ApkProtectionProcessor.guardConfigAssetPath("com.test.minimal")))
                assertNull(zip.getEntry(ApkProtectionProcessor.resourceVaultAssetPath("com.test.minimal")))
            }

            // 3. Normal HTML/WebView assets containing https:// remain accessible in assets/ when resource/assist encrypt are off
            val webAssetsApk = File(tempDir, "web_assets.apk")
            val htmlBytes = "<html><script src=\"https://cdn.example.com/app.js\"></script></html>".toByteArray()
            ZipOutputStream(FileOutputStream(webAssetsApk)).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(rawManifest)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(appDex)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("assets/index.html"))
                zip.write(htmlBytes)
                zip.closeEntry()
            }
            val webProtectedOut = File(tempDir, "web_protected.apk")
            ApkProtectionProcessor.transformApkArchive(
                inputFile = webAssetsApk,
                outputFile = webProtectedOut,
                analysis = sampleApk(webAssetsApk.absolutePath).copy(packageName = "com.test.minimal"),
                config = ProtectionConfig(antiTampering = true),
                guardDexBytes = guardDex,
            )
            ZipFile(webProtectedOut).use { zip ->
                val htmlEntry = zip.getEntry("assets/index.html")
                assertNotNull(htmlEntry)
                val readHtml = zip.getInputStream(htmlEntry).use { it.readBytes() }
                assertArrayEquals(htmlBytes, readHtml)
            }

            // 4. ArscSecretShield keeps normal https:// UI URLs intact while redacting Firebase/cloud secrets
            val arsc = buildSyntheticArscWithStrings(
                packageName = "com.test.minimal",
                entries = listOf(
                    "privacy_url" to "https://example.com/privacy",
                    "font_css" to "https://fonts.googleapis.com/css2?family=Inter",
                    "firebase_db" to "https://my-prod-app.firebaseio.com",
                ),
            )
            val redactRes = ArscSecretShield.redactSensitiveStrings(arsc)
            assertEquals(1, redactRes.redactedCount)
            assertTrue(DexPatcher.containsAsciiMarker(redactRes.redactedArscBytes, "https://example.com/privacy"))
            assertTrue(DexPatcher.containsAsciiMarker(redactRes.redactedArscBytes, "fonts.googleapis.com"))
            assertFalse(DexPatcher.containsAsciiMarker(redactRes.redactedArscBytes, "firebaseio.com"))
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `secret config and telemetry sealing runs only inside modified guard and not under other toggles`() {
        val tempDir = Files.createTempDirectory("dspro_isolation_test").toFile()
        try {
            val entries = listOf(
                "app_name" to "Isolated App",
                "firebase_database_url" to "https://isolated-rtdb.firebaseio.com",
                "google_api_key" to "AIzaSyIsolatedKey1234567890",
            )
            val rawArsc = buildSyntheticArscWithStrings("com.isolated.app", entries)
            val inputApk = File(tempDir, "isolated_input.apk")
            val rawManifest = AxmlManifestPatcher.buildMinimalManifestForTest("com.isolated.app", debuggable = true, allowBackup = true)
            val appDex = buildSyntheticDexWithStrings("Lcom/isolated/app/Main;", "hello")
            val coreDex = buildSyntheticDex(withDebugInfo = false, descriptor = "Lcom/dspro/core/DsProApplication;")
            val guardDex = buildSyntheticDex(withDebugInfo = false, descriptor = "Lcom/dspro/guard/DsProGuardProvider;")

            ZipOutputStream(FileOutputStream(inputApk)).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(rawManifest)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(appDex)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("resources.arsc"))
                zip.write(rawArsc)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("META-INF/androidx.core_core.version"))
                zip.write("1.13.1\n".toByteArray())
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("firebase-auth.properties"))
                zip.write("version=22.0\n".toByteArray())
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("google-services.json"))
                zip.write("""{"project_info":{"project_id":"demo"}}""".toByteArray())
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("res/xml/remote_config_defaults.xml"))
                zip.write("""<defaults><entry><key>url</key><value>https://rc.example</value></entry></defaults>""".toByteArray())
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("assets/flutter_assets/.env"))
                zip.write("API_KEY=secret\n".toByteArray())
                zip.closeEntry()
            }

            // Enabling root detection + DEX encryption + assist encryption WITHOUT Modified Guard
            // MUST NOT touch resources.arsc secrets, res/xml, google-services.json, .env, or .version/.properties
            val nonTamperOut = File(tempDir, "no_modified_guard.apk")
            val nonTamperStats = ApkProtectionProcessor.transformApkArchive(
                inputFile = inputApk,
                outputFile = nonTamperOut,
                analysis = sampleApk(inputApk.absolutePath).copy(packageName = "com.isolated.app"),
                config = ProtectionConfig(
                    detectRoot = true,
                    detectDebugger = true,
                    dsProDexEncryption = true,
                    resourceEncryption = true,
                    assistEncrypt = true,
                    antiTampering = false,
                ),
                guardDexBytes = guardDex,
                coreDexBytes = coreDex,
            )

            assertEquals(0, nonTamperStats.redactedArscStringsCount)
            ZipFile(nonTamperOut).use { zip ->
                val outArsc = zip.getInputStream(zip.getEntry("resources.arsc")).readBytes()
                assertArrayEquals(rawArsc, outArsc)
                assertNotNull(zip.getEntry("META-INF/androidx.core_core.version"))
                assertNotNull(zip.getEntry("firebase-auth.properties"))
                assertNotNull(zip.getEntry("google-services.json"))
                assertNotNull(zip.getEntry("res/xml/remote_config_defaults.xml"))
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `modified guard preserves manifest referenced resources benign xml lottie json ui prose and attaches arsc to vault`() {
        val tempDir = Files.createTempDirectory("dspro_guard_compat_test").toFile()
        try {
            val entries = listOf(
                "app_name" to "Compat App",
                "admob_app_id" to "ca-app-pub-3940256099942544~3347511713",
                "notification_channel_name" to "Order Updates",
                "forgot_password_hint" to "Forgot your password? Tap here to reset.",
                "firebase_database_url" to "https://compat-rtdb.firebaseio.com",
                "emoji_label" to "🔒 Protected",
            )
            val rawArsc = buildSyntheticArscWithStrings("com.compat.app", entries)
            // Build manifest with android:icon / meta-data @string/admob_app_id (resId 0x7f010001)
            val baseManifest = AxmlManifestPatcher.buildMinimalManifestForTest("com.compat.app", debuggable = false, allowBackup = true)
            // Inject a TYPE_REFERENCE check directly against ArscSecretShield + AxmlManifestPatcher
            // Entry 1 ("admob_app_id") in buildSyntheticArscWithStrings has pkgId=0x7f, typeId=1, entryIdx=1 -> 0x7f010001
            val protectedIds = setOf(0x7f010001)
            val redactRes = ArscSecretShield.redactSensitiveStrings(rawArsc, protectedResourceIds = protectedIds)
            assertEquals(1, redactRes.redactedCount)
            assertTrue(DexPatcher.containsAsciiMarker(redactRes.redactedArscBytes, "ca-app-pub-3940256099942544~3347511713"))
            assertTrue(DexPatcher.containsAsciiMarker(redactRes.redactedArscBytes, "Order Updates"))
            assertTrue(DexPatcher.containsAsciiMarker(redactRes.redactedArscBytes, "Forgot your password? Tap here to reset."))
            assertFalse(DexPatcher.containsAsciiMarker(redactRes.redactedArscBytes, "compat-rtdb.firebaseio.com"))

            // Also verify benign res/xml/settings.xml & res/raw/lottie_anim.json stay in APK
            // while res/xml/remote_config_defaults.xml + resources.arsc enter dspro_res.bin even with 0 ARSC redactions
            val arscNoSecrets = buildSyntheticArscWithStrings(
                packageName = "com.compat.app",
                entries = listOf("app_name" to "Compat App"),
            )
            val inputApk = File(tempDir, "compat_input.apk")
            val appDex = buildSyntheticDexWithStrings("Lcom/compat/app/Main;", "ok")
            val guardDex = buildSyntheticDex(withDebugInfo = false, descriptor = "Lcom/dspro/guard/DsProGuardProvider;")
            val lottieBytes = """{"v":"5.7.4","nm":"loader","layers":[]}""".toByteArray(Charsets.UTF_8)
            val settingsXml = "<PreferenceScreen/>".toByteArray(Charsets.UTF_8)
            val remoteCfgXml = "<defaults><entry><key>endpoint</key><value>https://api.compat.example</value></entry></defaults>".toByteArray(Charsets.UTF_8)

            ZipOutputStream(FileOutputStream(inputApk)).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(baseManifest)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(appDex)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("resources.arsc"))
                zip.write(arscNoSecrets)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("res/xml/settings.xml"))
                zip.write(settingsXml)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("res/raw/lottie_anim.json"))
                zip.write(lottieBytes)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("res/xml/remote_config_defaults.xml"))
                zip.write(remoteCfgXml)
                zip.closeEntry()
            }

            val outApk = File(tempDir, "compat_out.apk")
            val stats = ApkProtectionProcessor.transformApkArchive(
                inputFile = inputApk,
                outputFile = outApk,
                analysis = sampleApk(inputApk.absolutePath).copy(packageName = "com.compat.app"),
                config = ProtectionConfig(antiTampering = true),
                guardDexBytes = guardDex,
            )
            assertEquals(0, stats.redactedArscStringsCount)
            ZipFile(outApk).use { outZip ->
                assertNotNull(outZip.getEntry("res/xml/settings.xml"))
                assertNotNull(outZip.getEntry("res/raw/lottie_anim.json"))
                assertTrue(outZip.getEntry("res/xml/remote_config_defaults.xml") == null)
                val vault = decryptResourceVault(outZip, "com.compat.app")
                assertArrayEquals(arscNoSecrets, vault["resources.arsc"])
                assertArrayEquals(remoteCfgXml, vault["res/xml/remote_config_defaults.xml"])
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `compiled core and guard dex target min api 21 and support order-preserving stealth renaming`() {
        val coreBytes = resolveRealTemplateDex("ds_pro_core.dex") ?: return
        val guardBytes = resolveRealTemplateDex("ds_pro_guard.dex") ?: return

        assertEquals("dex\n035\u0000", String(coreBytes, 0, 8, Charsets.US_ASCII))
        assertEquals("dex\n035\u0000", String(guardBytes, 0, 8, Charsets.US_ASCII))
        assertTrue(DexPatcher.isStringAndTypeOrderValid(coreBytes))
        assertTrue(DexPatcher.isStringAndTypeOrderValid(guardBytes))

        val renamedCore = DexPatcher.renameDescriptorsInPlace(
            coreBytes,
            linkedMapOf(
                "com/dspro/core/" to "com/qjvpk/mzxn/",
                "DsProApplication" to "Aa1234567890abcd",
                "DsProComponentFactory" to "Ca1234567890abcdefghi",
                "DsProCoreLoader" to "Ea1234567890abc",
                "DsProHostClassLoader" to "Ga1234567890abcdefgh",
                "ResourceBridgeClassLoader" to "ResourceD1234567890abcdef",
            ),
        )
        val renamedGuard = DexPatcher.renameDescriptorsInPlace(
            guardBytes,
            linkedMapOf(
                "com/dspro/guard/" to "com/wvbnm/kpqrt/",
                "DsProGuardProvider" to "A1234567890abcdefg",
            ),
        )
        assertTrue(DexPatcher.isValidDex(renamedCore))
        assertTrue(DexPatcher.isValidDex(renamedGuard))
        assertTrue(DexPatcher.isStringAndTypeOrderValid(renamedCore))
        assertTrue(DexPatcher.isStringAndTypeOrderValid(renamedGuard))
        assertFalse(DexPatcher.containsAsciiMarker(renamedCore, "com/dspro/"))
        assertFalse(DexPatcher.containsAsciiMarker(renamedGuard, "com/dspro/"))
        assertFalse(DexPatcher.containsAsciiMarker(renamedCore, "DsPro"))
        assertFalse(DexPatcher.containsAsciiMarker(renamedGuard, "DsPro"))
    }

    @Test
    fun `bindEntryToGuard injects boot hook cleanly on real app-debug dex and stays idempotent`() {
        val candidateApks = listOf(
            File("build/outputs/apk/debug/app-debug.apk"),
            File("app/build/outputs/apk/debug/app-debug.apk"),
        )
        val realApk = candidateApks.firstOrNull { it.exists() } ?: return
        val realGuardDex = resolveRealTemplateDex("ds_pro_guard.dex") ?: return
        val tempDir = Files.createTempDirectory("dspro_guard_entry_bind_test").toFile()
        try {
            val outApk = File(tempDir, "guard_only_bound.apk")
            val stats = ApkProtectionProcessor.transformApkArchive(
                inputFile = realApk,
                outputFile = outApk,
                analysis = sampleApk(realApk.absolutePath).copy(packageName = "com.dspro.protection"),
                config = ProtectionConfig(
                    detectRoot = true,
                    antiTampering = true,
                    dexIntegrityProtection = true,
                    disableDebuggable = true,
                ),
                guardDexBytes = realGuardDex,
            )
            assertTrue(stats.guardProviderInjected)
            assertFalse(stats.coreProtectionInjected)
            assertTrue(ApkProtectionProcessor.verifyOutputApk(outApk).first)

            ZipFile(outApk).use { zip ->
                val outManifest = zip.getInputStream(zip.getEntry("AndroidManifest.xml")).readBytes()
                val providers = AxmlManifestPatcher.inspectProviderNamesForTest(outManifest)
                assertTrue(providers.isNotEmpty())
                val stealthGuard = providers.first()
                assertFalse(stealthGuard == "androidx.startup.InitializationProvider")
                assertTrue(providers.none { it.contains("dspro", ignoreCase = true) })

                val guardLines = decryptGuardPolicy(zip, "com.dspro.protection", null, realGuardDex)
                assertEquals("NONE", guardLines[1])

                val appDexes = zip.entries().asSequence()
                    .filter { it.name.matches(Regex("""classes\d*\.dex""")) }
                    .map { it.name to zip.getInputStream(it).use { s -> s.readBytes() } }
                    .filter { (_, dex) -> DexPatcher.findStatic32ByteArrayByMethodName(dex, "_g0a").isEmpty() }
                    .toList()
                assertTrue(appDexes.isNotEmpty())
                val stealthDesc = "L${stealthGuard.replace('.', '/')};"
                appDexes.forEach { (name, dex) ->
                    assertTrue("$name invalid", DexPatcher.isValidDex(dex))
                    assertTrue("$name bad string/type order", DexPatcher.isStringAndTypeOrderValid(dex))
                }
                val boundAppDex = appDexes.firstOrNull { (_, dex) ->
                    DexPatcher.containsAsciiMarker(dex, stealthDesc)
                }?.second
                assertNotNull("Expected at least one app DEX bound to $stealthDesc", boundAppDex)

                // Idempotent second call leaves DEX structure valid and unchanged
                val candidates = AxmlManifestPatcher.extractEntryClassCandidates(outManifest)
                val (secondPass, ok2) = DexPatcher.bindEntryToGuard(boundAppDex!!, candidates, stealthDesc, "_b")
                assertTrue(ok2)
                assertArrayEquals(boundAppDex, secondPass)
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `stale dexopt baseline profiles are stripped when dex changes and testOnly is cleared`() {
        val tempDir = Files.createTempDirectory("dspro_dexopt_testonly_test").toFile()
        try {
            val baseManifest = AxmlManifestPatcher.buildMinimalManifestForTest("com.testonly.app", debuggable = true, allowBackup = true)
            // First embed a legacy identifier so we also verify removal
            val legacyManifest = AxmlManifestPatcher.patch(
                baseManifest,
                AxmlPatchOptions(
                    protectionIdentifier = AxmlManifestPatcher.PROTECTION_IDENTIFIER_VALUE,
                    packageName = "com.testonly.app",
                ),
            ).manifestBytes
            val inputApk = File(tempDir, "dexopt_input.apk")
            val appDex = buildSyntheticDexWithControlFlow()
            val guardDex = buildSyntheticDex(withDebugInfo = false, descriptor = "Lcom/dspro/guard/DsProGuardProvider;")

            ZipOutputStream(FileOutputStream(inputApk)).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(legacyManifest)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(appDex)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("assets/dexopt/baseline.prof"))
                zip.write(byteArrayOf(0x70, 0x72, 0x6f, 0x00, 1, 2))
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("assets/dexopt/baseline.profm"))
                zip.write(byteArrayOf(0x70, 0x72, 0x6d, 0x00, 3, 4))
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("assets/custom.prof"))
                zip.write(byteArrayOf(9, 8, 7))
                zip.closeEntry()
            }

            // Protection modifying DEX must strip stale baseline.prof/profm, keep assets/custom.prof, and strip legacy identifier
            val outApk = File(tempDir, "dexopt_stripped.apk")
            ApkProtectionProcessor.transformApkArchive(
                inputFile = inputApk,
                outputFile = outApk,
                analysis = sampleApk(inputApk.absolutePath).copy(packageName = "com.testonly.app"),
                config = ProtectionConfig(detectRoot = true, disableDebuggable = true),
                guardDexBytes = guardDex,
            )
            ZipFile(outApk).use { zip ->
                assertNull(zip.getEntry("assets/dexopt/baseline.prof"))
                assertNull(zip.getEntry("assets/dexopt/baseline.profm"))
                assertNotNull(zip.getEntry("assets/custom.prof"))
                val outManifest = zip.getInputStream(zip.getEntry("AndroidManifest.xml")).readBytes()
                assertNull(AxmlManifestPatcher.inspectSecuritySummary(outManifest)?.protectionIdentifier)
                assertFalse(DexPatcher.containsAsciiMarker(outManifest, "DS 专业版"))
            }

            // Protection with NO DEX modification (disableDebuggable only) must preserve assets/dexopt/baseline.prof
            val manifestOnlyOut = File(tempDir, "dexopt_kept.apk")
            ApkProtectionProcessor.transformApkArchive(
                inputFile = inputApk,
                outputFile = manifestOnlyOut,
                analysis = sampleApk(inputApk.absolutePath).copy(packageName = "com.testonly.app"),
                config = ProtectionConfig(disableDebuggable = true),
            )
            ZipFile(manifestOnlyOut).use { zip ->
                assertNotNull(zip.getEntry("assets/dexopt/baseline.prof"))
                assertNotNull(zip.getEntry("assets/dexopt/baseline.profm"))
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }
}





