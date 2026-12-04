package com.example.domain.engine

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.zip.Adler32
import java.util.zip.Deflater

data class DexStripStats(
    val sourceFilesCleared: Int,
    val debugInfosCleared: Int,
)

data class DexCfoStats(
    val methodsScanned: Int,
    val transformedUnits: Int,
)

data class DexStringEncryptResult(
    val encryptedDexBytes: ByteArray,
    val encryptedStringCount: Int,
    val compressedPatchBlob: ByteArray,
)

/**
 * Direct binary Dalvik Executable (.dex) patcher.
 * Supports:
 * - Debug symbol & debug_info_item payload stripping
 * - In-place non-structural ASCII literal string encryption (MUTF-8 / sort-safe)
 * - Verifier-safe Dalvik Control Flow Obfuscation (nop->goto chaining + branch threading)
 */
object DexPatcher {

    private const val NO_INDEX = -1

    fun isValidDex(bytes: ByteArray): Boolean {
        return bytes.size >= 112 &&
            bytes[0] == 'd'.code.toByte() &&
            bytes[1] == 'e'.code.toByte() &&
            bytes[2] == 'x'.code.toByte() &&
            bytes[3] == '\n'.code.toByte()
    }

    fun containsAsciiMarker(dexBytes: ByteArray, marker: String): Boolean {
        val needle = marker.toByteArray(Charsets.UTF_8)
        val nLen = needle.size
        if (nLen == 0 || dexBytes.size < nLen) return false
        val first = needle[0]
        val limit = dexBytes.size - nLen
        var i = 0
        while (i <= limit) {
            if (dexBytes[i] == first) {
                var j = 1
                while (j < nLen && dexBytes[i + j] == needle[j]) {
                    j++
                }
                if (j == nLen) return true
            }
            i++
        }
        return false
    }

    fun stripDebugInfo(dexBytes: ByteArray): Pair<ByteArray, DexStripStats> {
        if (!isValidDex(dexBytes)) {
            return dexBytes to DexStripStats(0, 0)
        }

        val out = dexBytes.copyOf()
        val buf = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
        val classDefsSize = buf.getInt(96)
        val classDefsOff = buf.getInt(100)

        if (classDefsSize <= 0 || classDefsOff <= 0 || classDefsOff + classDefsSize * 32 > out.size) {
            return dexBytes to DexStripStats(0, 0)
        }

        val dataSize = buf.getInt(104)
        val dataOff = buf.getInt(108)
        val dataEnd = if (dataOff > 0 && dataSize > 0) minOf(out.size, dataOff + dataSize) else out.size

        var sourceFilesCleared = 0
        var debugInfosCleared = 0
        val debugItemOffsets = LinkedHashSet<Int>()

        for (i in 0 until classDefsSize) {
            val itemOff = classDefsOff + i * 32
            val sourceFileIdx = buf.getInt(itemOff + 16)
            if (sourceFileIdx != NO_INDEX) {
                buf.putInt(itemOff + 16, NO_INDEX)
                sourceFilesCleared++
            }

            val classDataOff = buf.getInt(itemOff + 24)
            if (classDataOff > 0 && classDataOff < out.size) {
                debugInfosCleared += clearClassDataMethodDebugOffsets(out, buf, classDataOff, debugItemOffsets)
            }
        }

        for (debugOff in debugItemOffsets) {
            if (debugOff >= dataOff && debugOff < dataEnd) {
                wipeDebugInfoItem(out, debugOff, dataEnd)
            }
        }

        if (sourceFilesCleared > 0 || debugInfosCleared > 0) {
            recomputeDexChecksums(out, buf)
        }

        return out to DexStripStats(sourceFilesCleared, debugInfosCleared)
    }

    /**
     * Encrypts non-structural printable ASCII DEX string_data_item entries in-place with a
     * per-DEX SHA-256 high-bit keystream (guaranteed non-zero ciphertext so MUTF-8 null
     * terminators and string lengths stay exact). Returns a deflated patch list of
     * (stringDataOffset, byteLength) pairs for fast runtime in-memory restoration before
     * ART InMemoryDexClassLoader verification.
     */
    fun encryptLiteralStrings(dexBytes: ByteArray, stringKey: ByteArray): DexStringEncryptResult {
        if (!isValidDex(dexBytes) || stringKey.isEmpty()) {
            return DexStringEncryptResult(dexBytes, 0, ByteArray(0))
        }

        val out = dexBytes.copyOf()
        val buf = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)

        val stringIdsSize = buf.getInt(56)
        val stringIdsOff = buf.getInt(60)
        if (stringIdsSize <= 0 || stringIdsOff <= 0 || stringIdsOff + stringIdsSize * 4 > out.size) {
            return DexStringEncryptResult(dexBytes, 0, ByteArray(0))
        }

        val protectedStringIndices = BooleanArray(stringIdsSize)

        // 1. Protect type descriptors
        val typeIdsSize = buf.getInt(64)
        val typeIdsOff = buf.getInt(68)
        if (typeIdsSize > 0 && typeIdsOff > 0 && typeIdsOff + typeIdsSize * 4 <= out.size) {
            for (i in 0 until typeIdsSize) {
                val sIdx = buf.getInt(typeIdsOff + i * 4)
                if (sIdx in 0 until stringIdsSize) protectedStringIndices[sIdx] = true
            }
        }

        // 2. Protect proto shorty descriptors
        val protoIdsSize = buf.getInt(72)
        val protoIdsOff = buf.getInt(76)
        if (protoIdsSize > 0 && protoIdsOff > 0 && protoIdsOff + protoIdsSize * 12 <= out.size) {
            for (i in 0 until protoIdsSize) {
                val sIdx = buf.getInt(protoIdsOff + i * 12)
                if (sIdx in 0 until stringIdsSize) protectedStringIndices[sIdx] = true
            }
        }

        // 3. Protect field names
        val fieldIdsSize = buf.getInt(80)
        val fieldIdsOff = buf.getInt(84)
        if (fieldIdsSize > 0 && fieldIdsOff > 0 && fieldIdsOff + fieldIdsSize * 8 <= out.size) {
            for (i in 0 until fieldIdsSize) {
                val sIdx = buf.getInt(fieldIdsOff + i * 8 + 4)
                if (sIdx in 0 until stringIdsSize) protectedStringIndices[sIdx] = true
            }
        }

        // 4. Protect method names
        val methodIdsSize = buf.getInt(88)
        val methodIdsOff = buf.getInt(92)
        if (methodIdsSize > 0 && methodIdsOff > 0 && methodIdsOff + methodIdsSize * 8 <= out.size) {
            for (i in 0 until methodIdsSize) {
                val sIdx = buf.getInt(methodIdsOff + i * 8 + 4)
                if (sIdx in 0 until stringIdsSize) protectedStringIndices[sIdx] = true
            }
        }

        // 5. Protect class_defs source_file_idx
        val classDefsSize = buf.getInt(96)
        val classDefsOff = buf.getInt(100)
        if (classDefsSize > 0 && classDefsOff > 0 && classDefsOff + classDefsSize * 32 <= out.size) {
            for (i in 0 until classDefsSize) {
                val sIdx = buf.getInt(classDefsOff + i * 32 + 16)
                if (sIdx in 0 until stringIdsSize) protectedStringIndices[sIdx] = true
            }
        }

        val protectedOffsets = HashSet<Int>()
        for (idx in 0 until stringIdsSize) {
            if (protectedStringIndices[idx]) {
                val itemOff = buf.getInt(stringIdsOff + idx * 4)
                if (itemOff > 0) protectedOffsets.add(itemOff)
            }
        }

        val strWords = deriveStringStreamWords(stringKey)
        val seenDataOffsets = HashSet<Int>()
        var patchOffsets = IntArray(1024)
        var patchLengths = IntArray(1024)
        var patchCount = 0

        for (idx in 0 until stringIdsSize) {
            if (protectedStringIndices[idx]) continue
            val itemOff = buf.getInt(stringIdsOff + idx * 4)
            if (itemOff <= 0 || itemOff >= out.size || !protectedOffsets.add(itemOff)) continue

            val utf16Res = readUleb128(out, itemOff, out.size)
            val utf16Len = utf16Res.value
            val dataStart = utf16Res.nextPos
            if (utf16Len < 2 || dataStart + 2 >= out.size) continue
            if (!seenDataOffsets.add(dataStart)) continue

            // Scan exact MUTF-8 byte length up to null terminator (up to 65535 bytes)
            val maxScan = minOf(out.size, dataStart + 65536)
            var scanPos = dataStart
            while (scanPos < maxScan && out[scanPos].toInt() != 0) {
                scanPos++
            }
            if (scanPos >= maxScan || out[scanPos].toInt() != 0) continue
            val byteLen = scanPos - dataStart
            if (byteLen < 2 || byteLen > 65535) continue

            applyAsciiStreamXorWords(out, dataStart, byteLen, strWords[0], strWords[1], strWords[2], strWords[3])
            if (patchCount == patchOffsets.size) {
                patchOffsets = patchOffsets.copyOf(patchCount * 2)
                patchLengths = patchLengths.copyOf(patchCount * 2)
            }
            patchOffsets[patchCount] = dataStart
            patchLengths[patchCount] = byteLen
            patchCount++
        }
        strWords.fill(0L)

        if (patchCount == 0) {
            return DexStringEncryptResult(dexBytes, 0, ByteArray(0))
        }

        val rawPatch = ByteArrayOutputStream(patchCount * 6 + 4)
        DataOutputStream(rawPatch).use { dos ->
            dos.writeInt(patchCount)
            for (i in 0 until patchCount) {
                dos.writeInt(patchOffsets[i])
                dos.writeShort(patchLengths[i])
            }
            dos.flush()
        }

        val deflater = Deflater(4)
        val deflatedPatch = ByteArrayOutputStream()
        try {
            val rawBytes = rawPatch.toByteArray()
            deflater.setInput(rawBytes)
            deflater.finish()
            val bufChunk = ByteArray(4096)
            while (!deflater.finished()) {
                val n = deflater.deflate(bufChunk)
                if (n <= 0) break
                deflatedPatch.write(bufChunk, 0, n)
            }
        } finally {
            deflater.end()
        }

        return DexStringEncryptResult(
            encryptedDexBytes = out,
            encryptedStringCount = patchCount,
            compressedPatchBlob = deflatedPatch.toByteArray(),
        )
    }

    fun deriveStringStreamWords(key: ByteArray): LongArray {
        val k = if (key.size >= 32) key else MessageDigest.getInstance("SHA-256").digest(key)
        return longArrayOf(
            readBeLong(k, 0),
            readBeLong(k, 8),
            readBeLong(k, 16),
            readBeLong(k, 24),
        )
    }

    /**
     * Fast symmetric high-bit stream transform matching DsProCoreLoader.unlockStringTable():
     * every mask byte has bit 7 set (0x80..0xFF), so printable ASCII (0x20..0x7E) never
     * XORs to 0x00 and preserves MUTF-8 null termination.
     */
    @Suppress("UNUSED_PARAMETER")
    fun applyAsciiStreamXor(
        bytes: ByteArray,
        offset: Int,
        length: Int,
        key: ByteArray,
        sha256: MessageDigest = MessageDigest.getInstance("SHA-256"),
        metaBuf: ByteArray = ByteArray(6),
        block: ByteArray = ByteArray(32),
    ) {
        val words = deriveStringStreamWords(key)
        applyAsciiStreamXorWords(bytes, offset, length, words[0], words[1], words[2], words[3])
        words.fill(0L)
    }

    fun applyAsciiStreamXorWords(
        bytes: ByteArray,
        offset: Int,
        length: Int,
        k0: Long,
        k1: Long,
        k2: Long,
        k3: Long,
    ) {
        val c1 = 0x9E3779B97F4A7C15UL.toLong()
        val c2 = 0xBF58476D1CE4E5B9UL.toLong()
        val c3 = 0x94D049BB133111EBUL.toLong()

        val metaMix = ((offset.toLong() and 0xFFFFFFFFL) shl 24) xor ((length.toLong() and 0xFFFFL) shl 8) xor 0xA5L
        var s0 = k0 xor metaMix
        var s1 = k1 xor (metaMix * c1)
        var s2 = k2 xor (offset.toLong() * c2)
        var s3 = k3 xor (length.toLong() * c3)

        var i = 0
        while (i < length) {
            s0 += c1
            var z = s0
            s1 = java.lang.Long.rotateLeft(s1, 17) xor s2
            z = z xor s1
            s2 += s3
            s3 = java.lang.Long.rotateLeft(s3, 45) xor z
            z = (z xor (z ushr 30)) * c2
            z = (z xor (z ushr 27)) * c3
            z = z xor (z ushr 31)

            val chunk = minOf(8, length - i)
            for (b in 0 until chunk) {
                val mask = (((z ushr (b * 8)) and 0x7FL).toInt()) or 0x80
                val pos = offset + i + b
                bytes[pos] = ((bytes[pos].toInt() and 0xFF) xor mask).toByte()
            }
            i += chunk
        }
    }

    /**
     * Performs 100% ART-verifier-safe Dalvik bytecode control-flow obfuscation in-place:
     * 1) Replaces reachable nop (0x0000) instructions (outside switch/array payloads) with goto +1 (0x0128)
     * 2) Threads branch targets (if-* / goto / goto/16) through downstream unconditional goto chains
     *    to scramble static CFG edges without altering code_item sizes, map_list, or execution semantics.
     */
    fun obfuscateControlFlow(dexBytes: ByteArray): Pair<ByteArray, DexCfoStats> {
        if (!isValidDex(dexBytes)) {
            return dexBytes to DexCfoStats(0, 0)
        }

        val out = dexBytes.copyOf()
        val buf = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
        val classDefsSize = buf.getInt(96)
        val classDefsOff = buf.getInt(100)
        if (classDefsSize <= 0 || classDefsOff <= 0 || classDefsOff + classDefsSize * 32 > out.size) {
            return dexBytes to DexCfoStats(0, 0)
        }

        val visitedCodeOffsets = HashSet<Int>()
        var methodsScanned = 0
        var transformedUnits = 0

        for (i in 0 until classDefsSize) {
            val itemOff = classDefsOff + i * 32
            val classDataOff = buf.getInt(itemOff + 24)
            if (classDataOff <= 0 || classDataOff >= out.size) continue

            var pos = classDataOff
            val staticFields = readUleb128(out, pos).also { pos = it.nextPos }.value
            val instanceFields = readUleb128(out, pos).also { pos = it.nextPos }.value
            val directMethods = readUleb128(out, pos).also { pos = it.nextPos }.value
            val virtualMethods = readUleb128(out, pos).also { pos = it.nextPos }.value

            val totalFields = staticFields + instanceFields
            for (f in 0 until totalFields) {
                pos = readUleb128(out, pos).nextPos
                pos = readUleb128(out, pos).nextPos
            }

            val totalMethods = directMethods + virtualMethods
            for (m in 0 until totalMethods) {
                pos = readUleb128(out, pos).nextPos
                pos = readUleb128(out, pos).nextPos
                val codeOffRes = readUleb128(out, pos)
                pos = codeOffRes.nextPos
                val codeOff = codeOffRes.value
                if (codeOff > 0 && codeOff + 16 <= out.size && visitedCodeOffsets.add(codeOff)) {
                    methodsScanned++
                    transformedUnits += obfuscateMethodCodeItem(out, buf, codeOff)
                }
            }
        }

        if (transformedUnits > 0) {
            recomputeDexChecksums(out, buf)
        }
        return out to DexCfoStats(methodsScanned, transformedUnits)
    }

    private fun obfuscateMethodCodeItem(bytes: ByteArray, buf: ByteBuffer, codeOff: Int): Int {
        val insnsSize = buf.getInt(codeOff + 12)
        val insnsByteOff = codeOff + 16
        if (insnsSize <= 1 || insnsByteOff + insnsSize * 2 > bytes.size) return 0

        val units = ShortArray(insnsSize) { idx -> buf.getShort(insnsByteOff + idx * 2) }
        val payloadMask = BooleanArray(insnsSize)
        val payloadStarts = HashSet<Int>()

        // Pass 1: discover all 31t payloads (packed-switch, sparse-switch, fill-array-data)
        var pc = 0
        while (pc < insnsSize) {
            val unit = units[pc].toInt() and 0xFFFF
            if (unit == 0x0100 || unit == 0x0200 || unit == 0x0300) {
                val pWidth = payloadCodeUnits(units, pc)
                if (pWidth <= 0 || pc + pWidth > insnsSize) break
                payloadStarts += pc
                for (k in pc until (pc + pWidth)) payloadMask[k] = true
                pc += pWidth
                continue
            }
            val op = unit and 0xFF
            val width = dalvikInsnWidth(op)
            if (pc + width > insnsSize) break
            if ((op == 0x26 || op == 0x2b || op == 0x2c) && pc + 2 < insnsSize) {
                val rel = (units[pc + 1].toInt() and 0xFFFF) or (units[pc + 2].toInt() shl 16)
                val target = pc + rel
                if (target in 0 until insnsSize) {
                    payloadStarts += target
                    val pw = payloadCodeUnits(units, target)
                    if (pw > 0 && target + pw <= insnsSize) {
                        for (k in target until (target + pw)) payloadMask[k] = true
                    }
                }
            }
            pc += width
        }

        // Pass 2: collect valid instruction starts
        val validStarts = BooleanArray(insnsSize)
        val protectedBranchBoundary = BooleanArray(insnsSize + 1)
        pc = 0
        while (pc < insnsSize) {
            if (payloadMask[pc]) {
                pc++
                continue
            }
            validStarts[pc] = true
            val width = dalvikInsnWidth(units[pc].toInt() and 0xFF)
            if (pc + width > insnsSize) break
            pc += width
        }

        // Collect all try/catch boundaries and existing branch/switch targets so trampoline flips never split a branch target
        val triesSize = buf.getShort(codeOff + 6).toInt() and 0xFFFF
        if (triesSize > 0) {
            val triesOff = insnsByteOff + insnsSize * 2 + (if ((insnsSize and 1) != 0) 2 else 0)
            if (triesOff + triesSize * 8 <= bytes.size) {
                for (t in 0 until triesSize) {
                    val startAddr = buf.getInt(triesOff + t * 8)
                    val insnCount = buf.getShort(triesOff + t * 8 + 4).toInt() and 0xFFFF
                    if (startAddr in 0..insnsSize) protectedBranchBoundary[startAddr] = true
                    val endAddr = startAddr + insnCount
                    if (endAddr in 0..insnsSize) protectedBranchBoundary[endAddr] = true
                }
                val handlersOff = triesOff + triesSize * 8
                if (handlersOff < bytes.size) {
                    val hListCount = readUleb128(bytes, handlersOff)
                    var hPos = hListCount.nextPos
                    for (h in 0 until hListCount.value) {
                        if (hPos >= bytes.size) break
                        val slebSz = readSleb128(bytes, hPos)
                        hPos = slebSz.nextPos
                        val pairCount = kotlin.math.abs(slebSz.value)
                        for (p in 0 until pairCount) {
                            if (hPos >= bytes.size) break
                            hPos = readUleb128(bytes, hPos).nextPos
                            if (hPos >= bytes.size) break
                            val addrRes = readUleb128(bytes, hPos)
                            hPos = addrRes.nextPos
                            if (addrRes.value in 0..insnsSize) protectedBranchBoundary[addrRes.value] = true
                        }
                        if (slebSz.value <= 0 && hPos < bytes.size) {
                            val catchAllRes = readUleb128(bytes, hPos)
                            hPos = catchAllRes.nextPos
                            if (catchAllRes.value in 0..insnsSize) protectedBranchBoundary[catchAllRes.value] = true
                        }
                    }
                }
            }
        }

        pc = 0
        while (pc < insnsSize) {
            if (payloadMask[pc]) {
                pc++
                continue
            }
            val unit = units[pc].toInt() and 0xFFFF
            val op = unit and 0xFF
            val width = dalvikInsnWidth(op)
            if (pc + width > insnsSize) break
            when {
                op == 0x28 -> {
                    val tgt = pc + (units[pc].toInt() shr 8)
                    if (tgt in 0..insnsSize) protectedBranchBoundary[tgt] = true
                }
                op == 0x29 || op in 0x32..0x3d -> {
                    if (pc + 1 < insnsSize) {
                        val tgt = pc + units[pc + 1].toInt()
                        if (tgt in 0..insnsSize) protectedBranchBoundary[tgt] = true
                    }
                }
                op == 0x2a -> {
                    if (pc + 2 < insnsSize) {
                        val tgt = pc + ((units[pc + 1].toInt() and 0xFFFF) or (units[pc + 2].toInt() shl 16))
                        if (tgt in 0..insnsSize) protectedBranchBoundary[tgt] = true
                    }
                }
                (op == 0x2b || op == 0x2c) && pc + 2 < insnsSize -> {
                    val pOff = pc + ((units[pc + 1].toInt() and 0xFFFF) or (units[pc + 2].toInt() shl 16))
                    if (pOff in 0 until (insnsSize - 1)) {
                        val ident = units[pOff].toInt() and 0xFFFF
                        val sz = units[pOff + 1].toInt() and 0xFFFF
                        if (ident == 0x0100 && pOff + 4 + sz * 2 <= insnsSize) {
                            for (k in 0 until sz) {
                                val rel = (units[pOff + 4 + k * 2].toInt() and 0xFFFF) or (units[pOff + 5 + k * 2].toInt() shl 16)
                                val tgt = pc + rel
                                if (tgt in 0..insnsSize) protectedBranchBoundary[tgt] = true
                            }
                        } else if (ident == 0x0200 && pOff + 2 + sz * 4 <= insnsSize) {
                            val targetsBase = pOff + 2 + sz * 2
                            for (k in 0 until sz) {
                                val rel = (units[targetsBase + k * 2].toInt() and 0xFFFF) or (units[targetsBase + 1 + k * 2].toInt() shl 16)
                                val tgt = pc + rel
                                if (tgt in 0..insnsSize) protectedBranchBoundary[tgt] = true
                            }
                        }
                    }
                }
            }
            pc += width
        }

        var changed = 0

        // Pass 3A: replace reachable nop (0x0000) with goto +1 (0x0128)
        pc = 0
        while (pc < insnsSize) {
            if (payloadMask[pc]) {
                pc++
                continue
            }
            val unit = units[pc].toInt() and 0xFFFF
            val op = unit and 0xFF
            if (unit == 0x0000 &&
                (pc + 1) < insnsSize &&
                !payloadMask[pc + 1] &&
                !payloadStarts.contains(pc + 1) &&
                validStarts[pc + 1] &&
                !(units[pc + 1].toInt() == 0 && (pc + 2) < insnsSize && !payloadMask[pc + 2] && payloadStarts.contains(pc + 2))
            ) {
                units[pc] = 0x0128.toShort()
                buf.putShort(insnsByteOff + pc * 2, units[pc])
                if (!protectedBranchBoundary[pc + 1]) protectedBranchBoundary[pc + 1] = true
                changed++
            }
            val width = dalvikInsnWidth(op)
            if (pc + width > insnsSize) break
            pc += width
        }

        // Pass 3B: conditional branch polarity inversion + trampoline flip (if-cc +3; goto +T -> if-!cc +(2+T); goto +1)
        pc = 0
        while (pc < insnsSize) {
            if (payloadMask[pc]) {
                pc++
                continue
            }
            val unit = units[pc].toInt() and 0xFFFF
            val op = unit and 0xFF
            val width = dalvikInsnWidth(op)
            if (pc + width > insnsSize) break

            if (op in 0x32..0x3d && (pc + 2) < insnsSize) {
                val ifRel = units[pc + 1].toInt()
                val nextPc = pc + 2
                if (!payloadMask[nextPc] && validStarts[nextPc] && !protectedBranchBoundary[nextPc]) {
                    val nextUnit = units[nextPc].toInt() and 0xFFFF
                    val nextOp = nextUnit and 0xFF
                    if (ifRel == 3 && nextOp == 0x28) {
                        val gotoRel = units[nextPc].toInt() shr 8
                        val skipTarget = nextPc + 1
                        val falseTarget = nextPc + gotoRel
                        val invertedRel = falseTarget - pc
                        if (gotoRel != 1 &&
                            skipTarget in 0 until insnsSize &&
                            validStarts[skipTarget] &&
                            !payloadMask[skipTarget] &&
                            falseTarget in 0 until insnsSize &&
                            validStarts[falseTarget] &&
                            !payloadMask[falseTarget] &&
                            invertedRel in -32768..32767 &&
                            invertedRel != 0 &&
                            invertedRel != 2
                        ) {
                            val invertedOp = op xor 1
                            units[pc] = ((unit and 0xFF00) or invertedOp).toShort()
                            units[pc + 1] = invertedRel.toShort()
                            units[nextPc] = 0x0128.toShort()
                            buf.putShort(insnsByteOff + pc * 2, units[pc])
                            buf.putShort(insnsByteOff + (pc + 1) * 2, units[pc + 1])
                            buf.putShort(insnsByteOff + nextPc * 2, units[nextPc])
                            protectedBranchBoundary[falseTarget] = true
                            protectedBranchBoundary[skipTarget] = true
                            changed += 2
                        }
                    } else if (ifRel == 4 && nextOp == 0x29 && (nextPc + 1) < insnsSize) {
                        val gotoRel16 = units[nextPc + 1].toInt()
                        val skipTarget = nextPc + 2
                        val falseTarget = nextPc + gotoRel16
                        val invertedRel = falseTarget - pc
                        if (gotoRel16 != 2 &&
                            skipTarget in 0 until insnsSize &&
                            validStarts[skipTarget] &&
                            !payloadMask[skipTarget] &&
                            falseTarget in 0 until insnsSize &&
                            validStarts[falseTarget] &&
                            !payloadMask[falseTarget] &&
                            invertedRel in -32768..32767 &&
                            invertedRel != 0 &&
                            invertedRel != 2
                        ) {
                            val invertedOp = op xor 1
                            units[pc] = ((unit and 0xFF00) or invertedOp).toShort()
                            units[pc + 1] = invertedRel.toShort()
                            units[nextPc + 1] = 2.toShort()
                            buf.putShort(insnsByteOff + pc * 2, units[pc])
                            buf.putShort(insnsByteOff + (pc + 1) * 2, units[pc + 1])
                            buf.putShort(insnsByteOff + (nextPc + 1) * 2, units[nextPc + 1])
                            protectedBranchBoundary[falseTarget] = true
                            protectedBranchBoundary[skipTarget] = true
                            changed += 2
                        }
                    }
                }
            }
            pc += width
        }

        // Pass 3C: thread conditional/unconditional branch targets across goto trampolines
        pc = 0
        while (pc < insnsSize) {
            if (payloadMask[pc]) {
                pc++
                continue
            }
            val unit = units[pc].toInt() and 0xFFFF
            val op = unit and 0xFF
            val width = dalvikInsnWidth(op)
            if (pc + width > insnsSize) break

            when {
                op == 0x28 -> { // goto +AA (8-bit)
                    val signedAA = units[pc].toInt() shr 8
                    val target = pc + signedAA
                    val hopped = resolveGotoChain(units, validStarts, payloadMask, target, pc)
                    if (hopped != target && hopped != pc) {
                        val newRel = hopped - pc
                        if (newRel in -128..127) {
                            units[pc] = (((newRel and 0xFF) shl 8) or 0x28).toShort()
                            buf.putShort(insnsByteOff + pc * 2, units[pc])
                            changed++
                        }
                    }
                }
                op == 0x29 || op in 0x32..0x3d -> { // goto/16 or if-* / if-*z (16-bit at pc+1)
                    if (pc + 1 < insnsSize) {
                        val signedRel = units[pc + 1].toInt()
                        val target = pc + signedRel
                        val hopped = resolveGotoChain(units, validStarts, payloadMask, target, pc)
                        if (hopped != target && hopped != pc) {
                            val newRel = hopped - pc
                            if (newRel in -32768..32767) {
                                units[pc + 1] = newRel.toShort()
                                buf.putShort(insnsByteOff + (pc + 1) * 2, units[pc + 1])
                                changed++
                            }
                        }
                    }
                }
                op == 0x2a -> { // goto/32 (32-bit at pc+1..pc+2)
                    if (pc + 2 < insnsSize) {
                        val signedRel = (units[pc + 1].toInt() and 0xFFFF) or (units[pc + 2].toInt() shl 16)
                        val target = pc + signedRel
                        val hopped = resolveGotoChain(units, validStarts, payloadMask, target, pc)
                        if (hopped != target && hopped != pc) {
                            val newRel = hopped - pc
                            units[pc + 1] = (newRel and 0xFFFF).toShort()
                            units[pc + 2] = (newRel ushr 16).toShort()
                            buf.putShort(insnsByteOff + (pc + 1) * 2, units[pc + 1])
                            buf.putShort(insnsByteOff + (pc + 2) * 2, units[pc + 2])
                            changed++
                        }
                    }
                }
            }
            pc += width
        }

        return changed
    }

    private fun resolveGotoChain(
        units: ShortArray,
        validStarts: BooleanArray,
        payloadMask: BooleanArray,
        initialTarget: Int,
        originPc: Int,
    ): Int {
        var cur = initialTarget
        for (depth in 0 until 8) {
            if (cur !in units.indices || payloadMask[cur] || !validStarts[cur]) break
            val u = units[cur].toInt() and 0xFFFF
            val op = u and 0xFF
            val next = when (op) {
                0x28 -> cur + (units[cur].toInt() shr 8)
                0x29 -> if (cur + 1 < units.size) cur + units[cur + 1].toInt() else break
                0x2a -> if (cur + 2 < units.size) cur + ((units[cur + 1].toInt() and 0xFFFF) or (units[cur + 2].toInt() shl 16)) else break
                else -> break
            }
            if (next == cur || next == originPc || next == initialTarget || next !in units.indices) break
            cur = next
        }
        return cur
    }

    private fun payloadCodeUnits(units: ShortArray, pc: Int): Int {
        if (pc + 1 >= units.size) return 0
        val ident = units[pc].toInt() and 0xFFFF
        val size = units[pc + 1].toInt() and 0xFFFF
        return when (ident) {
            0x0100 -> 4 + size * 2 // packed-switch-payload
            0x0200 -> 2 + size * 4 // sparse-switch-payload
            0x0300 -> { // fill-array-data-payload: elemWidth(1), size(2), data
                if (pc + 3 >= units.size) return 0
                val dataCount = (units[pc + 2].toInt() and 0xFFFF) or ((units[pc + 3].toInt() and 0xFFFF) shl 16)
                val totalBytes = size.toLong() * dataCount.toLong()
                if (totalBytes < 0 || totalBytes > 16 * 1024 * 1024) return 0
                (4 + ((totalBytes + 1) / 2)).toInt()
            }
            else -> 0
        }
    }

    private fun dalvikInsnWidth(op: Int): Int = when (op) {
        0x00, 0x01, 0x04, 0x07 -> 1
        in 0x0a..0x12 -> 1
        0x1d, 0x1e, 0x21, 0x27, 0x28 -> 1
        in 0x3e..0x43 -> 1
        0x73, 0x79, 0x7a -> 1
        in 0x7b..0x8f -> 1
        in 0xb0..0xcf -> 1
        in 0xe3..0xf9 -> 1
        0x18 -> 5
        0xfa, 0xfb -> 4
        0x03, 0x06, 0x09, 0x14, 0x17, 0x1b -> 3
        0x24, 0x25, 0x26, 0x2a, 0x2b, 0x2c -> 3
        in 0x6e..0x72 -> 3
        in 0x74..0x78 -> 3
        0xfc, 0xfd -> 3
        else -> 2
    }

    fun recomputeDexChecksums(dexBytes: ByteArray) {
        if (!isValidDex(dexBytes)) return
        recomputeDexChecksums(dexBytes, ByteBuffer.wrap(dexBytes).order(ByteOrder.LITTLE_ENDIAN))
    }

    private fun recomputeDexChecksums(dexBytes: ByteArray, buf: ByteBuffer) {
        val sha1 = MessageDigest.getInstance("SHA-1").apply {
            update(dexBytes, 32, dexBytes.size - 32)
        }.digest()
        System.arraycopy(sha1, 0, dexBytes, 12, 20)

        val adler = Adler32().apply {
            update(dexBytes, 12, dexBytes.size - 12)
        }.value
        buf.putInt(8, adler.toInt())
    }

    private fun clearClassDataMethodDebugOffsets(
        bytes: ByteArray,
        buf: ByteBuffer,
        startOffset: Int,
        debugItemOffsets: MutableSet<Int>,
    ): Int {
        var pos = startOffset
        val staticFields = readUleb128(bytes, pos).also { pos = it.nextPos }.value
        val instanceFields = readUleb128(bytes, pos).also { pos = it.nextPos }.value
        val directMethods = readUleb128(bytes, pos).also { pos = it.nextPos }.value
        val virtualMethods = readUleb128(bytes, pos).also { pos = it.nextPos }.value

        val totalFields = staticFields + instanceFields
        for (i in 0 until totalFields) {
            pos = readUleb128(bytes, pos).nextPos
            pos = readUleb128(bytes, pos).nextPos
        }

        var cleared = 0
        val totalMethods = directMethods + virtualMethods
        for (i in 0 until totalMethods) {
            pos = readUleb128(bytes, pos).nextPos
            pos = readUleb128(bytes, pos).nextPos
            val codeOffRes = readUleb128(bytes, pos)
            pos = codeOffRes.nextPos
            val codeOff = codeOffRes.value
            if (codeOff > 0 && codeOff + 12 <= bytes.size) {
                val debugInfoOff = buf.getInt(codeOff + 8)
                if (debugInfoOff != 0) {
                    if (debugInfoOff > 0) {
                        debugItemOffsets += debugInfoOff
                    }
                    buf.putInt(codeOff + 8, 0)
                    cleared++
                }
            }
        }
        return cleared
    }

    private fun wipeDebugInfoItem(bytes: ByteArray, start: Int, limit: Int) {
        var pos = start
        pos = readUleb128(bytes, pos, limit).nextPos
        val paramRes = readUleb128(bytes, pos, limit)
        pos = paramRes.nextPos
        val paramCount = paramRes.value
        if (paramCount < 0 || paramCount > 255 || pos >= limit) return
        for (i in 0 until paramCount) {
            pos = readUleb128(bytes, pos, limit).nextPos
            if (pos > limit) return
        }
        var steps = 0
        while (pos < limit && steps < 65536) {
            steps++
            val op = bytes[pos++].toInt() and 0xFF
            when (op) {
                0x00 -> {
                    for (k in start until pos) {
                        bytes[k] = 0
                    }
                    return
                }
                0x01, 0x02, 0x05, 0x06, 0x09 -> {
                    pos = readUleb128(bytes, pos, limit).nextPos
                }
                0x03 -> {
                    pos = readUleb128(bytes, pos, limit).nextPos
                    pos = readUleb128(bytes, pos, limit).nextPos
                    pos = readUleb128(bytes, pos, limit).nextPos
                }
                0x04 -> {
                    pos = readUleb128(bytes, pos, limit).nextPos
                    pos = readUleb128(bytes, pos, limit).nextPos
                    pos = readUleb128(bytes, pos, limit).nextPos
                    pos = readUleb128(bytes, pos, limit).nextPos
                }
                else -> Unit
            }
        }
    }

    fun patchPolymorphicKeySlots(
        dexBytes: ByteArray,
        slotMappings: List<Pair<ByteArray, ByteArray>>,
    ): Pair<ByteArray, Int> {
        if (!isValidDex(dexBytes) || slotMappings.isEmpty()) {
            return dexBytes to 0
        }
        val out = dexBytes.copyOf()
        var patchedSlots = 0
        val header = byteArrayOf(0x00, 0x03, 0x01, 0x00, 0x20, 0x00, 0x00, 0x00)
        for ((sentinel, replacement) in slotMappings) {
            if (sentinel.size != 32 || replacement.size != 32) continue
            val limit = out.size - 40
            var foundSlot = false
            var i = 0x70
            while (i <= limit) {
                var match = true
                for (h in 0 until 8) {
                    if (out[i + h] != header[h]) {
                        match = false
                        break
                    }
                }
                if (match) {
                    for (k in 0 until 32) {
                        if (out[i + 8 + k] != sentinel[k]) {
                            match = false
                            break
                        }
                    }
                }
                if (match) {
                    System.arraycopy(replacement, 0, out, i + 8, 32)
                    foundSlot = true
                    i += 40
                } else {
                    i += 2
                }
            }
            if (foundSlot) patchedSlots++
        }
        if (patchedSlots > 0) {
            recomputeDexChecksums(out)
        }
        return out to patchedSlots
    }

    fun extractStatic32ByteArray(
        dexBytes: ByteArray,
        classDescriptor: String,
        methodName: String,
    ): ByteArray? {
        if (!isValidDex(dexBytes)) return null
        val buf = ByteBuffer.wrap(dexBytes).order(ByteOrder.LITTLE_ENDIAN)
        val stringIdsSize = buf.getInt(56)
        val stringIdsOff = buf.getInt(60)
        val typeIdsSize = buf.getInt(64)
        val typeIdsOff = buf.getInt(68)
        val methodIdsSize = buf.getInt(88)
        val methodIdsOff = buf.getInt(92)
        val classDefsSize = buf.getInt(96)
        val classDefsOff = buf.getInt(100)
        if (stringIdsSize <= 0 || stringIdsOff <= 0 ||
            typeIdsSize <= 0 || typeIdsOff <= 0 ||
            methodIdsSize <= 0 || methodIdsOff <= 0 ||
            classDefsSize <= 0 || classDefsOff <= 0
        ) {
            return null
        }

        fun readString(strIdx: Int): String? {
            if (strIdx !in 0 until stringIdsSize) return null
            val itemOff = buf.getInt(stringIdsOff + strIdx * 4)
            if (itemOff <= 0 || itemOff >= dexBytes.size) return null
            var pos = readUleb128(dexBytes, itemOff, dexBytes.size).nextPos
            val start = pos
            while (pos < dexBytes.size && dexBytes[pos].toInt() != 0) {
                pos++
            }
            if (pos >= dexBytes.size) return null
            return String(dexBytes, start, pos - start, Charsets.UTF_8)
        }

        var targetClassDataOff = 0
        for (i in 0 until classDefsSize) {
            val itemOff = classDefsOff + i * 32
            if (itemOff + 32 > dexBytes.size) break
            val typeIdx = buf.getInt(itemOff)
            if (typeIdx in 0 until typeIdsSize) {
                val strIdx = buf.getInt(typeIdsOff + typeIdx * 4)
                if (readString(strIdx) == classDescriptor) {
                    targetClassDataOff = buf.getInt(itemOff + 24)
                    break
                }
            }
        }
        if (targetClassDataOff <= 0 || targetClassDataOff >= dexBytes.size) return null

        var pos = targetClassDataOff
        val staticFields = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
        val instanceFields = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
        val directMethods = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
        val virtualMethods = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value

        for (i in 0 until (staticFields + instanceFields)) {
            pos = readUleb128(dexBytes, pos).nextPos
            pos = readUleb128(dexBytes, pos).nextPos
        }

        val header = byteArrayOf(0x00, 0x03, 0x01, 0x00, 0x20, 0x00, 0x00, 0x00)
        for (listSize in intArrayOf(directMethods, virtualMethods)) {
            var methodIdx = 0
            for (i in 0 until listSize) {
                val diffRes = readUleb128(dexBytes, pos)
                pos = diffRes.nextPos
                methodIdx += diffRes.value
                pos = readUleb128(dexBytes, pos).nextPos // access_flags
                val codeOffRes = readUleb128(dexBytes, pos)
                pos = codeOffRes.nextPos
                val codeOff = codeOffRes.value

                if (methodIdx in 0 until methodIdsSize && codeOff > 0 && codeOff + 16 <= dexBytes.size) {
                    val nameStrIdx = buf.getInt(methodIdsOff + methodIdx * 8 + 4)
                    if (readString(nameStrIdx) == methodName) {
                        val insnsSize = buf.getInt(codeOff + 12)
                        val insnsStart = codeOff + 16
                        val insnsEnd = minOf(dexBytes.size, insnsStart + insnsSize * 2)
                        var scan = insnsStart
                        while (scan <= insnsEnd - 40) {
                            var match = true
                            for (h in 0 until 8) {
                                if (dexBytes[scan + h] != header[h]) {
                                    match = false
                                    break
                                }
                            }
                            if (match) {
                                return dexBytes.copyOfRange(scan + 8, scan + 40)
                            }
                            scan += 2
                        }
                    }
                }
            }
        }
        return null
    }

    fun polyStreamXor(
        data: ByteArray,
        keyBytes: ByteArray,
        mixSeed: ByteArray,
        iv: ByteArray,
        domain: Int,
    ) {
        if (data.isEmpty()) return
        val sha256 = MessageDigest.getInstance("SHA-256")
        sha256.update(keyBytes)
        sha256.update(mixSeed)
        sha256.update(iv)
        sha256.update((domain and 0xFF).toByte())
        val seed = sha256.digest()

        var s0 = readBeLong(seed, 0)
        var s1 = readBeLong(seed, 8)
        var s2 = readBeLong(seed, 16)
        var s3 = readBeLong(seed, 24)
        seed.fill(0)

        val c1 = 0x9E3779B97F4A7C15UL.toLong()
        val c2 = 0xBF58476D1CE4E5B9UL.toLong()
        val c3 = 0x94D049BB133111EBUL.toLong()

        var idx = 0
        val len = data.size
        while (idx < len) {
            s0 += c1
            var z = s0
            s1 = java.lang.Long.rotateLeft(s1, 17) xor s2
            z = z xor s1
            s2 += s3
            s3 = java.lang.Long.rotateLeft(s3, 45) xor z
            z = (z xor (z ushr 30)) * c2
            z = (z xor (z ushr 27)) * c3
            z = z xor (z ushr 31)

            val chunk = minOf(8, len - idx)
            for (b in 0 until chunk) {
                val shift = b * 8
                val k = ((z ushr shift) and 0xFFL).toInt()
                data[idx + b] = (data[idx + b].toInt() xor k).toByte()
            }
            idx += chunk
        }
    }

    private fun readBeLong(bytes: ByteArray, off: Int): Long {
        var v = 0L
        for (i in 0 until 8) {
            v = (v shl 8) or (bytes[off + i].toLong() and 0xFFL)
        }
        return v
    }

    private data class UlebResult(val value: Int, val nextPos: Int)

    private fun readUleb128(bytes: ByteArray, start: Int, limit: Int = bytes.size): UlebResult {
        var result = 0
        var shift = 0
        var pos = start
        while (pos < limit && shift <= 28) {
            val b = bytes[pos++].toInt() and 0xFF
            result = result or ((b and 0x7F) shl shift)
            if ((b and 0x80) == 0) break
            shift += 7
        }
        return UlebResult(result, pos)
    }

    private fun readSleb128(bytes: ByteArray, start: Int, limit: Int = bytes.size): UlebResult {
        var result = 0
        var shift = 0
        var pos = start
        var b = 0
        do {
            if (pos >= limit) break
            b = bytes[pos++].toInt() and 0xFF
            result = result or ((b and 0x7F) shl shift)
            shift += 7
        } while ((b and 0x80) != 0 && shift < 35)
        if (shift < 32 && (b and 0x40) != 0) {
            result = result or (-(1 shl shift))
        }
        return UlebResult(result, pos)
    }

    private fun writeUleb128(out: ByteArrayOutputStream, value: Int) {
        var v = value
        while (true) {
            val b = v and 0x7F
            v = v ushr 7
            if (v == 0) {
                out.write(b)
                break
            } else {
                out.write(b or 0x80)
            }
        }
    }

    private fun writeUleb128p1(out: ByteArrayOutputStream, value: Int) {
        writeUleb128(out, value + 1)
    }

    private fun writeSleb128(out: ByteArrayOutputStream, value: Int) {
        var v = value
        var more = true
        while (more) {
            val b = v and 0x7F
            v = v shr 7
            val signBitSet = (b and 0x40) != 0
            if ((v == 0 && !signBitSet) || (v == -1 && signBitSet)) {
                more = false
                out.write(b)
            } else {
                out.write(b or 0x80)
            }
        }
    }

    private fun decodeMutf8String(bytes: ByteArray, itemOff: Int): String? {
        if (itemOff <= 0 || itemOff >= bytes.size) return null
        val uleb = readUleb128(bytes, itemOff, bytes.size)
        var pos = uleb.nextPos
        val sb = StringBuilder(uleb.value.coerceAtLeast(0))
        while (pos < bytes.size) {
            val a = bytes[pos++].toInt() and 0xFF
            if (a == 0) return sb.toString()
            when {
                a < 0x80 -> sb.append(a.toChar())
                (a and 0xE0) == 0xC0 -> {
                    if (pos >= bytes.size) return null
                    val b = bytes[pos++].toInt() and 0xFF
                    if ((b and 0xC0) != 0x80) return null
                    sb.append((((a and 0x1F) shl 6) or (b and 0x3F)).toChar())
                }
                (a and 0xF0) == 0xE0 -> {
                    if (pos + 1 >= bytes.size) return null
                    val b = bytes[pos++].toInt() and 0xFF
                    val c = bytes[pos++].toInt() and 0xFF
                    if ((b and 0xC0) != 0x80 || (c and 0xC0) != 0x80) return null
                    sb.append((((a and 0x0F) shl 12) or ((b and 0x3F) shl 6) or (c and 0x3F)).toChar())
                }
                else -> return null
            }
        }
        return null
    }

    private fun encodeMutf8Item(value: String): ByteArray {
        val out = ByteArrayOutputStream(value.length + 8)
        writeUleb128(out, value.length)
        for (i in value.indices) {
            val ch = value[i].code
            when {
                ch != 0 && ch <= 0x7F -> out.write(ch)
                ch <= 0x7FF -> {
                    out.write(0xC0 or ((ch ushr 6) and 0x1F))
                    out.write(0x80 or (ch and 0x3F))
                }
                else -> {
                    out.write(0xE0 or ((ch ushr 12) and 0x0F))
                    out.write(0x80 or ((ch ushr 6) and 0x3F))
                    out.write(0x80 or (ch and 0x3F))
                }
            }
        }
        out.write(0)
        return out.toByteArray()
    }

    private fun compareMutf8Order(a: String, b: String): Int {
        val len = minOf(a.length, b.length)
        for (i in 0 until len) {
            val diff = a[i].code - b[i].code
            if (diff != 0) return diff
        }
        return a.length - b.length
    }

    fun isStringAndTypeOrderValid(dexBytes: ByteArray): Boolean {
        if (!isValidDex(dexBytes)) return false
        val buf = ByteBuffer.wrap(dexBytes).order(ByteOrder.LITTLE_ENDIAN)
        val stringIdsSize = buf.getInt(56)
        val stringIdsOff = buf.getInt(60)
        val typeIdsSize = buf.getInt(64)
        val typeIdsOff = buf.getInt(68)
        if (stringIdsSize < 0 || stringIdsOff < 0 || stringIdsOff + stringIdsSize * 4 > dexBytes.size) return false
        if (typeIdsSize < 0 || typeIdsOff < 0 || typeIdsOff + typeIdsSize * 4 > dexBytes.size) return false

        var prevStr: String? = null
        for (i in 0 until stringIdsSize) {
            val off = buf.getInt(stringIdsOff + i * 4)
            val s = decodeMutf8String(dexBytes, off) ?: return false
            if (prevStr != null && compareMutf8Order(prevStr, s) >= 0) return false
            prevStr = s
        }

        var prevTypeIdx = -1
        for (i in 0 until typeIdsSize) {
            val strIdx = buf.getInt(typeIdsOff + i * 4)
            if (strIdx !in 0 until stringIdsSize) return false
            if (strIdx <= prevTypeIdx) return false
            prevTypeIdx = strIdx
        }
        return true
    }

    /**
     * Equal-length, sort-order-preserving DEX descriptor and package renamer.
     * Each (from -> to) entry must use identical UTF-8 / ASCII byte and UTF-16 char lengths
     * and preserve string_ids / type_ids MUTF-8 sort order.
     */
    fun renameDescriptorsInPlace(
        dexBytes: ByteArray,
        replacements: Map<String, String>,
    ): ByteArray {
        if (!isValidDex(dexBytes) || replacements.isEmpty()) return dexBytes
        for ((from, to) in replacements) {
            require(from.length == to.length && from.toByteArray(Charsets.UTF_8).size == to.toByteArray(Charsets.UTF_8).size) {
                "Equal-length replacement required: '$from' (${from.length}) vs '$to' (${to.length})"
            }
        }

        val out = dexBytes.copyOf()
        val buf = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
        val stringIdsSize = buf.getInt(56)
        val stringIdsOff = buf.getInt(60)
        if (stringIdsSize <= 0 || stringIdsOff <= 0 || stringIdsOff + stringIdsSize * 4 > out.size) {
            return dexBytes
        }

        val modifiedOffsets = HashSet<Int>()
        var changed = false

        for (i in 0 until stringIdsSize) {
            val itemOff = buf.getInt(stringIdsOff + i * 4)
            if (itemOff <= 0 || itemOff >= out.size || !modifiedOffsets.add(itemOff)) continue
            val uleb = readUleb128(out, itemOff, out.size)
            val dataStart = uleb.nextPos
            var dataEnd = dataStart
            while (dataEnd < out.size && out[dataEnd].toInt() != 0) {
                dataEnd++
            }
            if (dataEnd >= out.size) continue
            val byteLen = dataEnd - dataStart
            if (byteLen == 0) continue

            val origBytes = out.copyOfRange(dataStart, dataEnd)
            val origStr = decodeMutf8String(out, itemOff) ?: continue
            var updated = origStr
            for ((from, to) in replacements) {
                if (updated.contains(from)) {
                    updated = updated.replace(from, to)
                }
            }
            if (updated != origStr) {
                val newEncoded = updated.toByteArray(Charsets.UTF_8)
                require(newEncoded.size == origBytes.size && updated.length == origStr.length) {
                    "Descriptor replacement altered MUTF-8 byte length for '$origStr'"
                }
                System.arraycopy(newEncoded, 0, out, dataStart, newEncoded.size)
                changed = true
            }
        }

        if (!changed) return dexBytes
        require(isStringAndTypeOrderValid(out)) {
            "Descriptor renaming violated DEX string_ids/type_ids sort order."
        }
        recomputeDexChecksums(out, buf)
        return out
    }

    fun findStatic32ByteArrayByMethodName(
        dexBytes: ByteArray,
        methodName: String,
    ): List<Pair<String, ByteArray>> {
        if (!isValidDex(dexBytes)) return emptyList()
        val buf = ByteBuffer.wrap(dexBytes).order(ByteOrder.LITTLE_ENDIAN)
        val stringIdsSize = buf.getInt(56)
        val stringIdsOff = buf.getInt(60)
        val typeIdsSize = buf.getInt(64)
        val typeIdsOff = buf.getInt(68)
        val methodIdsSize = buf.getInt(88)
        val methodIdsOff = buf.getInt(92)
        val classDefsSize = buf.getInt(96)
        val classDefsOff = buf.getInt(100)
        if (stringIdsSize <= 0 || stringIdsOff <= 0 ||
            typeIdsSize <= 0 || typeIdsOff <= 0 ||
            methodIdsSize <= 0 || methodIdsOff <= 0 ||
            classDefsSize <= 0 || classDefsOff <= 0
        ) {
            return emptyList()
        }

        fun readString(strIdx: Int): String? {
            if (strIdx !in 0 until stringIdsSize) return null
            val itemOff = buf.getInt(stringIdsOff + strIdx * 4)
            return decodeMutf8String(dexBytes, itemOff)
        }

        val header = byteArrayOf(0x00, 0x03, 0x01, 0x00, 0x20, 0x00, 0x00, 0x00)
        val results = mutableListOf<Pair<String, ByteArray>>()
        val visitedCodeOffs = HashSet<Int>()

        for (i in 0 until classDefsSize) {
            val itemOff = classDefsOff + i * 32
            if (itemOff + 32 > dexBytes.size) break
            val typeIdx = buf.getInt(itemOff)
            if (typeIdx !in 0 until typeIdsSize) continue
            val classDesc = readString(buf.getInt(typeIdsOff + typeIdx * 4)) ?: continue
            val classDataOff = buf.getInt(itemOff + 24)
            if (classDataOff <= 0 || classDataOff >= dexBytes.size) continue

            var pos = classDataOff
            val staticFields = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
            val instanceFields = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
            val directMethods = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
            val virtualMethods = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value

            for (f in 0 until (staticFields + instanceFields)) {
                pos = readUleb128(dexBytes, pos).nextPos
                pos = readUleb128(dexBytes, pos).nextPos
            }

            for (listSize in intArrayOf(directMethods, virtualMethods)) {
                var methodIdx = 0
                for (m in 0 until listSize) {
                    val diffRes = readUleb128(dexBytes, pos)
                    pos = diffRes.nextPos
                    methodIdx += diffRes.value
                    pos = readUleb128(dexBytes, pos).nextPos
                    val codeOffRes = readUleb128(dexBytes, pos)
                    pos = codeOffRes.nextPos
                    val codeOff = codeOffRes.value

                    if (methodIdx in 0 until methodIdsSize &&
                        codeOff > 0 &&
                        codeOff + 16 <= dexBytes.size &&
                        visitedCodeOffs.add(codeOff)
                    ) {
                        val nameStrIdx = buf.getInt(methodIdsOff + methodIdx * 8 + 4)
                        if (readString(nameStrIdx) == methodName) {
                            val insnsSize = buf.getInt(codeOff + 12)
                            val insnsStart = codeOff + 16
                            val insnsEnd = minOf(dexBytes.size, insnsStart + insnsSize * 2)
                            var scan = insnsStart
                            while (scan <= insnsEnd - 40) {
                                var match = true
                                for (h in 0 until 8) {
                                    if (dexBytes[scan + h] != header[h]) {
                                        match = false
                                        break
                                    }
                                }
                                if (match) {
                                    results += classDesc to dexBytes.copyOfRange(scan + 8, scan + 40)
                                    break
                                }
                                scan += 2
                            }
                        }
                    }
                }
            }
        }
        return results
    }

    /**
     * Prepends `invoke-static {}, <guardClassDescriptor>-><bootMethodName>()V` + `nop`
     * (4 code units to keep all downstream payload 4-byte alignments intact) to the highest-priority
     * `onCreate()` entry method found among `targetClassDescriptors`.
     */
    fun bindEntryToGuard(
        dexBytes: ByteArray,
        targetClassDescriptors: List<String>,
        guardClassDescriptor: String,
        bootMethodName: String = "_b",
    ): Pair<ByteArray, Boolean> {
        if (!isValidDex(dexBytes) || targetClassDescriptors.isEmpty() || guardClassDescriptor.isBlank() || bootMethodName.isBlank()) {
            return dexBytes to false
        }
        return runCatching {
            bindEntryToGuardInternal(dexBytes, targetClassDescriptors, guardClassDescriptor, bootMethodName)
        }.getOrElse {
            dexBytes to false
        }
    }

    private fun bindEntryToGuardInternal(
        dexBytes: ByteArray,
        targetClassDescriptors: List<String>,
        guardClassDescriptor: String,
        bootMethodName: String,
    ): Pair<ByteArray, Boolean> {
        val buf = ByteBuffer.wrap(dexBytes).order(ByteOrder.LITTLE_ENDIAN)
        val fileSize = buf.getInt(32)
        val headerSize = buf.getInt(36)
        val endianTag = buf.getInt(40)
        val linkSize = buf.getInt(44)
        val mapOff = buf.getInt(52)
        if (fileSize != dexBytes.size || headerSize != 0x70 || endianTag != 0x12345678 || linkSize != 0) {
            return dexBytes to false
        }
        if (mapOff <= 0 || mapOff + 4 > dexBytes.size) return dexBytes to false

        val stringIdsSize = buf.getInt(56)
        val stringIdsOff = buf.getInt(60)
        val typeIdsSize = buf.getInt(64)
        val typeIdsOff = buf.getInt(68)
        val protoIdsSize = buf.getInt(72)
        val protoIdsOff = buf.getInt(76)
        val fieldIdsSize = buf.getInt(80)
        val fieldIdsOff = buf.getInt(84)
        val methodIdsSize = buf.getInt(88)
        val methodIdsOff = buf.getInt(92)
        val classDefsSize = buf.getInt(96)
        val classDefsOff = buf.getInt(100)

        if (stringIdsSize <= 0 || stringIdsSize >= 65530 ||
            typeIdsSize <= 0 || typeIdsSize >= 65530 ||
            protoIdsSize <= 0 || protoIdsSize >= 65530 ||
            methodIdsSize < 0 || methodIdsSize >= 65530 ||
            classDefsSize <= 0
        ) {
            return dexBytes to false
        }

        // Parse map_list and reject unknown/hiddenapi sections safely
        val mapCount = buf.getInt(mapOff)
        if (mapCount <= 0 || mapOff + 4 + mapCount * 12 > dexBytes.size) return dexBytes to false
        var callSiteIdsSize = 0
        var callSiteIdsOff = 0
        var methodHandlesSize = 0
        var methodHandlesOff = 0
        val allowedMapTypes = hashSetOf(
            0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006, 0x0007, 0x0008,
            0x1000, 0x1001, 0x1002, 0x1003,
            0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006,
        )
        for (i in 0 until mapCount) {
            val eOff = mapOff + 4 + i * 12
            val mType = buf.getShort(eOff).toInt() and 0xFFFF
            val mSize = buf.getInt(eOff + 4)
            val mOffset = buf.getInt(eOff + 8)
            if (mType !in allowedMapTypes) return dexBytes to false
            if (mType == 0x0007) {
                callSiteIdsSize = mSize
                callSiteIdsOff = mOffset
            } else if (mType == 0x0008) {
                methodHandlesSize = mSize
                methodHandlesOff = mOffset
            }
        }

        val strings = MutableList(stringIdsSize) { idx ->
            val off = buf.getInt(stringIdsOff + idx * 4)
            decodeMutf8String(dexBytes, off) ?: return dexBytes to false
        }
        val origStringDataRaw = MutableList(stringIdsSize) { idx ->
            val off = buf.getInt(stringIdsOff + idx * 4)
            val uleb = readUleb128(dexBytes, off, dexBytes.size)
            var end = uleb.nextPos
            while (end < dexBytes.size && dexBytes[end].toInt() != 0) end++
            if (end >= dexBytes.size) return dexBytes to false
            dexBytes.copyOfRange(off, end + 1)
        }

        val typeStrIdx = MutableList(typeIdsSize) { idx -> buf.getInt(typeIdsOff + idx * 4) }

        val typeListCache = LinkedHashMap<Int, List<Int>>()
        fun readTypeList(off: Int): List<Int> {
            if (off == 0) return emptyList()
            typeListCache[off]?.let { return it }
            val sz = buf.getInt(off)
            if (sz < 0 || off + 4 + sz * 2 > dexBytes.size) error("Invalid type_list at $off")
            val list = List(sz) { k -> buf.getShort(off + 4 + k * 2).toInt() and 0xFFFF }
            typeListCache[off] = list
            return list
        }

        data class RawProto(val shortyIdx: Int, val returnTypeIdx: Int, val parametersOff: Int, val paramTypes: List<Int>)
        val protos = MutableList(protoIdsSize) { idx ->
            val base = protoIdsOff + idx * 12
            val shorty = buf.getInt(base)
            val ret = buf.getInt(base + 4)
            val paramsOff = buf.getInt(base + 8)
            RawProto(shorty, ret, paramsOff, readTypeList(paramsOff))
        }

        data class RawField(val classIdx: Int, val typeIdx: Int, val nameIdx: Int)
        val fields = List(fieldIdsSize) { idx ->
            val base = fieldIdsOff + idx * 8
            RawField(
                classIdx = buf.getShort(base).toInt() and 0xFFFF,
                typeIdx = buf.getShort(base + 2).toInt() and 0xFFFF,
                nameIdx = buf.getInt(base + 4),
            )
        }

        data class RawMethod(val classIdx: Int, val protoIdx: Int, val nameIdx: Int)
        val methods = MutableList(methodIdsSize) { idx ->
            val base = methodIdsOff + idx * 8
            RawMethod(
                classIdx = buf.getShort(base).toInt() and 0xFFFF,
                protoIdx = buf.getShort(base + 2).toInt() and 0xFFFF,
                nameIdx = buf.getInt(base + 4),
            )
        }

        data class RawClassDef(
            val classIdx: Int,
            val accessFlags: Int,
            val superclassIdx: Int,
            val interfacesOff: Int,
            val sourceFileIdx: Int,
            val annotationsOff: Int,
            val classDataOff: Int,
            val staticValuesOff: Int,
        )
        val classDefs = List(classDefsSize) { idx ->
            val base = classDefsOff + idx * 32
            val ifOff = buf.getInt(base + 12)
            if (ifOff != 0) readTypeList(ifOff)
            RawClassDef(
                classIdx = buf.getInt(base),
                accessFlags = buf.getInt(base + 4),
                superclassIdx = buf.getInt(base + 8),
                interfacesOff = ifOff,
                sourceFileIdx = buf.getInt(base + 16),
                annotationsOff = buf.getInt(base + 20),
                classDataOff = buf.getInt(base + 24),
                staticValuesOff = buf.getInt(base + 28),
            )
        }

        data class EncodedFieldEntry(val fieldIdx: Int, val accessFlags: Int)
        data class EncodedMethodEntry(val methodIdx: Int, val accessFlags: Int, val codeOff: Int)
        data class RawClassData(
            val staticFields: List<EncodedFieldEntry>,
            val instanceFields: List<EncodedFieldEntry>,
            val directMethods: List<EncodedMethodEntry>,
            val virtualMethods: List<EncodedMethodEntry>,
        )
        val classDataMap = LinkedHashMap<Int, RawClassData>()
        for (cd in classDefs) {
            val off = cd.classDataOff
            if (off == 0 || classDataMap.containsKey(off)) continue
            var pos = off
            val sf = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
            val inf = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
            val dm = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
            val vm = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
            val staticList = mutableListOf<EncodedFieldEntry>()
            var fIdx = 0
            for (k in 0 until sf) {
                fIdx += readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
                val af = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
                staticList += EncodedFieldEntry(fIdx, af)
            }
            val instList = mutableListOf<EncodedFieldEntry>()
            fIdx = 0
            for (k in 0 until inf) {
                fIdx += readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
                val af = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
                instList += EncodedFieldEntry(fIdx, af)
            }
            val directList = mutableListOf<EncodedMethodEntry>()
            var mIdx = 0
            for (k in 0 until dm) {
                mIdx += readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
                val af = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
                val cOff = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
                directList += EncodedMethodEntry(mIdx, af, cOff)
            }
            val virtList = mutableListOf<EncodedMethodEntry>()
            mIdx = 0
            for (k in 0 until vm) {
                mIdx += readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
                val af = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
                val cOff = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
                virtList += EncodedMethodEntry(mIdx, af, cOff)
            }
            classDataMap[off] = RawClassData(staticList, instList, directList, virtList)
        }

        // Find target method onCreate()V or onCreate(Landroid/os/Bundle;)V
        fun protoMatchesOnCreate(protoIdx: Int): Boolean {
            val p = protos.getOrNull(protoIdx) ?: return false
            val retName = strings.getOrNull(typeStrIdx.getOrNull(p.returnTypeIdx) ?: -1) ?: return false
            if (retName != "V") return false
            if (p.paramTypes.isEmpty()) return true
            if (p.paramTypes.size == 1) {
                val p0 = strings.getOrNull(typeStrIdx.getOrNull(p.paramTypes[0]) ?: -1)
                return p0 == "Landroid/os/Bundle;"
            }
            return false
        }

        var targetCodeOff = -1
        for (targetDesc in targetClassDescriptors) {
            val matchingCd = classDefs.firstOrNull { strings[typeStrIdx[it.classIdx]] == targetDesc } ?: continue
            val cdData = classDataMap[matchingCd.classDataOff] ?: continue
            val candidateMethod = (cdData.directMethods + cdData.virtualMethods).firstOrNull { em ->
                em.codeOff > 0 &&
                    strings[methods[em.methodIdx].nameIdx] == "onCreate" &&
                    protoMatchesOnCreate(methods[em.methodIdx].protoIdx)
            }
            if (candidateMethod != null) {
                targetCodeOff = candidateMethod.codeOff
                break
            }
        }
        if (targetCodeOff <= 0) return dexBytes to false

        // Parse code_items and check idempotency
        data class RawTryItem(val startAddr: Int, val insnCount: Int, val handlerRelOff: Int)
        data class RawTypeAddrPair(val typeIdx: Int, val addr: Int)
        data class RawCatchHandler(val handlers: List<RawTypeAddrPair>, val catchAllAddr: Int?)
        data class RawCodeItem(
            val registersSize: Int,
            val insSize: Int,
            val outsSize: Int,
            val debugInfoOff: Int,
            val insns: ShortArray,
            val tries: List<RawTryItem>,
            val handlerByRelOff: LinkedHashMap<Int, RawCatchHandler>,
        )

        val codeItemMap = LinkedHashMap<Int, RawCodeItem>()
        for (cdData in classDataMap.values) {
            for (em in cdData.directMethods + cdData.virtualMethods) {
                val cOff = em.codeOff
                if (cOff == 0 || codeItemMap.containsKey(cOff)) continue
                val regSz = buf.getShort(cOff).toInt() and 0xFFFF
                val insSz = buf.getShort(cOff + 2).toInt() and 0xFFFF
                val outsSz = buf.getShort(cOff + 4).toInt() and 0xFFFF
                val triesSz = buf.getShort(cOff + 6).toInt() and 0xFFFF
                val dbgOff = buf.getInt(cOff + 8)
                val insnsSz = buf.getInt(cOff + 12)
                if (insnsSz < 0 || cOff + 16 + insnsSz * 2 > dexBytes.size) return dexBytes to false
                val insns = ShortArray(insnsSz) { k -> buf.getShort(cOff + 16 + k * 2) }
                val tries = mutableListOf<RawTryItem>()
                val handlersMap = LinkedHashMap<Int, RawCatchHandler>()
                if (triesSz > 0) {
                    var pos = cOff + 16 + insnsSz * 2
                    if ((insnsSz and 1) != 0) pos += 2
                    for (t in 0 until triesSz) {
                        val sAddr = buf.getInt(pos)
                        val iCnt = buf.getShort(pos + 4).toInt() and 0xFFFF
                        val hOff = buf.getShort(pos + 6).toInt() and 0xFFFF
                        tries += RawTryItem(sAddr, iCnt, hOff)
                        pos += 8
                    }
                    val listBase = pos
                    val hListCount = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
                    for (h in 0 until hListCount) {
                        val relOff = pos - listBase
                        val sizeSigned = readSleb128(dexBytes, pos).also { pos = it.nextPos }.value
                        val absCount = kotlin.math.abs(sizeSigned)
                        val pairs = mutableListOf<RawTypeAddrPair>()
                        for (p in 0 until absCount) {
                            val tIdx = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
                            val addr = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
                            pairs += RawTypeAddrPair(tIdx, addr)
                        }
                        val catchAll = if (sizeSigned <= 0) {
                            readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
                        } else {
                            null
                        }
                        handlersMap[relOff] = RawCatchHandler(pairs, catchAll)
                    }
                }
                codeItemMap[cOff] = RawCodeItem(regSz, insSz, outsSz, dbgOff, insns, tries, handlersMap)
            }
        }

        val targetCodeItem = codeItemMap[targetCodeOff] ?: return dexBytes to false
        if (targetCodeItem.insns.size >= 3 && (targetCodeItem.insns[0].toInt() and 0xFFFF) == 0x0071) {
            val existingCallIdx = targetCodeItem.insns[1].toInt() and 0xFFFF
            if (existingCallIdx in methods.indices) {
                val cm = methods[existingCallIdx]
                val cmClass = strings[typeStrIdx[cm.classIdx]]
                val cmName = strings[cm.nameIdx]
                val cp = protos[cm.protoIdx]
                if (cmClass == guardClassDescriptor &&
                    cmName == bootMethodName &&
                    strings[typeStrIdx[cp.returnTypeIdx]] == "V" &&
                    cp.paramTypes.isEmpty()
                ) {
                    return dexBytes to true
                }
            }
        }

        // Insert missing strings / types / proto / method and compute index remapping
        val newStrings = strings.toMutableList()
        fun ensureString(valStr: String): Pair<Int, Boolean> {
            val ex = newStrings.indexOfFirst { it == valStr }
            if (ex >= 0) return ex to false
            var pos = 0
            while (pos < newStrings.size && compareMutf8Order(newStrings[pos], valStr) < 0) pos++
            newStrings.add(pos, valStr)
            return pos to true
        }

        val neededStrs = listOf(guardClassDescriptor, "V", bootMethodName).distinct()
        val strIdxByOrig = IntArray(strings.size) { it }
        for (s in neededStrs) {
            val (insIdx, inserted) = ensureString(s)
            if (inserted) {
                for (i in strIdxByOrig.indices) {
                    if (strIdxByOrig[i] >= insIdx) strIdxByOrig[i]++
                }
            }
        }
        val finalStrData = MutableList(newStrings.size) { ByteArray(0) }
        for (oldIdx in strings.indices) {
            finalStrData[strIdxByOrig[oldIdx]] = origStringDataRaw[oldIdx]
        }
        for (s in neededStrs) {
            val finalIdx = newStrings.indexOfFirst { it == s }
            if (finalStrData[finalIdx].isEmpty()) {
                finalStrData[finalIdx] = encodeMutf8Item(s)
            }
        }

        val guardDescStrIdx = newStrings.indexOfFirst { it == guardClassDescriptor }
        val voidStrIdx = newStrings.indexOfFirst { it == "V" }
        val bootNameStrIdx = newStrings.indexOfFirst { it == bootMethodName }

        // Remap typeStrIdx then insert missing types (guardClassDescriptor, "V")
        val remappedTypeStr = typeStrIdx.map { strIdxByOrig[it] }.toMutableList()
        val typeIdxByOrig = IntArray(typeStrIdx.size) { it }
        fun ensureType(targetNewStrIdx: Int): Int {
            val ex = remappedTypeStr.indexOfFirst { it == targetNewStrIdx }
            if (ex >= 0) return ex
            var pos = 0
            while (pos < remappedTypeStr.size && remappedTypeStr[pos] < targetNewStrIdx) pos++
            remappedTypeStr.add(pos, targetNewStrIdx)
            for (i in typeIdxByOrig.indices) {
                if (typeIdxByOrig[i] >= pos) typeIdxByOrig[i]++
            }
            return pos
        }
        ensureType(voidStrIdx)
        ensureType(guardDescStrIdx)
        val guardTypeIdx = remappedTypeStr.indexOfFirst { it == guardDescStrIdx }
        val voidTypeIdx = remappedTypeStr.indexOfFirst { it == voidStrIdx }

        // Remap protos and ensure ()V proto
        data class RemappedProto(val shortyIdx: Int, val returnTypeIdx: Int, val origParametersOff: Int, val paramTypes: List<Int>)
        val remappedProtos = protos.map { p ->
            RemappedProto(
                shortyIdx = strIdxByOrig[p.shortyIdx],
                returnTypeIdx = typeIdxByOrig[p.returnTypeIdx],
                origParametersOff = p.parametersOff,
                paramTypes = p.paramTypes.map { typeIdxByOrig[it] },
            )
        }.toMutableList()
        val protoIdxByOrig = IntArray(protos.size) { it }
        fun compareProtoKey(retA: Int, paramsA: List<Int>, retB: Int, paramsB: List<Int>): Int {
            if (retA != retB) return retA - retB
            val n = minOf(paramsA.size, paramsB.size)
            for (k in 0 until n) {
                val d = paramsA[k] - paramsB[k]
                if (d != 0) return d
            }
            return paramsA.size - paramsB.size
        }
        val existingVoidProtoIdx = remappedProtos.indexOfFirst { it.returnTypeIdx == voidTypeIdx && it.paramTypes.isEmpty() }
        if (existingVoidProtoIdx < 0) {
            val voidProto = RemappedProto(voidStrIdx, voidTypeIdx, 0, emptyList())
            var pos = 0
            while (pos < remappedProtos.size && compareProtoKey(remappedProtos[pos].returnTypeIdx, remappedProtos[pos].paramTypes, voidTypeIdx, emptyList()) < 0) {
                pos++
            }
            remappedProtos.add(pos, voidProto)
            for (i in protoIdxByOrig.indices) {
                if (protoIdxByOrig[i] >= pos) protoIdxByOrig[i]++
            }
        }
        val voidProtoIdx = remappedProtos.indexOfFirst { it.returnTypeIdx == voidTypeIdx && it.paramTypes.isEmpty() }

        // Remap fields (field count unchanged; no fields added)
        val remappedFields = fields.map { f ->
            RawField(typeIdxByOrig[f.classIdx], typeIdxByOrig[f.typeIdx], strIdxByOrig[f.nameIdx])
        }

        // Remap methods and ensure guard->_b()V
        val remappedMethods = methods.map { m ->
            RawMethod(typeIdxByOrig[m.classIdx], protoIdxByOrig[m.protoIdx], strIdxByOrig[m.nameIdx])
        }.toMutableList()
        val methodIdxByOrig = IntArray(methods.size) { it }
        fun compareMethodKey(a: RawMethod, b: RawMethod): Int {
            if (a.classIdx != b.classIdx) return a.classIdx - b.classIdx
            if (a.nameIdx != b.nameIdx) return a.nameIdx - b.nameIdx
            return a.protoIdx - b.protoIdx
        }
        val bootMethodKey = RawMethod(guardTypeIdx, voidProtoIdx, bootNameStrIdx)
        val existingBootIdx = remappedMethods.indexOfFirst { it == bootMethodKey }
        if (existingBootIdx < 0) {
            var pos = 0
            while (pos < remappedMethods.size && compareMethodKey(remappedMethods[pos], bootMethodKey) < 0) {
                pos++
            }
            remappedMethods.add(pos, bootMethodKey)
            for (i in methodIdxByOrig.indices) {
                if (methodIdxByOrig[i] >= pos) methodIdxByOrig[i]++
            }
        }
        val bootMethodIdx = remappedMethods.indexOfFirst { it == bootMethodKey }
        if (newStrings.size >= 65536 || remappedTypeStr.size >= 65536 || remappedProtos.size >= 65536 || remappedMethods.size >= 65536) {
            return dexBytes to false
        }

        // Parse & remap call_site_ids, method_handles, annotations, encoded_arrays, debug_info
        val encodedArraysMap = LinkedHashMap<Int, ByteArray>()
        fun remapEncodedValueAndSerialize(src: ByteArray, posRef: IntArray, out: ByteArrayOutputStream) {
            val header = src[posRef[0]++].toInt() and 0xFF
            val vType = header and 0x1F
            val arg = header ushr 5
            when (vType) {
                0x00, 0x02, 0x03, 0x04, 0x06, 0x10, 0x11 -> {
                    val sz = arg + 1
                    out.write(header)
                    out.write(src, posRef[0], sz)
                    posRef[0] += sz
                }
                0x1e, 0x1f -> {
                    out.write(header)
                }
                0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b -> {
                    val sz = arg + 1
                    var rawVal = 0L
                    for (b in 0 until sz) {
                        rawVal = rawVal or ((src[posRef[0]++].toLong() and 0xFFL) shl (b * 8))
                    }
                    val mapped = when (vType) {
                        0x15 -> protoIdxByOrig[rawVal.toInt()].toLong()
                        0x16 -> rawVal // method_handle_idx unchanged
                        0x17 -> strIdxByOrig[rawVal.toInt()].toLong()
                        0x18 -> typeIdxByOrig[rawVal.toInt()].toLong()
                        0x19, 0x1b -> rawVal // field_idx unchanged
                        0x1a -> methodIdxByOrig[rawVal.toInt()].toLong()
                        else -> rawVal
                    }
                    val newSz = when {
                        mapped <= 0xFFL -> 1
                        mapped <= 0xFFFFL -> 2
                        mapped <= 0xFFFFFFL -> 3
                        else -> 4
                    }
                    out.write(((newSz - 1) shl 5) or vType)
                    for (b in 0 until newSz) {
                        out.write(((mapped ushr (b * 8)) and 0xFFL).toInt())
                    }
                }
                0x1c -> { // VALUE_ARRAY
                    out.write(header)
                    val arrSize = readUleb128(src, posRef[0]).also { posRef[0] = it.nextPos }.value
                    writeUleb128(out, arrSize)
                    for (k in 0 until arrSize) {
                        remapEncodedValueAndSerialize(src, posRef, out)
                    }
                }
                0x1d -> { // VALUE_ANNOTATION
                    out.write(header)
                    val tIdx = readUleb128(src, posRef[0]).also { posRef[0] = it.nextPos }.value
                    val elemCount = readUleb128(src, posRef[0]).also { posRef[0] = it.nextPos }.value
                    writeUleb128(out, typeIdxByOrig[tIdx])
                    writeUleb128(out, elemCount)
                    for (k in 0 until elemCount) {
                        val nIdx = readUleb128(src, posRef[0]).also { posRef[0] = it.nextPos }.value
                        writeUleb128(out, strIdxByOrig[nIdx])
                        remapEncodedValueAndSerialize(src, posRef, out)
                    }
                }
                else -> error("Unsupported encoded_value type 0x${vType.toString(16)}")
            }
        }

        fun ensureRemappedEncodedArray(off: Int) {
            if (off == 0 || encodedArraysMap.containsKey(off)) return
            val posRef = intArrayOf(off)
            val sz = readUleb128(dexBytes, posRef[0]).also { posRef[0] = it.nextPos }.value
            val out = ByteArrayOutputStream()
            writeUleb128(out, sz)
            for (k in 0 until sz) {
                remapEncodedValueAndSerialize(dexBytes, posRef, out)
            }
            encodedArraysMap[off] = out.toByteArray()
        }

        for (cd in classDefs) {
            ensureRemappedEncodedArray(cd.staticValuesOff)
        }
        val callSiteArrayOffs = IntArray(callSiteIdsSize) { idx ->
            val arrOff = buf.getInt(callSiteIdsOff + idx * 4)
            ensureRemappedEncodedArray(arrOff)
            arrOff
        }
        data class RawMethodHandle(val type: Int, val unused1: Int, val fieldOrMethodId: Int, val unused2: Int)
        val methodHandles = List(methodHandlesSize) { idx ->
            val base = methodHandlesOff + idx * 8
            val mhType = buf.getShort(base).toInt() and 0xFFFF
            val u1 = buf.getShort(base + 2).toInt() and 0xFFFF
            val fmId = buf.getShort(base + 4).toInt() and 0xFFFF
            val u2 = buf.getShort(base + 6).toInt() and 0xFFFF
            val mappedFm = if (mhType >= 4) methodIdxByOrig[fmId] else fmId
            RawMethodHandle(mhType, u1, mappedFm, u2)
        }

        // Annotations
        val annotationItemMap = LinkedHashMap<Int, ByteArray>()
        fun ensureAnnotationItem(off: Int) {
            if (off == 0 || annotationItemMap.containsKey(off)) return
            val visibility = dexBytes[off].toInt() and 0xFF
            val posRef = intArrayOf(off + 1)
            val tIdx = readUleb128(dexBytes, posRef[0]).also { posRef[0] = it.nextPos }.value
            val elemCount = readUleb128(dexBytes, posRef[0]).also { posRef[0] = it.nextPos }.value
            val out = ByteArrayOutputStream()
            out.write(visibility)
            writeUleb128(out, typeIdxByOrig[tIdx])
            writeUleb128(out, elemCount)
            for (k in 0 until elemCount) {
                val nIdx = readUleb128(dexBytes, posRef[0]).also { posRef[0] = it.nextPos }.value
                writeUleb128(out, strIdxByOrig[nIdx])
                remapEncodedValueAndSerialize(dexBytes, posRef, out)
            }
            annotationItemMap[off] = out.toByteArray()
        }

        val annotationSetMap = LinkedHashMap<Int, List<Int>>()
        fun ensureAnnotationSet(off: Int) {
            if (off == 0 || annotationSetMap.containsKey(off)) return
            val sz = buf.getInt(off)
            val entries = List(sz) { k ->
                val aOff = buf.getInt(off + 4 + k * 4)
                ensureAnnotationItem(aOff)
                aOff
            }
            annotationSetMap[off] = entries
        }

        val annotationSetRefListMap = LinkedHashMap<Int, List<Int>>()
        fun ensureAnnotationSetRefList(off: Int) {
            if (off == 0 || annotationSetRefListMap.containsKey(off)) return
            val sz = buf.getInt(off)
            val entries = List(sz) { k ->
                val setOff = buf.getInt(off + 4 + k * 4)
                ensureAnnotationSet(setOff)
                setOff
            }
            annotationSetRefListMap[off] = entries
        }

        data class RawAnnoDir(
            val classAnnoOff: Int,
            val fieldAnnos: List<Pair<Int, Int>>,
            val methodAnnos: List<Pair<Int, Int>>,
            val paramAnnos: List<Pair<Int, Int>>,
        )
        val annoDirMap = LinkedHashMap<Int, RawAnnoDir>()
        for (cd in classDefs) {
            val off = cd.annotationsOff
            if (off == 0 || annoDirMap.containsKey(off)) continue
            val classAnnoOff = buf.getInt(off)
            ensureAnnotationSet(classAnnoOff)
            val fSz = buf.getInt(off + 4)
            val mSz = buf.getInt(off + 8)
            val pSz = buf.getInt(off + 12)
            var p = off + 16
            val fList = List(fSz) {
                val fIdx = buf.getInt(p)
                val sOff = buf.getInt(p + 4).also { ensureAnnotationSet(it) }
                p += 8
                fIdx to sOff
            }
            val mList = List(mSz) {
                val mIdx = methodIdxByOrig[buf.getInt(p)]
                val sOff = buf.getInt(p + 4).also { ensureAnnotationSet(it) }
                p += 8
                mIdx to sOff
            }
            val pList = List(pSz) {
                val mIdx = methodIdxByOrig[buf.getInt(p)]
                val rOff = buf.getInt(p + 4).also { ensureAnnotationSetRefList(it) }
                p += 8
                mIdx to rOff
            }
            annoDirMap[off] = RawAnnoDir(classAnnoOff, fList, mList, pList)
        }

        // Debug info items (remap string/type indices; clone for target method with +4 PC advance)
        val debugInfoMap = LinkedHashMap<Int, ByteArray>()
        fun remapDebugInfo(off: Int, advancePc4: Boolean): ByteArray {
            var pos = off
            val lineStart = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
            val paramCount = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
            val out = ByteArrayOutputStream()
            writeUleb128(out, lineStart)
            writeUleb128(out, paramCount)
            for (k in 0 until paramCount) {
                val pStr = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value - 1
                writeUleb128p1(out, if (pStr >= 0) strIdxByOrig[pStr] else -1)
            }
            if (advancePc4) {
                out.write(0x01) // DBG_ADVANCE_PC
                writeUleb128(out, 4)
            }
            while (pos < dexBytes.size) {
                val op = dexBytes[pos++].toInt() and 0xFF
                out.write(op)
                when (op) {
                    0x00 -> break
                    0x01, 0x05, 0x06 -> {
                        val v = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
                        writeUleb128(out, v)
                    }
                    0x02 -> {
                        val s = readSleb128(dexBytes, pos).also { pos = it.nextPos }.value
                        writeSleb128(out, s)
                    }
                    0x03 -> {
                        val reg = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
                        val name = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value - 1
                        val type = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value - 1
                        writeUleb128(out, reg)
                        writeUleb128p1(out, if (name >= 0) strIdxByOrig[name] else -1)
                        writeUleb128p1(out, if (type >= 0) typeIdxByOrig[type] else -1)
                    }
                    0x04 -> {
                        val reg = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value
                        val name = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value - 1
                        val type = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value - 1
                        val sig = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value - 1
                        writeUleb128(out, reg)
                        writeUleb128p1(out, if (name >= 0) strIdxByOrig[name] else -1)
                        writeUleb128p1(out, if (type >= 0) typeIdxByOrig[type] else -1)
                        writeUleb128p1(out, if (sig >= 0) strIdxByOrig[sig] else -1)
                    }
                    0x09 -> {
                        val name = readUleb128(dexBytes, pos).also { pos = it.nextPos }.value - 1
                        writeUleb128p1(out, if (name >= 0) strIdxByOrig[name] else -1)
                    }
                }
            }
            return out.toByteArray()
        }

        // Sentinel key for cloned debug info of target code_item (-targetCodeOff)
        val TARGET_DBG_KEY = -targetCodeOff
        for ((cOff, ci) in codeItemMap) {
            if (ci.debugInfoOff != 0) {
                if (cOff == targetCodeOff) {
                    debugInfoMap[TARGET_DBG_KEY] = remapDebugInfo(ci.debugInfoOff, advancePc4 = true)
                }
                if (!debugInfoMap.containsKey(ci.debugInfoOff)) {
                    debugInfoMap[ci.debugInfoOff] = remapDebugInfo(ci.debugInfoOff, advancePc4 = false)
                }
            }
        }

        // Remap code_item bytecode instructions & tries
        fun remapCodeItem(origOff: Int, ci: RawCodeItem): ByteArray {
            val insns = ci.insns.copyOf()
            val n = insns.size
            val payloadMask = BooleanArray(n)
            var pc = 0
            while (pc < n) {
                val unit = insns[pc].toInt() and 0xFFFF
                if (unit == 0x0100 || unit == 0x0200 || unit == 0x0300) {
                    val pw = payloadCodeUnits(insns, pc)
                    if (pw <= 0 || pc + pw > n) break
                    for (k in pc until (pc + pw)) payloadMask[k] = true
                    pc += pw
                    continue
                }
                val op = unit and 0xFF
                val w = dalvikInsnWidth(op)
                if (pc + w > n) break
                if ((op == 0x26 || op == 0x2b || op == 0x2c) && pc + 2 < n) {
                    val rel = (insns[pc + 1].toInt() and 0xFFFF) or (insns[pc + 2].toInt() shl 16)
                    val tgt = pc + rel
                    if (tgt in 0 until n) {
                        val pw = payloadCodeUnits(insns, tgt)
                        if (pw > 0 && tgt + pw <= n) {
                            for (k in tgt until (tgt + pw)) payloadMask[k] = true
                        }
                    }
                }
                pc += w
            }
            pc = 0
            while (pc < n) {
                if (payloadMask[pc]) {
                    pc++
                    continue
                }
                val op = insns[pc].toInt() and 0xFF
                val w = dalvikInsnWidth(op)
                if (pc + w > n) break
                when (op) {
                    0x1a -> { // const-string
                        insns[pc + 1] = strIdxByOrig[insns[pc + 1].toInt() and 0xFFFF].toShort()
                    }
                    0x1b -> { // const-string/jumbo
                        val oldIdx = (insns[pc + 1].toInt() and 0xFFFF) or (insns[pc + 2].toInt() shl 16)
                        val newIdx = strIdxByOrig[oldIdx]
                        insns[pc + 1] = (newIdx and 0xFFFF).toShort()
                        insns[pc + 2] = (newIdx ushr 16).toShort()
                    }
                    0x1c, 0x1f, 0x20, 0x22, 0x23, 0x24, 0x25 -> { // type_idx
                        insns[pc + 1] = typeIdxByOrig[insns[pc + 1].toInt() and 0xFFFF].toShort()
                    }
                    in 0x6e..0x72, in 0x74..0x78 -> { // invoke-* method_idx
                        insns[pc + 1] = methodIdxByOrig[insns[pc + 1].toInt() and 0xFFFF].toShort()
                    }
                    0xfa, 0xfb -> { // invoke-polymorphic method_idx + proto_idx
                        insns[pc + 1] = methodIdxByOrig[insns[pc + 1].toInt() and 0xFFFF].toShort()
                        insns[pc + 3] = protoIdxByOrig[insns[pc + 3].toInt() and 0xFFFF].toShort()
                    }
                    0xff -> { // const-method-type proto_idx
                        insns[pc + 1] = protoIdxByOrig[insns[pc + 1].toInt() and 0xFFFF].toShort()
                    }
                }
                pc += w
            }

            val isTarget = origOff == targetCodeOff
            val finalInsns = if (isTarget) {
                ShortArray(n + 4).also { dst ->
                    dst[0] = 0x0071.toShort()
                    dst[1] = (bootMethodIdx and 0xFFFF).toShort()
                    dst[2] = 0
                    dst[3] = 0 // nop for 4-code-unit parity preservation
                    System.arraycopy(insns, 0, dst, 4, n)
                }
            } else {
                insns
            }

            val delta = if (isTarget) 4 else 0
            val handlerBytesOut = ByteArrayOutputStream()
            val newHandlerRelByOld = HashMap<Int, Int>()
            if (ci.tries.isNotEmpty()) {
                writeUleb128(handlerBytesOut, ci.handlerByRelOff.size)
                for ((oldRel, h) in ci.handlerByRelOff) {
                    newHandlerRelByOld[oldRel] = handlerBytesOut.size()
                    val signedSz = if (h.catchAllAddr != null) -h.handlers.size else h.handlers.size
                    writeSleb128(handlerBytesOut, signedSz)
                    for (pair in h.handlers) {
                        writeUleb128(handlerBytesOut, typeIdxByOrig[pair.typeIdx])
                        writeUleb128(handlerBytesOut, pair.addr + delta)
                    }
                    h.catchAllAddr?.let { writeUleb128(handlerBytesOut, it + delta) }
                }
            }
            val handlerBytes = handlerBytesOut.toByteArray()

            val needsPad = ci.tries.isNotEmpty() && (finalInsns.size and 1) != 0
            val totalSize = 16 + finalInsns.size * 2 + (if (needsPad) 2 else 0) + ci.tries.size * 8 + handlerBytes.size
            val outBytes = ByteArray(totalSize)
            val cBuf = ByteBuffer.wrap(outBytes).order(ByteOrder.LITTLE_ENDIAN)
            cBuf.putShort(0, ci.registersSize.toShort())
            cBuf.putShort(2, ci.insSize.toShort())
            cBuf.putShort(4, ci.outsSize.toShort())
            cBuf.putShort(6, ci.tries.size.toShort())
            // debug_info_off placeholder filled by caller via offset map
            cBuf.putInt(12, finalInsns.size)
            for (k in finalInsns.indices) {
                cBuf.putShort(16 + k * 2, finalInsns[k])
            }
            if (ci.tries.isNotEmpty()) {
                var pos = 16 + finalInsns.size * 2 + (if (needsPad) 2 else 0)
                for (t in ci.tries) {
                    cBuf.putInt(pos, t.startAddr + delta)
                    cBuf.putShort(pos + 4, t.insnCount.toShort())
                    val mappedRel = newHandlerRelByOld[t.handlerRelOff] ?: return ByteArray(0)
                    cBuf.putShort(pos + 6, mappedRel.toShort())
                    pos += 8
                }
                System.arraycopy(handlerBytes, 0, outBytes, pos, handlerBytes.size)
            }
            return outBytes
        }

        // Assemble output DEX in canonical DAG order
        val finalStringCount = newStrings.size
        val finalTypeCount = remappedTypeStr.size
        val finalProtoCount = remappedProtos.size
        val finalFieldCount = remappedFields.size
        val finalMethodCount = remappedMethods.size
        val finalClassDefCount = classDefs.size

        val outStringIdsOff = 0x70
        val outTypeIdsOff = outStringIdsOff + finalStringCount * 4
        val outProtoIdsOff = outTypeIdsOff + finalTypeCount * 4
        val outFieldIdsOff = outProtoIdsOff + finalProtoCount * 12
        val outMethodIdsOff = outFieldIdsOff + finalFieldCount * 8
        val outClassDefsOff = outMethodIdsOff + finalMethodCount * 8
        val outDataOff = outClassDefsOff + finalClassDefCount * 32

        val dataStream = ByteArrayOutputStream(dexBytes.size)
        fun currentAbsOff(): Int = outDataOff + dataStream.size()
        fun alignData4() {
            while ((currentAbsOff() and 3) != 0) dataStream.write(0)
        }
        val mapItems = mutableListOf<Triple<Int, Int, Int>>() // (type, size, absOff)
        mapItems += Triple(0x0000, 1, 0)
        mapItems += Triple(0x0001, finalStringCount, outStringIdsOff)
        mapItems += Triple(0x0002, finalTypeCount, outTypeIdsOff)
        mapItems += Triple(0x0003, finalProtoCount, outProtoIdsOff)
        if (finalFieldCount > 0) mapItems += Triple(0x0004, finalFieldCount, outFieldIdsOff)
        if (finalMethodCount > 0) mapItems += Triple(0x0005, finalMethodCount, outMethodIdsOff)
        mapItems += Triple(0x0006, finalClassDefCount, outClassDefsOff)

        // 1. type_list (align 4)
        val outTypeListOff = LinkedHashMap<Int, Int>()
        if (typeListCache.isNotEmpty()) {
            alignData4()
            val secStart = currentAbsOff()
            for ((oldOff, list) in typeListCache) {
                alignData4()
                outTypeListOff[oldOff] = currentAbsOff()
                val b = ByteBuffer.allocate(4 + list.size * 2).order(ByteOrder.LITTLE_ENDIAN)
                b.putInt(list.size)
                list.forEach { tIdx -> b.putShort(typeIdxByOrig[tIdx].toShort()) }
                dataStream.write(b.array())
            }
            mapItems += Triple(0x1001, typeListCache.size, secStart)
        }

        // 2. annotation_item (align 1)
        val outAnnoItemOff = LinkedHashMap<Int, Int>()
        if (annotationItemMap.isNotEmpty()) {
            val secStart = currentAbsOff()
            for ((oldOff, rawBytes) in annotationItemMap) {
                outAnnoItemOff[oldOff] = currentAbsOff()
                dataStream.write(rawBytes)
            }
            mapItems += Triple(0x2004, annotationItemMap.size, secStart)
        }

        // 3. annotation_set_item (align 4)
        val outAnnoSetOff = LinkedHashMap<Int, Int>()
        if (annotationSetMap.isNotEmpty()) {
            alignData4()
            val secStart = currentAbsOff()
            for ((oldOff, entries) in annotationSetMap) {
                alignData4()
                outAnnoSetOff[oldOff] = currentAbsOff()
                val b = ByteBuffer.allocate(4 + entries.size * 4).order(ByteOrder.LITTLE_ENDIAN)
                b.putInt(entries.size)
                entries.forEach { aOff -> b.putInt(outAnnoItemOff.getValue(aOff)) }
                dataStream.write(b.array())
            }
            mapItems += Triple(0x1003, annotationSetMap.size, secStart)
        }

        // 4. annotation_set_ref_list (align 4)
        val outAnnoSetRefListOff = LinkedHashMap<Int, Int>()
        if (annotationSetRefListMap.isNotEmpty()) {
            alignData4()
            val secStart = currentAbsOff()
            for ((oldOff, entries) in annotationSetRefListMap) {
                alignData4()
                outAnnoSetRefListOff[oldOff] = currentAbsOff()
                val b = ByteBuffer.allocate(4 + entries.size * 4).order(ByteOrder.LITTLE_ENDIAN)
                b.putInt(entries.size)
                entries.forEach { sOff -> b.putInt(if (sOff == 0) 0 else outAnnoSetOff.getValue(sOff)) }
                dataStream.write(b.array())
            }
            mapItems += Triple(0x1002, annotationSetRefListMap.size, secStart)
        }

        // 5. annotations_directory_item (align 4)
        val outAnnoDirOff = LinkedHashMap<Int, Int>()
        if (annoDirMap.isNotEmpty()) {
            alignData4()
            val secStart = currentAbsOff()
            for ((oldOff, dir) in annoDirMap) {
                alignData4()
                outAnnoDirOff[oldOff] = currentAbsOff()
                val bSize = 16 + (dir.fieldAnnos.size + dir.methodAnnos.size + dir.paramAnnos.size) * 8
                val b = ByteBuffer.allocate(bSize).order(ByteOrder.LITTLE_ENDIAN)
                b.putInt(if (dir.classAnnoOff == 0) 0 else outAnnoSetOff.getValue(dir.classAnnoOff))
                b.putInt(dir.fieldAnnos.size)
                b.putInt(dir.methodAnnos.size)
                b.putInt(dir.paramAnnos.size)
                dir.fieldAnnos.forEach { (id, sOff) ->
                    b.putInt(id)
                    b.putInt(outAnnoSetOff.getValue(sOff))
                }
                dir.methodAnnos.forEach { (id, sOff) ->
                    b.putInt(id)
                    b.putInt(outAnnoSetOff.getValue(sOff))
                }
                dir.paramAnnos.forEach { (id, rOff) ->
                    b.putInt(id)
                    b.putInt(outAnnoSetRefListOff.getValue(rOff))
                }
                dataStream.write(b.array())
            }
            mapItems += Triple(0x2006, annoDirMap.size, secStart)
        }

        // 6. encoded_array_item (align 1)
        val outEncodedArrOff = LinkedHashMap<Int, Int>()
        if (encodedArraysMap.isNotEmpty()) {
            val secStart = currentAbsOff()
            for ((oldOff, rawBytes) in encodedArraysMap) {
                outEncodedArrOff[oldOff] = currentAbsOff()
                dataStream.write(rawBytes)
            }
            mapItems += Triple(0x2005, encodedArraysMap.size, secStart)
        }

        // 7. call_site_id_item (align 4)
        if (callSiteIdsSize > 0) {
            alignData4()
            val secStart = currentAbsOff()
            val b = ByteBuffer.allocate(callSiteIdsSize * 4).order(ByteOrder.LITTLE_ENDIAN)
            callSiteArrayOffs.forEach { oldArrOff ->
                b.putInt(if (oldArrOff == 0) 0 else outEncodedArrOff.getValue(oldArrOff))
            }
            dataStream.write(b.array())
            mapItems += Triple(0x0007, callSiteIdsSize, secStart)
        }

        // 8. method_handle_item (align 4)
        if (methodHandles.isNotEmpty()) {
            alignData4()
            val secStart = currentAbsOff()
            val b = ByteBuffer.allocate(methodHandles.size * 8).order(ByteOrder.LITTLE_ENDIAN)
            methodHandles.forEach { mh ->
                b.putShort(mh.type.toShort())
                b.putShort(mh.unused1.toShort())
                b.putShort(mh.fieldOrMethodId.toShort())
                b.putShort(mh.unused2.toShort())
            }
            dataStream.write(b.array())
            mapItems += Triple(0x0008, methodHandles.size, secStart)
        }

        // 9. debug_info_item (align 1)
        val outDbgOff = LinkedHashMap<Int, Int>()
        if (debugInfoMap.isNotEmpty()) {
            val secStart = currentAbsOff()
            for ((keyOff, rawBytes) in debugInfoMap) {
                outDbgOff[keyOff] = currentAbsOff()
                dataStream.write(rawBytes)
            }
            mapItems += Triple(0x2003, debugInfoMap.size, secStart)
        }

        // 10. code_item (align 4)
        val outCodeOff = LinkedHashMap<Int, Int>()
        if (codeItemMap.isNotEmpty()) {
            alignData4()
            val secStart = currentAbsOff()
            for ((oldOff, ci) in codeItemMap) {
                alignData4()
                val newOff = currentAbsOff()
                outCodeOff[oldOff] = newOff
                val codeBytes = remapCodeItem(oldOff, ci)
                if (codeBytes.isEmpty()) return dexBytes to false
                val mappedDbg = if (ci.debugInfoOff == 0) {
                    0
                } else if (oldOff == targetCodeOff) {
                    outDbgOff.getValue(TARGET_DBG_KEY)
                } else {
                    outDbgOff.getValue(ci.debugInfoOff)
                }
                ByteBuffer.wrap(codeBytes).order(ByteOrder.LITTLE_ENDIAN).putInt(8, mappedDbg)
                dataStream.write(codeBytes)
            }
            mapItems += Triple(0x2001, codeItemMap.size, secStart)
        }

        // 11. class_data_item (align 1)
        val outClassDataOff = LinkedHashMap<Int, Int>()
        if (classDataMap.isNotEmpty()) {
            val secStart = currentAbsOff()
            for ((oldOff, cdData) in classDataMap) {
                outClassDataOff[oldOff] = currentAbsOff()
                val cdOut = ByteArrayOutputStream()
                writeUleb128(cdOut, cdData.staticFields.size)
                writeUleb128(cdOut, cdData.instanceFields.size)
                writeUleb128(cdOut, cdData.directMethods.size)
                writeUleb128(cdOut, cdData.virtualMethods.size)
                var prev = 0
                cdData.staticFields.forEach { f ->
                    writeUleb128(cdOut, f.fieldIdx - prev)
                    prev = f.fieldIdx
                    writeUleb128(cdOut, f.accessFlags)
                }
                prev = 0
                cdData.instanceFields.forEach { f ->
                    writeUleb128(cdOut, f.fieldIdx - prev)
                    prev = f.fieldIdx
                    writeUleb128(cdOut, f.accessFlags)
                }
                prev = 0
                cdData.directMethods.forEach { em ->
                    val mappedM = methodIdxByOrig[em.methodIdx]
                    writeUleb128(cdOut, mappedM - prev)
                    prev = mappedM
                    writeUleb128(cdOut, em.accessFlags)
                    writeUleb128(cdOut, if (em.codeOff == 0) 0 else outCodeOff.getValue(em.codeOff))
                }
                prev = 0
                cdData.virtualMethods.forEach { em ->
                    val mappedM = methodIdxByOrig[em.methodIdx]
                    writeUleb128(cdOut, mappedM - prev)
                    prev = mappedM
                    writeUleb128(cdOut, em.accessFlags)
                    writeUleb128(cdOut, if (em.codeOff == 0) 0 else outCodeOff.getValue(em.codeOff))
                }
                dataStream.write(cdOut.toByteArray())
            }
            mapItems += Triple(0x2000, classDataMap.size, secStart)
        }

        // 12. string_data_item (align 1)
        val outStringDataOff = IntArray(finalStringCount)
        run {
            val secStart = currentAbsOff()
            for (idx in 0 until finalStringCount) {
                outStringDataOff[idx] = currentAbsOff()
                dataStream.write(finalStrData[idx])
            }
            mapItems += Triple(0x2002, finalStringCount, secStart)
        }

        // 13. map_list (align 4)
        alignData4()
        val outMapOff = currentAbsOff()
        mapItems += Triple(0x1000, 1, outMapOff)
        val sortedMap = mapItems.sortedBy { it.third }
        val mapBuf = ByteBuffer.allocate(4 + sortedMap.size * 12).order(ByteOrder.LITTLE_ENDIAN)
        mapBuf.putInt(sortedMap.size)
        for ((mType, mSize, mOff) in sortedMap) {
            mapBuf.putShort(mType.toShort())
            mapBuf.putShort(0)
            mapBuf.putInt(mSize)
            mapBuf.putInt(mOff)
        }
        dataStream.write(mapBuf.array())

        val dataBytes = dataStream.toByteArray()
        val outFileSize = outDataOff + dataBytes.size
        val out = ByteArray(outFileSize)
        System.arraycopy(dexBytes, 0, out, 0, 0x70)
        System.arraycopy(dataBytes, 0, out, outDataOff, dataBytes.size)
        val outBuf = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)

        // Write header fields
        outBuf.putInt(32, outFileSize)
        outBuf.putInt(36, 0x70)
        outBuf.putInt(40, 0x12345678)
        outBuf.putInt(44, 0)
        outBuf.putInt(48, 0)
        outBuf.putInt(52, outMapOff)
        outBuf.putInt(56, finalStringCount)
        outBuf.putInt(60, outStringIdsOff)
        outBuf.putInt(64, finalTypeCount)
        outBuf.putInt(68, outTypeIdsOff)
        outBuf.putInt(72, finalProtoCount)
        outBuf.putInt(76, outProtoIdsOff)
        outBuf.putInt(80, finalFieldCount)
        outBuf.putInt(84, if (finalFieldCount > 0) outFieldIdsOff else 0)
        outBuf.putInt(88, finalMethodCount)
        outBuf.putInt(92, if (finalMethodCount > 0) outMethodIdsOff else 0)
        outBuf.putInt(96, finalClassDefCount)
        outBuf.putInt(100, outClassDefsOff)
        outBuf.putInt(104, dataBytes.size)
        outBuf.putInt(108, outDataOff)

        // Write ID tables & class_defs
        for (i in 0 until finalStringCount) {
            outBuf.putInt(outStringIdsOff + i * 4, outStringDataOff[i])
        }
        for (i in 0 until finalTypeCount) {
            outBuf.putInt(outTypeIdsOff + i * 4, remappedTypeStr[i])
        }
        for (i in 0 until finalProtoCount) {
            val p = remappedProtos[i]
            val base = outProtoIdsOff + i * 12
            outBuf.putInt(base, p.shortyIdx)
            outBuf.putInt(base + 4, p.returnTypeIdx)
            outBuf.putInt(base + 8, if (p.origParametersOff == 0) 0 else outTypeListOff.getValue(p.origParametersOff))
        }
        for (i in 0 until finalFieldCount) {
            val f = remappedFields[i]
            val base = outFieldIdsOff + i * 8
            outBuf.putShort(base, f.classIdx.toShort())
            outBuf.putShort(base + 2, f.typeIdx.toShort())
            outBuf.putInt(base + 4, f.nameIdx)
        }
        for (i in 0 until finalMethodCount) {
            val m = remappedMethods[i]
            val base = outMethodIdsOff + i * 8
            outBuf.putShort(base, m.classIdx.toShort())
            outBuf.putShort(base + 2, m.protoIdx.toShort())
            outBuf.putInt(base + 4, m.nameIdx)
        }
        for (i in 0 until finalClassDefCount) {
            val cd = classDefs[i]
            val base = outClassDefsOff + i * 32
            outBuf.putInt(base, typeIdxByOrig[cd.classIdx])
            outBuf.putInt(base + 4, cd.accessFlags)
            outBuf.putInt(base + 8, if (cd.superclassIdx == NO_INDEX) NO_INDEX else typeIdxByOrig[cd.superclassIdx])
            outBuf.putInt(base + 12, if (cd.interfacesOff == 0) 0 else outTypeListOff.getValue(cd.interfacesOff))
            outBuf.putInt(base + 16, if (cd.sourceFileIdx == NO_INDEX) NO_INDEX else strIdxByOrig[cd.sourceFileIdx])
            outBuf.putInt(base + 20, if (cd.annotationsOff == 0) 0 else outAnnoDirOff.getValue(cd.annotationsOff))
            outBuf.putInt(base + 24, if (cd.classDataOff == 0) 0 else outClassDataOff.getValue(cd.classDataOff))
            outBuf.putInt(base + 28, if (cd.staticValuesOff == 0) 0 else outEncodedArrOff.getValue(cd.staticValuesOff))
        }

        recomputeDexChecksums(out, outBuf)
        if (!isStringAndTypeOrderValid(out)) return dexBytes to false
        return out to true
    }
}
