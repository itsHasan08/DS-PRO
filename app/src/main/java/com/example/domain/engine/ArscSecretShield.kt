package com.example.domain.engine

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

data class ArscRedactResult(
    val redactedArscBytes: ByteArray,
    val redactedCount: Int,
    val redactedKeys: List<String>,
)

/**
 * Parses binary Android resources.arsc (RES_TABLE_TYPE), links global string pool entries
 * to their ResTable_package resource key names (supporting dense, OFFSET16, SPARSE, and
 * compact entries from all aapt2 versions), and replaces Firebase / backend / API secret
 * values with inert placeholders while preserving every chunk, resource ID, theme, layout,
 * icon path, and style span intact.
 */
object ArscSecretShield {

    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_TABLE_TYPE = 0x0002
    private const val RES_TABLE_PACKAGE_TYPE = 0x0200
    private const val RES_TABLE_TYPE_TYPE = 0x0201

    private const val UTF8_FLAG = 0x00000100
    private const val SORTED_FLAG = 0x00000001
    private const val TYPE_STRING = 0x03

    private const val TYPE_FLAG_SPARSE = 0x01
    private const val TYPE_FLAG_OFFSET16 = 0x02
    private const val ENTRY_FLAG_COMPLEX = 0x0001
    private const val ENTRY_FLAG_COMPACT = 0x0008

    private val FIREBASE_EXACT_KEYS = hashSetOf(
        "firebase_database_url",
        "google_api_key",
        "google_crash_reporting_api_key",
        "google_app_id",
        "project_id",
        "project_number",
        "google_storage_bucket",
        "gcm_defaultsenderid",
        "default_web_client_id",
        "ga_trackingid",
        "google_measurement_id",
        "com_crashlytics_android_build_id",
        "google_maps_key",
        "geo_api_key",
        "places_api_key",
        "admob_app_id",
        "onesignal_app_id",
        "onesignal_google_project_number",
        "mapbox_access_token",
        "amplitude_api_key",
        "mixpanel_token",
        "sentry_dsn",
        "revenuecat_api_key",
        "branch_key",
    )

    private val SECRET_KEY_SUBSTRINGS = listOf(
        "firebase",
        "firestore",
        "rtdb",
        "fcm_",
        "gcm_",
        "gms_",
        "google_api_key",
        "google_app_id",
        "google_storage_bucket",
        "google_crash",
        "google_maps",
        "google_measurement",
        "default_web_client_id",
        "gcm_defaultsenderid",
        "crash_reporting_api_key",
        "fcm_sender",
        "database_url",
        "db_url",
        "db_key",
        "db_secret",
        "storage_bucket",
        "sender_id",
        "senderid",
        "web_client",
        "server_client",
        "oauth",
        "client_id",
        "app_id",
        "project_id",
        "project_number",
        "api_key",
        "apikey",
        "api_secret",
        "secret_key",
        "app_secret",
        "client_secret",
        "auth_token",
        "access_token",
        "refresh_token",
        "bearer_token",
        "jwt_secret",
        "private_key",
        "encryption_key",
        "signing_key",
        "webhook",
        "base_url",
        "api_url",
        "api_host",
        "api_base",
        "api_endpoint",
        "rest_url",
        "graphql",
        "server_url",
        "backend_url",
        "endpoint_url",
        "socket_url",
        "ws_url",
        "wss_url",
        "panel_url",
        "admin_url",
        "login_url",
        "auth_url",
        "update_url",
        "bot_token",
        "telegram",
        "discord",
        "razorpay",
        "stripe",
        "paytm",
        "bkash",
        "nagad",
        "sslcommerz",
        "admob",
        "onesignal",
        "sentry",
        "algolia",
        "cloudinary",
        "imgbb",
        "supabase",
        "appwrite",
        "pocketbase",
        "license_key",
        "bearer",
        "password",
        "passwd",
        "secret",
        "token",
        "public_key",
        "encryption",
        "cipher",
        "aes_",
        "hmac",
        "salt",
        "endpoint",
        "merchant",
        "gateway",
        "license",
        "bot_id",
        "chat_id",
        "channel_id",
        "agora",
        "zego",
        "twilio",
        "sendgrid",
        "mapbox",
        "amplitude",
        "mixpanel",
        "branch",
        "revenuecat",
        "ad_unit",
        "banner_id",
        "interstitial",
        "rewarded",
        "native_id",
        "app_open",
        "client_key",
        "app_token",
        "api_token",
        "backend_host",
        "server_host",
        "socket_host",
        "graphql_url",
        "cdn_url",
        "upload_url",
        "config_url",
        "remote_url",
    )

    private val SAFE_UI_KEY_PREFIXES = listOf(
        "abc_",
        "mtrl_",
        "m3_",
        "m3c_",
        "material_",
        "androidx_",
        "common_google_play_services_",
        "exo_",
        "nav_",
        "status_bar_",
        "bottom_sheet_",
        "character_counter_",
        "clear_text_",
        "password_toggle_",
        "search_",
        "tooltip_",
        "call_notification_",
        "fcm_fallback_notification_",
    )

    private val SAFE_UI_KEY_SUFFIXES = listOf(
        "_hint",
        "_title",
        "_label",
        "_msg",
        "_message",
        "_error",
        "_err",
        "_desc",
        "_description",
        "_text",
        "_btn",
        "_button",
        "_toast",
        "_prompt",
        "_placeholder",
        "_dialog",
        "_summary",
        "_subtitle",
        "_tooltip",
        "_header",
        "_footer",
        "_tab",
    )

    private val HARMLESS_URL_HOSTS = listOf(
        "schemas.android.com",
        "www.w3.org",
        "ns.adobe.com",
        "schemas.xmlsoap.org",
        "www.apache.org/licenses",
        "androidx.startup",
        "play.google.com",
        "market://",
        "example.org",
        "example.com",
    )

    private val FIREBASE_APP_ID_REGEX = Regex("""\b\d+:\d+:(?:android|ios|web):[0-9a-fA-F]{6,}\b""")
    private val GOOGLE_API_KEY_REGEX = Regex("""AIza[0-9A-Za-z_-]{16,}""")
    private val CLOUD_DOMAIN_REGEX = Regex(
        """(?i)(firebaseio\.com|firebasedatabase\.app|firebaseapp\.com|firebasestorage\.app|firebasestorage\.googleapis\.com|firestore\.googleapis\.com|identitytoolkit\.googleapis\.com|securetoken\.googleapis\.com|firebaseappcheck\.googleapis\.com|firebaseremoteconfig\.googleapis\.com|firebaseinstallations\.googleapis\.com|fcm\.googleapis\.com|web\.app|appspot\.com|cloudfunctions\.net|run\.app|apps\.googleusercontent\.com|supabase\.co|supabase\.in|appwrite\.io|herokuapp\.com|onrender\.com|workers\.dev|vercel\.app|netlify\.app|amazonaws\.com|cloudfront\.net|azurewebsites\.net|000webhostapp\.com|infinityfreeapp\.com|pythonanywhere\.com|ngrok\.io|ngrok-free\.app|trycloudflare\.com|mongodb\.net|back4app\.io|convex\.cloud|convex\.site|algolia\.net|algolianet\.com|amplitude\.com|mixpanel\.com|onesignal\.com|revenuecat\.com|sentry\.io|ingest\.sentry\.io|branch\.io|bnc\.lt|digitaloceanspaces\.com|upstash\.io|planetscale\.com|neon\.tech|turso\.tech|railway\.app|fly\.dev|deno\.dev|pocketbase\.io)""",
    )
    private val CONNECTION_URI_REGEX = Regex(
        """(?i)\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|redis|rediss|amqp|mqtt|mqtts|ftp|ftps|rtmp|rtmps)://[^\s"']+""",
    )
    private val FIREBASE_STORAGE_GS_REGEX = Regex("""(?i)\bgs://[a-z0-9._-]+""")
    private val ADMOB_ID_REGEX = Regex("""\bca-app-pub-\d{10,}[~/]\d{8,}\b""")
    private val ANALYTICS_ID_REGEX = Regex("""\b(?:G-[A-Z0-9]{8,}|UA-\d{4,}-\d+)\b""")
    private val LEGACY_FCM_REGEX = Regex("""\bAAAA[0-9A-Za-z_-]{7}:[0-9A-Za-z_-]{40,}\b""")
    private val TELEGRAM_BOT_REGEX = Regex("""\b\d{7,12}:AA[0-9A-Za-z_-]{25,}\b""")
    private val JWT_REGEX = Regex("""eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*""")
    private val TOKEN_PREFIX_REGEX = Regex("""(sk_live_|sk_test_|pk_live_|pk_test_|rk_live_|rk_test_|rzp_live_|rzp_test_|whsec_|ghp_|gho_|ghu_|github_pat_|glpat-|xox[baprs]-|ya29\.[0-9A-Za-z_-]{20,}|GOCSPX-[0-9A-Za-z_-]{16,}|SG\.[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|-----BEGIN )""")
    private val BARE_IPV4_ENDPOINT_REGEX = Regex("""\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5}|/[A-Za-z0-9._~/?#&=-]+)""")

    private data class ParsedStringPool(
        val startOffset: Int,
        val chunkSize: Int,
        val headerSize: Int,
        val stringCount: Int,
        val styleCount: Int,
        val flags: Int,
        val strings: MutableList<String>,
        val rawEntries: List<ByteArray>,
        val styleOffsetsBytes: ByteArray,
        val stylesDataBytes: ByteArray,
    )

    fun isValidArsc(bytes: ByteArray): Boolean {
        if (bytes.size < 40) return false
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val type = buf.getShort(0).toInt() and 0xFFFF
        val headerSize = buf.getShort(2).toInt() and 0xFFFF
        val tableSize = buf.getInt(4)
        val pkgCount = buf.getInt(8)
        return type == RES_TABLE_TYPE &&
            headerSize in 12..bytes.size &&
            tableSize in 40..bytes.size &&
            pkgCount >= 1
    }

    fun redactSensitiveStrings(
        arscBytes: ByteArray,
        protectedResourceIds: Set<Int> = emptySet(),
        protectedPathsOut: MutableSet<String>? = null,
    ): ArscRedactResult {
        if (!isValidArsc(arscBytes)) {
            return ArscRedactResult(arscBytes, 0, emptyList())
        }
        val buf = ByteBuffer.wrap(arscBytes).order(ByteOrder.LITTLE_ENDIAN)
        val tableHeaderSize = buf.getShort(2).toInt() and 0xFFFF
        val tableSize = buf.getInt(4)

        val globalPool = parseStringPool(arscBytes, buf, tableHeaderSize, tableSize)
            ?: return ArscRedactResult(arscBytes, 0, emptyList())

        val keyMap = HashMap<Int, LinkedHashSet<String>>()
        val protectedStringIndices = HashSet<Int>()
        var chunkOff = globalPool.startOffset + globalPool.chunkSize
        while (chunkOff + 8 <= tableSize) {
            val chunkType = buf.getShort(chunkOff).toInt() and 0xFFFF
            val chunkSize = buf.getInt(chunkOff + 4)
            if (chunkSize < 8 || chunkOff + chunkSize > tableSize) break
            if (chunkType == RES_TABLE_PACKAGE_TYPE) {
                collectPackageStringKeys(
                    bytes = arscBytes,
                    buf = buf,
                    pkgStart = chunkOff,
                    pkgEnd = chunkOff + chunkSize,
                    keyMap = keyMap,
                    protectedResourceIds = protectedResourceIds,
                    protectedStringIndices = protectedStringIndices,
                )
            }
            chunkOff += chunkSize
        }

        if (protectedPathsOut != null && protectedStringIndices.isNotEmpty()) {
            for (strIdx in protectedStringIndices) {
                val pathVal = globalPool.strings.getOrNull(strIdx)?.lowercase() ?: continue
                if (pathVal.startsWith("res/") || pathVal.startsWith("r/")) {
                    protectedPathsOut.add(pathVal)
                }
            }
        }

        val redactedKeys = LinkedHashSet<String>()
        val modifiedIndices = HashSet<Int>()
        var redactedCount = 0
        for (idx in 0 until globalPool.strings.size) {
            if (idx in protectedStringIndices) continue
            val value = globalPool.strings[idx]
            val keys = keyMap[idx] ?: emptySet()
            if (shouldRedact(value, keys)) {
                globalPool.strings[idx] = if (idx < globalPool.styleCount) {
                    maskPreservingLength(value)
                } else {
                    "_"
                }
                modifiedIndices.add(idx)
                redactedCount++
                keys.forEach { redactedKeys += it }
            }
        }

        if (redactedCount == 0) {
            return ArscRedactResult(arscBytes, 0, emptyList())
        }

        val newPoolBytes = encodeStringPool(globalPool, modifiedIndices)
        val tailStart = globalPool.startOffset + globalPool.chunkSize
        val tailLen = tableSize - tailStart
        val trailingLen = arscBytes.size - tableSize

        val out = ByteArray(tableHeaderSize + newPoolBytes.size + tailLen + trailingLen)
        System.arraycopy(arscBytes, 0, out, 0, tableHeaderSize)
        System.arraycopy(newPoolBytes, 0, out, tableHeaderSize, newPoolBytes.size)
        if (tailLen > 0) {
            System.arraycopy(arscBytes, tailStart, out, tableHeaderSize + newPoolBytes.size, tailLen)
        }
        if (trailingLen > 0) {
            System.arraycopy(arscBytes, tableSize, out, tableHeaderSize + newPoolBytes.size + tailLen, trailingLen)
        }

        ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(4, tableHeaderSize + newPoolBytes.size + tailLen)

        return ArscRedactResult(
            redactedArscBytes = out,
            redactedCount = redactedCount,
            redactedKeys = redactedKeys.toList(),
        )
    }

    private fun maskPreservingLength(value: String): String {
        val chars = CharArray(value.length)
        for (i in value.indices) {
            val ch = value[i]
            chars[i] = if (ch.isWhitespace()) ch else '_'
        }
        return String(chars)
    }

    private fun shouldRedact(
        value: String,
        keyNames: Set<String>,
    ): Boolean {
        val trimmed = value.trim()
        if (trimmed.length < 2) return false
        if (isResourceFilePath(trimmed)) return false
        if (isHarmlessSchemaUrl(trimmed)) return false

        // Never break launcher/display app_name or notification channel labels unless value itself is a hard secret
        if (keyNames.isNotEmpty() && keyNames.all { raw ->
                val lower = raw.lowercase()
                lower == "app_name" ||
                    lower == "application_name" ||
                    lower.contains("notification_channel") ||
                    lower.contains("channel_name") ||
                    lower.startsWith("fcm_fallback_")
            } && !matchesHardSecretValue(trimmed)
        ) {
            return false
        }

        if (matchesHardSecretValue(trimmed)) {
            return true
        }

        if (keyNames.isNotEmpty() && keyNames.all { isSafeFrameworkUiKey(it) }) {
            return false
        }

        val hasExactFirebaseKey = keyNames.any { FIREBASE_EXACT_KEYS.contains(it.lowercase()) }
        val hasSensitiveSubstring = keyNames.any { rawKey ->
            val key = rawKey.lowercase()
            SECRET_KEY_SUBSTRINGS.any { sub -> key.contains(sub) }
        }
        if (hasExactFirebaseKey || hasSensitiveSubstring) {
            if (trimmed.equals("true", ignoreCase = true) || trimmed.equals("false", ignoreCase = true)) {
                return false
            }
            if (!hasExactFirebaseKey && looksLikeHumanUiText(trimmed)) {
                return false
            }
            return true
        }

        return false
    }

    private fun looksLikeHumanUiText(trimmed: String): Boolean {
        if (!trimmed.contains(' ')) return false
        if (trimmed.contains("://") || trimmed.contains("eyJ") || trimmed.startsWith("{") || trimmed.startsWith("[")) {
            return false
        }
        if (trimmed.endsWith("?") || trimmed.endsWith(".") || trimmed.endsWith("!") || trimmed.endsWith(":")) {
            return true
        }
        val words = trimmed.split(' ').filter { it.isNotEmpty() }
        return words.size >= 3 && words.none { it.contains('=') || it.length >= 32 }
    }

    private fun isResourceFilePath(value: String): Boolean {
        if (value.startsWith("res/") || value.startsWith("r/") || value.startsWith("assets/")) {
            return true
        }
        val lower = value.lowercase()
        return lower.endsWith(".xml") ||
            lower.endsWith(".png") ||
            lower.endsWith(".webp") ||
            lower.endsWith(".jpg") ||
            lower.endsWith(".jpeg") ||
            lower.endsWith(".gif") ||
            lower.endsWith(".ttf") ||
            lower.endsWith(".otf") ||
            lower.endsWith(".ogg") ||
            lower.endsWith(".mp3") ||
            lower.endsWith(".mp4") ||
            lower.endsWith(".wav")
    }

    private fun isHarmlessSchemaUrl(value: String): Boolean {
        val lower = value.lowercase()
        return HARMLESS_URL_HOSTS.any { lower.contains(it) }
    }

    private fun isSafeFrameworkUiKey(key: String): Boolean {
        val lower = key.lowercase()
        return SAFE_UI_KEY_PREFIXES.any { lower.startsWith(it) } ||
            SAFE_UI_KEY_SUFFIXES.any { lower.endsWith(it) }
    }

    private fun matchesHardSecretValue(value: String): Boolean {
        return GOOGLE_API_KEY_REGEX.containsMatchIn(value) ||
            FIREBASE_APP_ID_REGEX.containsMatchIn(value) ||
            CLOUD_DOMAIN_REGEX.containsMatchIn(value) ||
            CONNECTION_URI_REGEX.containsMatchIn(value) ||
            FIREBASE_STORAGE_GS_REGEX.containsMatchIn(value) ||
            ADMOB_ID_REGEX.containsMatchIn(value) ||
            ANALYTICS_ID_REGEX.containsMatchIn(value) ||
            LEGACY_FCM_REGEX.containsMatchIn(value) ||
            TELEGRAM_BOT_REGEX.containsMatchIn(value) ||
            JWT_REGEX.containsMatchIn(value) ||
            TOKEN_PREFIX_REGEX.containsMatchIn(value) ||
            BARE_IPV4_ENDPOINT_REGEX.containsMatchIn(value)
    }

    private fun collectPackageStringKeys(
        bytes: ByteArray,
        buf: ByteBuffer,
        pkgStart: Int,
        pkgEnd: Int,
        keyMap: HashMap<Int, LinkedHashSet<String>>,
        protectedResourceIds: Set<Int>,
        protectedStringIndices: MutableSet<Int>,
    ) {
        val pkgHeaderSize = buf.getShort(pkgStart + 2).toInt() and 0xFFFF
        if (pkgHeaderSize < 284 || pkgStart + pkgHeaderSize > pkgEnd) return
        val pkgId = buf.getInt(pkgStart + 8)

        val keyStringsRel = buf.getInt(pkgStart + 276)
        if (keyStringsRel <= 0 || pkgStart + keyStringsRel + 28 > pkgEnd) return
        val keyPool = parseStringPool(bytes, buf, pkgStart + keyStringsRel, pkgEnd) ?: return

        var subOff = pkgStart + pkgHeaderSize
        while (subOff + 8 <= pkgEnd) {
            val subType = buf.getShort(subOff).toInt() and 0xFFFF
            val subHeaderSize = buf.getShort(subOff + 2).toInt() and 0xFFFF
            val subSize = buf.getInt(subOff + 4)
            if (subSize < 8 || subOff + subSize > pkgEnd) break

            if (subType == RES_TABLE_TYPE_TYPE && subHeaderSize >= 20 && subOff + 20 <= pkgEnd) {
                val subEnd = subOff + subSize
                val typeId = bytes[subOff + 8].toInt() and 0xFF
                val typeFlags = bytes[subOff + 9].toInt() and 0xFF
                val entryCount = buf.getInt(subOff + 12)
                val entriesStart = buf.getInt(subOff + 16)
                val offsetsBase = subOff + subHeaderSize
                val dataBase = subOff + entriesStart
                if (entryCount > 0 && entriesStart >= subHeaderSize && dataBase <= subEnd) {
                    val isSparse = (typeFlags and TYPE_FLAG_SPARSE) != 0
                    val isOffset16 = (typeFlags and TYPE_FLAG_OFFSET16) != 0
                    for (i in 0 until entryCount) {
                        val entryIndex: Int
                        val relOffset: Int
                        if (isSparse) {
                            val pairPos = offsetsBase + i * 4
                            if (pairPos + 4 > dataBase) break
                            entryIndex = buf.getShort(pairPos).toInt() and 0xFFFF
                            val rawOff16 = buf.getShort(pairPos + 2).toInt() and 0xFFFF
                            if (rawOff16 == 0xFFFF) continue
                            relOffset = rawOff16 * 4
                        } else if (isOffset16) {
                            val offPos = offsetsBase + i * 2
                            if (offPos + 2 > dataBase) break
                            entryIndex = i
                            val rawOff16 = buf.getShort(offPos).toInt() and 0xFFFF
                            if (rawOff16 == 0xFFFF) continue
                            relOffset = rawOff16 * 4
                        } else {
                            val offPos = offsetsBase + i * 4
                            if (offPos + 4 > dataBase) break
                            entryIndex = i
                            val rawOff32 = buf.getInt(offPos)
                            if (rawOff32 == -1) continue
                            relOffset = rawOff32
                        }

                        val resId = (pkgId shl 24) or (typeId shl 16) or (entryIndex and 0xFFFF)
                        val isProtectedRes = resId in protectedResourceIds

                        val entryPos = dataBase + relOffset
                        if (entryPos < dataBase || entryPos + 8 > subEnd) continue

                        val sizeOrKey = buf.getShort(entryPos).toInt() and 0xFFFF
                        val entryFlags = buf.getShort(entryPos + 2).toInt() and 0xFFFF

                        if ((entryFlags and ENTRY_FLAG_COMPACT) != 0) {
                            val dataType = (entryFlags ushr 8) and 0xFF
                            if (dataType == TYPE_STRING) {
                                val strIdx = buf.getInt(entryPos + 4)
                                if (strIdx >= 0) {
                                    if (isProtectedRes) protectedStringIndices.add(strIdx)
                                    val keyName = keyPool.strings.getOrNull(sizeOrKey)
                                    if (!keyName.isNullOrEmpty()) {
                                        keyMap.getOrPut(strIdx) { LinkedHashSet(2) }.add(keyName)
                                    }
                                }
                            }
                        } else if ((entryFlags and ENTRY_FLAG_COMPLEX) != 0) {
                            val entrySize = sizeOrKey
                            if (entrySize < 16 || entryPos + entrySize > subEnd) continue
                            val keyIdx = buf.getInt(entryPos + 4)
                            val keyName = keyPool.strings.getOrNull(keyIdx).orEmpty()
                            val itemCount = buf.getInt(entryPos + 12).coerceIn(0, 4096)
                            var itemPos = entryPos + entrySize
                            for (m in 0 until itemCount) {
                                if (itemPos + 12 > subEnd) break
                                val dataType = bytes[itemPos + 7].toInt() and 0xFF
                                if (dataType == TYPE_STRING) {
                                    val strIdx = buf.getInt(itemPos + 8)
                                    if (strIdx >= 0) {
                                        if (isProtectedRes) protectedStringIndices.add(strIdx)
                                        if (keyName.isNotEmpty()) {
                                            keyMap.getOrPut(strIdx) { LinkedHashSet(2) }.add(keyName)
                                        }
                                    }
                                }
                                itemPos += 12
                            }
                        } else {
                            val entrySize = sizeOrKey
                            if (entrySize < 8 || entryPos + entrySize + 8 > subEnd) continue
                            val keyIdx = buf.getInt(entryPos + 4)
                            val valPos = entryPos + entrySize
                            val dataType = bytes[valPos + 3].toInt() and 0xFF
                            if (dataType == TYPE_STRING) {
                                val strIdx = buf.getInt(valPos + 4)
                                if (strIdx >= 0) {
                                    if (isProtectedRes) protectedStringIndices.add(strIdx)
                                    val keyName = keyPool.strings.getOrNull(keyIdx)
                                    if (!keyName.isNullOrEmpty()) {
                                        keyMap.getOrPut(strIdx) { LinkedHashSet(2) }.add(keyName)
                                    }
                                }
                            }
                        }
                    }
                }
            }
            subOff += subSize
        }
    }

    private fun parseStringPool(
        bytes: ByteArray,
        buf: ByteBuffer,
        poolOff: Int,
        limit: Int,
    ): ParsedStringPool? {
        if (poolOff + 28 > limit) return null
        val type = buf.getShort(poolOff).toInt() and 0xFFFF
        val headerSize = buf.getShort(poolOff + 2).toInt() and 0xFFFF
        val chunkSize = buf.getInt(poolOff + 4)
        if (type != RES_STRING_POOL_TYPE || headerSize < 28 || chunkSize < headerSize || poolOff + chunkSize > limit) {
            return null
        }

        val stringCount = buf.getInt(poolOff + 8)
        val styleCount = buf.getInt(poolOff + 12)
        val flags = buf.getInt(poolOff + 16)
        val stringsStart = buf.getInt(poolOff + 20)
        val stylesStart = buf.getInt(poolOff + 24)
        val isUtf8 = (flags and UTF8_FLAG) != 0

        if (stringCount < 0 || styleCount < 0) return null
        val offsetsEnd = poolOff + headerSize + stringCount * 4 + styleCount * 4
        if (offsetsEnd > poolOff + chunkSize) return null

        val strDataBase = poolOff + stringsStart
        val chunkEnd = poolOff + chunkSize
        val strings = ArrayList<String>(stringCount)
        val rawEntries = ArrayList<ByteArray>(stringCount)
        for (i in 0 until stringCount) {
            val rel = buf.getInt(poolOff + headerSize + i * 4)
            val sPos = strDataBase + rel
            if (sPos < strDataBase || sPos >= chunkEnd) {
                strings += ""
                rawEntries += ByteArray(0)
                continue
            }
            if (isUtf8) {
                var p = sPos
                val (_, nextAfterU16) = readLen8(bytes, p, chunkEnd)
                p = nextAfterU16
                val (u8Len, textPos) = readLen8(bytes, p, chunkEnd)
                val safeLen = u8Len.coerceIn(0, chunkEnd - textPos)
                strings += String(bytes, textPos, safeLen, Charsets.UTF_8)
                val nulEnd = if (textPos + safeLen < chunkEnd && bytes[textPos + safeLen] == 0.toByte()) {
                    textPos + safeLen + 1
                } else {
                    textPos + safeLen
                }
                rawEntries += if (nulEnd > textPos + safeLen) {
                    bytes.copyOfRange(sPos, nulEnd)
                } else {
                    ByteArray(0)
                }
            } else {
                val (u16Len, textPos) = readLen16(bytes, buf, sPos, chunkEnd)
                val safeBytes = (u16Len * 2).coerceIn(0, chunkEnd - textPos)
                strings += String(bytes, textPos, safeBytes, Charsets.UTF_16LE)
                val hasNul = textPos + safeBytes + 2 <= chunkEnd &&
                    bytes[textPos + safeBytes] == 0.toByte() &&
                    bytes[textPos + safeBytes + 1] == 0.toByte()
                rawEntries += if (hasNul) {
                    bytes.copyOfRange(sPos, textPos + safeBytes + 2)
                } else {
                    ByteArray(0)
                }
            }
        }

        val styleOffsetsLen = styleCount * 4
        val styleOffsetsBytes = ByteArray(styleOffsetsLen)
        if (styleOffsetsLen > 0) {
            System.arraycopy(bytes, poolOff + headerSize + stringCount * 4, styleOffsetsBytes, 0, styleOffsetsLen)
        }

        val stylesDataBytes = if (styleCount > 0 && stylesStart > 0 && poolOff + stylesStart <= chunkEnd) {
            bytes.copyOfRange(poolOff + stylesStart, chunkEnd)
        } else {
            ByteArray(0)
        }

        return ParsedStringPool(
            startOffset = poolOff,
            chunkSize = chunkSize,
            headerSize = headerSize,
            stringCount = stringCount,
            styleCount = styleCount,
            flags = flags,
            strings = strings,
            rawEntries = rawEntries,
            styleOffsetsBytes = styleOffsetsBytes,
            stylesDataBytes = stylesDataBytes,
        )
    }

    private fun encodeStringPool(
        pool: ParsedStringPool,
        modifiedIndices: Set<Int>,
    ): ByteArray {
        val isUtf8 = (pool.flags and UTF8_FLAG) != 0
        val strOffsets = IntArray(pool.strings.size)
        val dataOut = ByteArrayOutputStream(maxOf(1024, pool.chunkSize))

        for (i in pool.strings.indices) {
            strOffsets[i] = dataOut.size()
            if (i !in modifiedIndices && i < pool.rawEntries.size && pool.rawEntries[i].isNotEmpty()) {
                dataOut.write(pool.rawEntries[i])
                continue
            }
            val s = pool.strings[i]
            if (isUtf8) {
                writeLen8(dataOut, s.length)
                val utf8 = s.toByteArray(Charsets.UTF_8)
                writeLen8(dataOut, utf8.size)
                dataOut.write(utf8)
                dataOut.write(0)
            } else {
                writeLen16(dataOut, s.length)
                val utf16 = s.toByteArray(Charsets.UTF_16LE)
                dataOut.write(utf16)
                dataOut.write(0)
                dataOut.write(0)
            }
        }

        while (dataOut.size() % 4 != 0) {
            dataOut.write(0)
        }
        val strDataBytes = dataOut.toByteArray()

        val headerSize = pool.headerSize
        val stringsStart = headerSize + pool.stringCount * 4 + pool.styleCount * 4
        val stylesStart = if (pool.styleCount > 0 && pool.stylesDataBytes.isNotEmpty()) {
            stringsStart + strDataBytes.size
        } else {
            0
        }
        val unpaddedTotal = stringsStart + strDataBytes.size + pool.stylesDataBytes.size
        val paddedTotal = (unpaddedTotal + 3) and 3.inv()

        val out = ByteArray(paddedTotal)
        val buf = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort(0, RES_STRING_POOL_TYPE.toShort())
        buf.putShort(2, headerSize.toShort())
        buf.putInt(4, paddedTotal)
        buf.putInt(8, pool.stringCount)
        buf.putInt(12, pool.styleCount)
        buf.putInt(16, pool.flags and SORTED_FLAG.inv())
        buf.putInt(20, stringsStart)
        buf.putInt(24, stylesStart)

        var offPos = headerSize
        for (offset in strOffsets) {
            buf.putInt(offPos, offset)
            offPos += 4
        }
        if (pool.styleOffsetsBytes.isNotEmpty()) {
            System.arraycopy(pool.styleOffsetsBytes, 0, out, offPos, pool.styleOffsetsBytes.size)
        }
        System.arraycopy(strDataBytes, 0, out, stringsStart, strDataBytes.size)
        if (pool.stylesDataBytes.isNotEmpty() && stylesStart > 0) {
            System.arraycopy(pool.stylesDataBytes, 0, out, stylesStart, pool.stylesDataBytes.size)
        }
        return out
    }

    private fun readLen8(bytes: ByteArray, pos: Int, limit: Int): Pair<Int, Int> {
        if (pos >= limit) return 0 to pos
        val first = bytes[pos].toInt() and 0xFF
        return if ((first and 0x80) != 0 && pos + 1 < limit) {
            val second = bytes[pos + 1].toInt() and 0xFF
            (((first and 0x7F) shl 8) or second) to (pos + 2)
        } else {
            first to (pos + 1)
        }
    }

    private fun writeLen8(out: ByteArrayOutputStream, len: Int) {
        if (len >= 0x80) {
            out.write(((len ushr 8) and 0x7F) or 0x80)
            out.write(len and 0xFF)
        } else {
            out.write(len and 0x7F)
        }
    }

    private fun readLen16(bytes: ByteArray, buf: ByteBuffer, pos: Int, limit: Int): Pair<Int, Int> {
        if (pos + 2 > limit) return 0 to pos
        val first = buf.getShort(pos).toInt() and 0xFFFF
        return if ((first and 0x8000) != 0 && pos + 4 <= limit) {
            val second = buf.getShort(pos + 2).toInt() and 0xFFFF
            (((first and 0x7FFF) shl 16) or second) to (pos + 4)
        } else {
            first to (pos + 2)
        }
    }

    private fun writeLen16(out: ByteArrayOutputStream, len: Int) {
        if (len >= 0x8000) {
            val high = ((len ushr 16) and 0x7FFF) or 0x8000
            val low = len and 0xFFFF
            out.write(high and 0xFF)
            out.write((high ushr 8) and 0xFF)
            out.write(low and 0xFF)
            out.write((low ushr 8) and 0xFF)
        } else {
            out.write(len and 0xFF)
            out.write((len ushr 8) and 0xFF)
        }
    }
}
