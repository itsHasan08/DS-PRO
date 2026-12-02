package com.example.domain.engine

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

data class AxmlPatchOptions(
    val disableDebuggable: Boolean = false,
    val injectGuardProvider: Boolean = false,
    val enableCoreProtection: Boolean = false,
    val ensurePlayQueries: Boolean = false,
    val ensureCaptureQueries: Boolean = false,
    val protectionIdentifier: String = "",
    val packageName: String = "",
    val guardProviderClass: String = AxmlManifestPatcher.GUARD_PROVIDER_CLASS,
    val guardAuthority: String = "",
    val coreAppClass: String = AxmlManifestPatcher.CORE_APP_CLASS,
    val coreFactoryClass: String = AxmlManifestPatcher.CORE_FACTORY_CLASS,
    val clearTestOnly: Boolean = false,
    val removeProtectionIdentifier: Boolean = false,
    val replaceGuardProviderClass: String = "",
)

data class AxmlPatchResult(
    val manifestBytes: ByteArray,
    val debuggableDisabled: Boolean,
    val guardProviderInjected: Boolean,
    val coreProtectionInjected: Boolean = false,
    val playQueriesInjected: Boolean = false,
    val captureQueriesInjected: Boolean = false,
    val protectionIdentifierEmbedded: Boolean = false,
    val originalAppClass: String = "",
    val originalFactoryClass: String = "",
    val manifestPackageName: String = "",
    val guardProviderClass: String = "",
    val coreAppClass: String = "",
    val coreFactoryClass: String = "",
    val entryClassCandidates: List<String> = emptyList(),
    val testOnlyCleared: Boolean = false,
)

data class AxmlSecuritySummary(
    val packageName: String,
    val isDebuggable: Boolean,
    val allowsBackup: Boolean,
    val hasGuardProvider: Boolean,
    val hasCoreProtection: Boolean,
    val protectionIdentifier: String? = null,
)

/**
 * Parses and modifies compiled binary AndroidManifest.xml (AXML) chunks directly.
 */
object AxmlManifestPatcher {

    private const val RES_XML_TYPE = 0x0003
    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_XML_RESOURCE_MAP_TYPE = 0x0180
    private const val RES_XML_START_NAMESPACE_TYPE = 0x0100
    private const val RES_XML_END_NAMESPACE_TYPE = 0x0101
    private const val RES_XML_START_ELEMENT_TYPE = 0x0102
    private const val RES_XML_END_ELEMENT_TYPE = 0x0103
    private const val RES_XML_CDATA_TYPE = 0x0104

    private const val UTF8_FLAG = 0x00000100
    private const val TYPE_REFERENCE = 0x01
    private const val TYPE_STRING = 0x03
    private const val TYPE_INT_DEC = 0x10
    private const val TYPE_INT_BOOLEAN = 0x12

    private const val ANDROID_NS = "http://schemas.android.com/apk/res/android"
    const val GUARD_PROVIDER_CLASS = "com.dspro.guard.DsProGuardProvider"
    const val CORE_APP_CLASS = "com.dspro.core.DsProApplication"
    const val CORE_FACTORY_CLASS = "com.dspro.core.DsProComponentFactory"
    const val PROTECTION_IDENTIFIER_META_NAME = "com.dspro.protection.IDENTIFIER"
    const val PROTECTION_IDENTIFIER_VALUE = "DS 专业版"

    val CAPTURE_TOOL_PACKAGES: List<String> = listOf(
        "com.guoshi.httpcanary",
        "com.guoshi.httpcanary.premium",
        "com.guoshi.httpcanary.pro",
        "com.guoshi.httpcanary.mod",
        "com.httpcanary.pro",
        "app.greyshirts.sslcapture",
        "app.greyshirts.sslcapture.pro",
        "com.emanuelef.remote_capture",
        "com.emanuelef.remote_capture.debug",
        "com.reqable.android",
        "com.reqable.android.debug",
        "com.network.proxy",
        "com.network.proxy.pin",
        "tech.httptoolkit.android",
        "tech.httptoolkit.android.v1",
        "com.minhui.networkcapture",
        "com.minhui.networkcapture.pro",
        "com.huaban.networkcapture",
        "jp.co.taosoftware.android.packetcapture",
        "jp.co.taosoftware.android.packetcapturepro",
        "com.egorovandreyrm.pcapremote",
        "org.sandroproxy.drony",
        "org.sandroproxy.proxy",
        "com.evbadroid.proxymon",
        "com.xk72.charles",
        "org.proxydroid",
        "com.stormsniffer",
    )

    private const val ATTR_NAME = 0x01010003
    private const val ATTR_DEBUGGABLE = 0x0101000f
    private const val ATTR_EXPORTED = 0x01010010
    private const val ATTR_MULTIPROCESS = 0x01010013
    private const val ATTR_AUTHORITIES = 0x01010018
    private const val ATTR_VALUE = 0x01010024
    private const val ATTR_TEST_ONLY = 0x01010272
    private const val ATTR_ALLOW_BACKUP = 0x01010280
    private const val ATTR_INIT_ORDER = 0x010103a8
    private const val ATTR_APP_COMPONENT_FACTORY = 0x0101057a
    private const val GUARD_INIT_ORDER = 1999999999

    private data class StyleSpan(
        var nameIdx: Int,
        val firstChar: Int,
        val lastChar: Int,
    )

    private data class AxmlAttribute(
        var nsIdx: Int,
        var nameIdx: Int,
        var rawValueIdx: Int,
        val valueSize: Int,
        val res0: Int,
        var dataType: Int,
        var data: Int,
    )

    private sealed class XmlChunk {
        data class StartNamespace(
            val lineNumber: Int,
            var commentIdx: Int,
            var prefixIdx: Int,
            var uriIdx: Int,
        ) : XmlChunk()

        data class EndNamespace(
            val lineNumber: Int,
            var commentIdx: Int,
            var prefixIdx: Int,
            var uriIdx: Int,
        ) : XmlChunk()

        data class StartElement(
            val lineNumber: Int,
            var commentIdx: Int,
            var nsIdx: Int,
            var nameIdx: Int,
            val attrStart: Int,
            val attrSize: Int,
            var idIndex: Int,
            var classIndex: Int,
            var styleIndex: Int,
            val attributes: MutableList<AxmlAttribute>,
        ) : XmlChunk()

        data class EndElement(
            val lineNumber: Int,
            var commentIdx: Int,
            var nsIdx: Int,
            var nameIdx: Int,
        ) : XmlChunk()

        data class Cdata(
            val lineNumber: Int,
            var commentIdx: Int,
            var dataIdx: Int,
            val valueSize: Int,
            val res0: Int,
            val dataType: Int,
            var data: Int,
        ) : XmlChunk()

        data class RawChunk(
            val bytes: ByteArray,
        ) : XmlChunk()
    }

    private class ParsedAxml(
        val strings: MutableList<String>,
        val styles: MutableList<MutableList<StyleSpan>>,
        val resourceMap: MutableList<Int>,
        val chunks: MutableList<XmlChunk>,
    ) {
        fun shiftStringIndices(fromIndex: Int, delta: Int) {
            if (delta == 0) return
            styles.forEach { spanList ->
                spanList.forEach { span ->
                    if (span.nameIdx >= fromIndex) span.nameIdx += delta
                }
            }
            chunks.forEach { chunk ->
                when (chunk) {
                    is XmlChunk.StartNamespace -> {
                        if (chunk.commentIdx >= fromIndex) chunk.commentIdx += delta
                        if (chunk.prefixIdx >= fromIndex) chunk.prefixIdx += delta
                        if (chunk.uriIdx >= fromIndex) chunk.uriIdx += delta
                    }
                    is XmlChunk.EndNamespace -> {
                        if (chunk.commentIdx >= fromIndex) chunk.commentIdx += delta
                        if (chunk.prefixIdx >= fromIndex) chunk.prefixIdx += delta
                        if (chunk.uriIdx >= fromIndex) chunk.uriIdx += delta
                    }
                    is XmlChunk.StartElement -> {
                        if (chunk.commentIdx >= fromIndex) chunk.commentIdx += delta
                        if (chunk.nsIdx >= fromIndex) chunk.nsIdx += delta
                        if (chunk.nameIdx >= fromIndex) chunk.nameIdx += delta
                        chunk.attributes.forEach { attr ->
                            if (attr.nsIdx >= fromIndex) attr.nsIdx += delta
                            if (attr.nameIdx >= fromIndex) attr.nameIdx += delta
                            if (attr.rawValueIdx >= fromIndex) attr.rawValueIdx += delta
                            if (attr.dataType == TYPE_STRING && attr.data >= fromIndex) attr.data += delta
                        }
                    }
                    is XmlChunk.EndElement -> {
                        if (chunk.commentIdx >= fromIndex) chunk.commentIdx += delta
                        if (chunk.nsIdx >= fromIndex) chunk.nsIdx += delta
                        if (chunk.nameIdx >= fromIndex) chunk.nameIdx += delta
                    }
                    is XmlChunk.Cdata -> {
                        if (chunk.commentIdx >= fromIndex) chunk.commentIdx += delta
                        if (chunk.dataIdx >= fromIndex) chunk.dataIdx += delta
                        if (chunk.dataType == TYPE_STRING && chunk.data >= fromIndex) chunk.data += delta
                    }
                    is XmlChunk.RawChunk -> Unit
                }
            }
        }

        fun ensureResourceAttrString(name: String, resId: Int): Int {
            val existing = resourceMap.indexOf(resId)
            if (existing >= 0) return existing

            val insertIdx = resourceMap.size
            shiftStringIndices(insertIdx, 1)
            strings.add(insertIdx, name)
            if (styles.size > insertIdx) {
                styles.add(insertIdx, mutableListOf())
            }
            resourceMap.add(insertIdx, resId)
            return insertIdx
        }

        fun ensurePlainString(value: String): Int {
            val existing = strings.indexOfFirst { it == value }
            if (existing >= 0) return existing
            strings.add(value)
            return strings.lastIndex
        }
    }

    fun resolvePackageName(axmlBytes: ByteArray): String {
        return runCatching { resolvePackageName(parse(axmlBytes)) }.getOrDefault("")
    }

    fun collectReferencedResourceIds(axmlBytes: ByteArray): Set<Int> {
        return runCatching {
            val doc = parse(axmlBytes)
            val ids = LinkedHashSet<Int>()
            for (chunk in doc.chunks) {
                if (chunk is XmlChunk.StartElement) {
                    for (attr in chunk.attributes) {
                        if (attr.dataType == TYPE_REFERENCE && attr.data != 0 && attr.data != -1) {
                            ids.add(attr.data)
                        }
                    }
                }
            }
            ids
        }.getOrDefault(emptySet())
    }

    fun inspectSecuritySummary(axmlBytes: ByteArray): AxmlSecuritySummary? {
        return runCatching {
            val doc = parse(axmlBytes)
            val pkg = resolvePackageName(doc)
            val app = doc.chunks.filterIsInstance<XmlChunk.StartElement>()
                .firstOrNull { doc.strings.getOrNull(it.nameIdx) == "application" }
            val dbg = app?.attributes?.firstOrNull {
                doc.resourceMap.getOrNull(it.nameIdx) == ATTR_DEBUGGABLE
            }?.let { it.data != 0 } ?: false
            val bkp = app?.attributes?.firstOrNull {
                doc.resourceMap.getOrNull(it.nameIdx) == ATTR_ALLOW_BACKUP
            }?.let { it.data != 0 } ?: true
            val hasGuard = doc.chunks.filterIsInstance<XmlChunk.StartElement>().any { elem ->
                doc.strings.getOrNull(elem.nameIdx) == "provider" &&
                    elem.attributes.any { attr ->
                        doc.resourceMap.getOrNull(attr.nameIdx) == ATTR_NAME &&
                            attr.dataType == TYPE_STRING &&
                            doc.strings.getOrNull(attr.data) == GUARD_PROVIDER_CLASS
                    }
            }
            val appClassAttr = app?.let { getStringAttr(doc, it, ATTR_NAME) }.orEmpty()
            val hasCore = app != null && (
                appClassAttr == CORE_APP_CLASS ||
                    getStringAttr(doc, app, ATTR_APP_COMPONENT_FACTORY) == CORE_FACTORY_CLASS
                )
            val protectionId = doc.chunks.filterIsInstance<XmlChunk.StartElement>()
                .firstOrNull { elem ->
                    doc.strings.getOrNull(elem.nameIdx) == "meta-data" &&
                        getAttrStringByNameOrResId(doc, elem, "name", ATTR_NAME) == PROTECTION_IDENTIFIER_META_NAME
                }?.let { elem ->
                    getAttrStringByNameOrResId(doc, elem, "value", ATTR_VALUE).takeIf { it.isNotBlank() }
                }
            AxmlSecuritySummary(
                packageName = pkg,
                isDebuggable = dbg,
                allowsBackup = bkp,
                hasGuardProvider = hasGuard,
                hasCoreProtection = hasCore,
                protectionIdentifier = protectionId,
            )
        }.getOrNull()
    }

    fun hasTestOnlyTrue(axmlBytes: ByteArray): Boolean {
        return runCatching {
            val doc = parse(axmlBytes)
            val app = doc.chunks.filterIsInstance<XmlChunk.StartElement>()
                .firstOrNull { doc.strings.getOrNull(it.nameIdx) == "application" } ?: return@runCatching false
            app.attributes.any { attr ->
                (doc.resourceMap.getOrNull(attr.nameIdx) == ATTR_TEST_ONLY ||
                    doc.strings.getOrNull(attr.nameIdx) == "testOnly") && attr.data != 0
            }
        }.getOrDefault(false)
    }

    fun extractEntryClassCandidates(axmlBytes: ByteArray, packageName: String = ""): List<String> {
        return runCatching {
            val doc = parse(axmlBytes)
            val manifestPkg = resolvePackageName(doc).ifBlank { packageName }
            extractEntryClassCandidatesFromDoc(doc, manifestPkg)
        }.getOrDefault(emptyList())
    }

    fun patch(axmlBytes: ByteArray, options: AxmlPatchOptions): AxmlPatchResult {
        val identifier = options.protectionIdentifier.trim()
        val hasTestOnlyFlag = options.clearTestOnly && hasTestOnlyTrue(axmlBytes)
        if (!options.disableDebuggable &&
            !options.injectGuardProvider &&
            !options.enableCoreProtection &&
            !options.ensurePlayQueries &&
            !options.ensureCaptureQueries &&
            !options.removeProtectionIdentifier &&
            !hasTestOnlyFlag &&
            identifier.isEmpty()
        ) {
            val doc = runCatching { parse(axmlBytes) }.getOrNull()
            val pkg = if (doc != null) resolvePackageName(doc).ifBlank { options.packageName } else options.packageName
            val candidates = if (doc != null) extractEntryClassCandidatesFromDoc(doc, pkg) else emptyList()
            return AxmlPatchResult(
                manifestBytes = axmlBytes,
                debuggableDisabled = false,
                guardProviderInjected = false,
                coreProtectionInjected = false,
                playQueriesInjected = false,
                captureQueriesInjected = false,
                protectionIdentifierEmbedded = false,
                manifestPackageName = pkg,
                entryClassCandidates = candidates,
            )
        }

        val doc = parse(axmlBytes)
        val manifestPkg = resolvePackageName(doc).ifBlank { options.packageName }
        val prePatchEntryCandidates = extractEntryClassCandidatesFromDoc(doc, manifestPkg)

        val appIdx = doc.chunks.indexOfFirst { chunk ->
            chunk is XmlChunk.StartElement && doc.strings.getOrNull(chunk.nameIdx) == "application"
        }
        require(appIdx >= 0) { "Binary AndroidManifest.xml missing <application> element." }
        val appElem = doc.chunks[appIdx] as XmlChunk.StartElement

        var debuggableDisabled = false
        var guardProviderInjected = false
        var coreProtectionInjected = false
        var playQueriesInjected = false
        var captureQueriesInjected = false
        var protectionIdentifierEmbedded = false
        var originalAppClass = ""
        var originalFactoryClass = ""
        var testOnlyCleared = false

        val effGuardProviderClass = options.guardProviderClass.ifBlank { GUARD_PROVIDER_CLASS }
        val effCoreAppClass = options.coreAppClass.ifBlank { CORE_APP_CLASS }
        val effCoreFactoryClass = options.coreFactoryClass.ifBlank { CORE_FACTORY_CLASS }

        if (options.clearTestOnly) {
            val testOnlyAttr = appElem.attributes.firstOrNull { attr ->
                doc.resourceMap.getOrNull(attr.nameIdx) == ATTR_TEST_ONLY ||
                    doc.strings.getOrNull(attr.nameIdx) == "testOnly"
            }
            if (testOnlyAttr != null && testOnlyAttr.data != 0) {
                testOnlyAttr.rawValueIdx = -1
                testOnlyAttr.dataType = TYPE_INT_BOOLEAN
                testOnlyAttr.data = 0
                testOnlyCleared = true
            }
        }

        if (options.disableDebuggable) {
            val attrNameIdx = doc.ensureResourceAttrString("debuggable", ATTR_DEBUGGABLE)
            val androidNsIdx = ensureAndroidNsIndex(doc)
            setOrInsertBooleanAttr(doc, appElem, androidNsIdx, attrNameIdx, ATTR_DEBUGGABLE, false)
            debuggableDisabled = true
        }

        if (options.enableCoreProtection) {
            val nameAttrIdx = doc.ensureResourceAttrString("name", ATTR_NAME)
            val factoryAttrIdx = doc.ensureResourceAttrString("appComponentFactory", ATTR_APP_COMPONENT_FACTORY)
            val androidNsIdx = ensureAndroidNsIndex(doc)
            val coreAppValIdx = doc.ensurePlainString(effCoreAppClass)
            val coreFactoryValIdx = doc.ensurePlainString(effCoreFactoryClass)

            val prevAppRaw = getStringAttr(doc, appElem, ATTR_NAME)
            if (prevAppRaw.isNotBlank() && prevAppRaw != effCoreAppClass && prevAppRaw != CORE_APP_CLASS) {
                originalAppClass = normalizeClassName(prevAppRaw, manifestPkg)
            }
            val prevFactoryRaw = getStringAttr(doc, appElem, ATTR_APP_COMPONENT_FACTORY)
            if (prevFactoryRaw.isNotBlank() && prevFactoryRaw != effCoreFactoryClass && prevFactoryRaw != CORE_FACTORY_CLASS) {
                originalFactoryClass = normalizeClassName(prevFactoryRaw, manifestPkg)
            }

            setOrInsertStringAttr(doc, appElem, androidNsIdx, nameAttrIdx, ATTR_NAME, coreAppValIdx)
            setOrInsertStringAttr(doc, appElem, androidNsIdx, factoryAttrIdx, ATTR_APP_COMPONENT_FACTORY, coreFactoryValIdx)
            coreProtectionInjected = true
        }

        if (options.injectGuardProvider) {
            val pkg = manifestPkg.ifBlank { "app" }
            val effAuthority = options.guardAuthority.ifBlank { "$pkg.dspro.guard" }
            val replaceTarget = options.replaceGuardProviderClass.trim()
            val matchingNames = buildSet {
                add(effGuardProviderClass)
                add(GUARD_PROVIDER_CLASS)
                if (replaceTarget.isNotEmpty()) add(replaceTarget)
            }
            val existingProvider = doc.chunks.filterIsInstance<XmlChunk.StartElement>().firstOrNull { chunk ->
                doc.strings.getOrNull(chunk.nameIdx) == "provider" &&
                    chunk.attributes.any { attr ->
                        val attrResId = doc.resourceMap.getOrNull(attr.nameIdx)
                        val attrName = doc.strings.getOrNull(attr.nameIdx)
                        (attrResId == ATTR_NAME || attrName == "name") &&
                            attr.dataType == TYPE_STRING &&
                            doc.strings.getOrNull(attr.data) in matchingNames
                    }
            }

            if (existingProvider != null) {
                val androidNsIdx = ensureAndroidNsIndex(doc)
                val nameAttrIdx = doc.ensureResourceAttrString("name", ATTR_NAME)
                val authoritiesAttrIdx = doc.ensureResourceAttrString("authorities", ATTR_AUTHORITIES)
                val initOrderAttrIdx = doc.ensureResourceAttrString("initOrder", ATTR_INIT_ORDER)
                val classValIdx = doc.ensurePlainString(effGuardProviderClass)
                val authorityValIdx = doc.ensurePlainString(effAuthority)
                setOrInsertStringAttr(doc, existingProvider, androidNsIdx, nameAttrIdx, ATTR_NAME, classValIdx)
                setOrInsertStringAttr(doc, existingProvider, androidNsIdx, authoritiesAttrIdx, ATTR_AUTHORITIES, authorityValIdx)
                val initAttr = existingProvider.attributes.firstOrNull {
                    it.nameIdx == initOrderAttrIdx || doc.resourceMap.getOrNull(it.nameIdx) == ATTR_INIT_ORDER
                }
                if (initAttr != null) {
                    initAttr.dataType = TYPE_INT_DEC
                    initAttr.data = GUARD_INIT_ORDER
                }
            } else {
                val nameAttrIdx = doc.ensureResourceAttrString("name", ATTR_NAME)
                val exportedAttrIdx = doc.ensureResourceAttrString("exported", ATTR_EXPORTED)
                val multiprocessAttrIdx = doc.ensureResourceAttrString("multiprocess", ATTR_MULTIPROCESS)
                val authoritiesAttrIdx = doc.ensureResourceAttrString("authorities", ATTR_AUTHORITIES)
                val initOrderAttrIdx = doc.ensureResourceAttrString("initOrder", ATTR_INIT_ORDER)

                val androidNsIdx = ensureAndroidNsIndex(doc)
                val providerTagIdx = doc.ensurePlainString("provider")
                val classValIdx = doc.ensurePlainString(effGuardProviderClass)
                val authorityValIdx = doc.ensurePlainString(effAuthority)

                val providerStart = XmlChunk.StartElement(
                    lineNumber = appElem.lineNumber,
                    commentIdx = -1,
                    nsIdx = -1,
                    nameIdx = providerTagIdx,
                    attrStart = 20,
                    attrSize = 20,
                    idIndex = 0,
                    classIndex = 0,
                    styleIndex = 0,
                    attributes = mutableListOf(
                        AxmlAttribute(
                            nsIdx = androidNsIdx,
                            nameIdx = nameAttrIdx,
                            rawValueIdx = classValIdx,
                            valueSize = 8,
                            res0 = 0,
                            dataType = TYPE_STRING,
                            data = classValIdx,
                        ),
                        AxmlAttribute(
                            nsIdx = androidNsIdx,
                            nameIdx = exportedAttrIdx,
                            rawValueIdx = -1,
                            valueSize = 8,
                            res0 = 0,
                            dataType = TYPE_INT_BOOLEAN,
                            data = 0,
                        ),
                        AxmlAttribute(
                            nsIdx = androidNsIdx,
                            nameIdx = multiprocessAttrIdx,
                            rawValueIdx = -1,
                            valueSize = 8,
                            res0 = 0,
                            dataType = TYPE_INT_BOOLEAN,
                            data = -1,
                        ),
                        AxmlAttribute(
                            nsIdx = androidNsIdx,
                            nameIdx = authoritiesAttrIdx,
                            rawValueIdx = authorityValIdx,
                            valueSize = 8,
                            res0 = 0,
                            dataType = TYPE_STRING,
                            data = authorityValIdx,
                        ),
                        AxmlAttribute(
                            nsIdx = androidNsIdx,
                            nameIdx = initOrderAttrIdx,
                            rawValueIdx = -1,
                            valueSize = 8,
                            res0 = 0,
                            dataType = TYPE_INT_DEC,
                            data = GUARD_INIT_ORDER,
                        ),
                    ),
                )
                val providerEnd = XmlChunk.EndElement(
                    lineNumber = appElem.lineNumber,
                    commentIdx = -1,
                    nsIdx = -1,
                    nameIdx = providerTagIdx,
                )

                val currentAppIdx = doc.chunks.indexOf(appElem)
                doc.chunks.add(currentAppIdx + 1, providerEnd)
                doc.chunks.add(currentAppIdx + 1, providerStart)
            }
            guardProviderInjected = true
        }

        if (identifier.isNotEmpty()) {
            val nameAttrIdx = doc.ensureResourceAttrString("name", ATTR_NAME)
            val valueAttrIdx = doc.ensureResourceAttrString("value", ATTR_VALUE)
            val androidNsIdx = ensureAndroidNsIndex(doc)
            val metaValueValIdx = doc.ensurePlainString(identifier)

            val existingMeta = doc.chunks.filterIsInstance<XmlChunk.StartElement>().firstOrNull { elem ->
                doc.strings.getOrNull(elem.nameIdx) == "meta-data" &&
                    getAttrStringByNameOrResId(doc, elem, "name", ATTR_NAME) == PROTECTION_IDENTIFIER_META_NAME
            }
            if (existingMeta != null) {
                setOrInsertStringAttr(doc, existingMeta, androidNsIdx, valueAttrIdx, ATTR_VALUE, metaValueValIdx)
            } else {
                val metaDataTagIdx = doc.ensurePlainString("meta-data")
                val metaNameValIdx = doc.ensurePlainString(PROTECTION_IDENTIFIER_META_NAME)
                val metaStart = XmlChunk.StartElement(
                    lineNumber = appElem.lineNumber,
                    commentIdx = -1,
                    nsIdx = -1,
                    nameIdx = metaDataTagIdx,
                    attrStart = 20,
                    attrSize = 20,
                    idIndex = 0,
                    classIndex = 0,
                    styleIndex = 0,
                    attributes = mutableListOf(
                        AxmlAttribute(
                            nsIdx = androidNsIdx,
                            nameIdx = nameAttrIdx,
                            rawValueIdx = metaNameValIdx,
                            valueSize = 8,
                            res0 = 0,
                            dataType = TYPE_STRING,
                            data = metaNameValIdx,
                        ),
                        AxmlAttribute(
                            nsIdx = androidNsIdx,
                            nameIdx = valueAttrIdx,
                            rawValueIdx = metaValueValIdx,
                            valueSize = 8,
                            res0 = 0,
                            dataType = TYPE_STRING,
                            data = metaValueValIdx,
                        ),
                    ),
                )
                val metaEnd = XmlChunk.EndElement(
                    lineNumber = appElem.lineNumber,
                    commentIdx = -1,
                    nsIdx = -1,
                    nameIdx = metaDataTagIdx,
                )
                val currentAppIdx = doc.chunks.indexOf(appElem)
                doc.chunks.add(currentAppIdx + 1, metaEnd)
                doc.chunks.add(currentAppIdx + 1, metaStart)
            }
            protectionIdentifierEmbedded = true
        } else if (options.removeProtectionIdentifier) {
            removeMetaDataElementByName(doc, PROTECTION_IDENTIFIER_META_NAME)
        }

        if (options.ensurePlayQueries) {
            playQueriesInjected = ensurePlayPackageQueries(doc, appElem)
        }
        if (options.ensureCaptureQueries) {
            captureQueriesInjected = ensureCapturePackageQueries(doc, appElem)
        }

        return AxmlPatchResult(
            manifestBytes = encode(doc),
            debuggableDisabled = debuggableDisabled,
            guardProviderInjected = guardProviderInjected,
            coreProtectionInjected = coreProtectionInjected,
            playQueriesInjected = playQueriesInjected,
            captureQueriesInjected = captureQueriesInjected,
            protectionIdentifierEmbedded = protectionIdentifierEmbedded,
            originalAppClass = originalAppClass,
            originalFactoryClass = originalFactoryClass,
            manifestPackageName = manifestPkg,
            guardProviderClass = if (guardProviderInjected) effGuardProviderClass else "",
            coreAppClass = if (coreProtectionInjected) effCoreAppClass else "",
            coreFactoryClass = if (coreProtectionInjected) effCoreFactoryClass else "",
            entryClassCandidates = prePatchEntryCandidates,
            testOnlyCleared = testOnlyCleared,
        )
    }

    private fun extractEntryClassCandidatesFromDoc(doc: ParsedAxml, manifestPkg: String): List<String> {
        val candidates = LinkedHashSet<String>()
        fun toDescriptor(rawName: String): String? {
            val normalized = normalizeClassName(rawName, manifestPkg)
            if (normalized.isBlank() ||
                normalized == "android.app.Application" ||
                normalized == CORE_APP_CLASS
            ) {
                return null
            }
            return "L${normalized.replace('.', '/')};"
        }

        val appElem = doc.chunks.filterIsInstance<XmlChunk.StartElement>()
            .firstOrNull { doc.strings.getOrNull(it.nameIdx) == "application" }
        val appNameRaw = appElem?.let { getStringAttr(doc, it, ATTR_NAME) }.orEmpty()
        toDescriptor(appNameRaw)?.let { candidates += it }

        val launcherActivities = mutableListOf<String>()
        val otherActivities = mutableListOf<String>()
        var currentActivityClass: String? = null
        var currentActivityDepth = -1
        var hasMainAction = false
        var hasLauncherCategory = false
        var depth = 0

        for (chunk in doc.chunks) {
            when (chunk) {
                is XmlChunk.StartElement -> {
                    val tag = doc.strings.getOrNull(chunk.nameIdx)
                    if (depth == 2 && (tag == "activity" || tag == "activity-alias")) {
                        val rawAct = getAttrStringByNameOrResId(doc, chunk, "targetActivity", 0x01010202)
                            .ifBlank { getStringAttr(doc, chunk, ATTR_NAME) }
                        currentActivityClass = toDescriptor(rawAct)
                        currentActivityDepth = depth
                        hasMainAction = false
                        hasLauncherCategory = false
                    } else if (currentActivityClass != null && depth == 4 && tag == "action") {
                        if (getStringAttr(doc, chunk, ATTR_NAME) == "android.intent.action.MAIN") {
                            hasMainAction = true
                        }
                    } else if (currentActivityClass != null && depth == 4 && tag == "category") {
                        if (getStringAttr(doc, chunk, ATTR_NAME) == "android.intent.category.LAUNCHER") {
                            hasLauncherCategory = true
                        }
                    }
                    depth++
                }
                is XmlChunk.EndElement -> {
                    depth = (depth - 1).coerceAtLeast(0)
                    if (depth == currentActivityDepth && currentActivityClass != null) {
                        val desc = currentActivityClass
                        if (hasMainAction && hasLauncherCategory) {
                            launcherActivities += desc
                        } else {
                            otherActivities += desc
                        }
                        currentActivityClass = null
                        currentActivityDepth = -1
                    }
                }
                else -> Unit
            }
        }
        candidates.addAll(launcherActivities)
        candidates.addAll(otherActivities)
        return candidates.toList()
    }

    private fun removeMetaDataElementByName(doc: ParsedAxml, targetMetaName: String) {
        var idx = 0
        while (idx < doc.chunks.size) {
            val chunk = doc.chunks[idx]
            if (chunk is XmlChunk.StartElement &&
                doc.strings.getOrNull(chunk.nameIdx) == "meta-data" &&
                getAttrStringByNameOrResId(doc, chunk, "name", ATTR_NAME) == targetMetaName
            ) {
                var depth = 1
                var endIdx = idx + 1
                while (endIdx < doc.chunks.size && depth > 0) {
                    when (doc.chunks[endIdx]) {
                        is XmlChunk.StartElement -> depth++
                        is XmlChunk.EndElement -> depth--
                        else -> Unit
                    }
                    if (depth == 0) break
                    endIdx++
                }
                if (endIdx < doc.chunks.size && depth == 0) {
                    for (k in endIdx downTo idx) {
                        doc.chunks.removeAt(k)
                    }
                    continue
                }
            }
            idx++
        }
    }

    fun inspectPlayQueriesForTest(axmlBytes: ByteArray): Set<String> {
        val doc = parse(axmlBytes)
        val result = linkedSetOf<String>()
        var inQueries = false
        var depth = 0
        for (chunk in doc.chunks) {
            when (chunk) {
                is XmlChunk.StartElement -> {
                    val tag = doc.strings.getOrNull(chunk.nameIdx)
                    if (depth == 1 && tag == "queries") {
                        inQueries = true
                    } else if (inQueries && depth == 2 && tag == "package") {
                        val pkg = getAttrStringByNameOrResId(doc, chunk, "name", ATTR_NAME)
                        if (pkg.isNotBlank()) result += pkg
                    }
                    depth++
                }
                is XmlChunk.EndElement -> {
                    depth = (depth - 1).coerceAtLeast(0)
                    val tag = doc.strings.getOrNull(chunk.nameIdx)
                    if (depth == 1 && tag == "queries") {
                        inQueries = false
                    }
                }
                else -> Unit
            }
        }
        return result
    }

    fun inspectIntentQueriesForTest(axmlBytes: ByteArray): Set<String> {
        val doc = parse(axmlBytes)
        val result = linkedSetOf<String>()
        var inQueries = false
        var inIntent = false
        var depth = 0
        for (chunk in doc.chunks) {
            when (chunk) {
                is XmlChunk.StartElement -> {
                    val tag = doc.strings.getOrNull(chunk.nameIdx)
                    if (depth == 1 && tag == "queries") {
                        inQueries = true
                    } else if (inQueries && depth == 2 && tag == "intent") {
                        inIntent = true
                    } else if (inQueries && inIntent && depth == 3 && tag == "action") {
                        val act = getAttrStringByNameOrResId(doc, chunk, "name", ATTR_NAME)
                        if (act.isNotBlank()) result += act
                    }
                    depth++
                }
                is XmlChunk.EndElement -> {
                    depth = (depth - 1).coerceAtLeast(0)
                    val tag = doc.strings.getOrNull(chunk.nameIdx)
                    if (depth == 2 && tag == "intent") {
                        inIntent = false
                    } else if (depth == 1 && tag == "queries") {
                        inQueries = false
                    }
                }
                else -> Unit
            }
        }
        return result
    }

    fun inspectForTest(axmlBytes: ByteArray): Triple<Boolean?, Boolean?, Boolean> {
        val doc = parse(axmlBytes)
        val app = doc.chunks.filterIsInstance<XmlChunk.StartElement>()
            .firstOrNull { doc.strings.getOrNull(it.nameIdx) == "application" }
        val dbg = app?.attributes?.firstOrNull {
            doc.resourceMap.getOrNull(it.nameIdx) == ATTR_DEBUGGABLE
        }?.let { it.data != 0 }
        val bkp = app?.attributes?.firstOrNull {
            doc.resourceMap.getOrNull(it.nameIdx) == ATTR_ALLOW_BACKUP
        }?.let { it.data != 0 }
        val hasProvider = doc.chunks.filterIsInstance<XmlChunk.StartElement>().any { elem ->
            doc.strings.getOrNull(elem.nameIdx) == "provider" &&
                elem.attributes.any { attr ->
                    doc.resourceMap.getOrNull(attr.nameIdx) == ATTR_NAME &&
                        attr.dataType == TYPE_STRING &&
                        doc.strings.getOrNull(attr.data) == GUARD_PROVIDER_CLASS
                }
        }
        return Triple(dbg, bkp, hasProvider)
    }

    fun inspectCoreForTest(axmlBytes: ByteArray): Pair<String, String> {
        val doc = parse(axmlBytes)
        val app = doc.chunks.filterIsInstance<XmlChunk.StartElement>()
            .firstOrNull { doc.strings.getOrNull(it.nameIdx) == "application" } ?: return "" to ""
        return getStringAttr(doc, app, ATTR_NAME) to getStringAttr(doc, app, ATTR_APP_COMPONENT_FACTORY)
    }

    fun inspectProviderNamesForTest(axmlBytes: ByteArray): List<String> {
        val doc = parse(axmlBytes)
        return doc.chunks.filterIsInstance<XmlChunk.StartElement>()
            .filter { doc.strings.getOrNull(it.nameIdx) == "provider" }
            .mapNotNull { elem -> getStringAttr(doc, elem, ATTR_NAME).takeIf { it.isNotBlank() } }
    }

    fun buildMinimalManifestForTest(
        packageName: String,
        debuggable: Boolean? = true,
        allowBackup: Boolean? = true,
    ): ByteArray {
        val strings = mutableListOf(
            "name",
            "debuggable",
            "allowBackup",
            "android",
            ANDROID_NS,
            "manifest",
            "package",
            packageName,
            "application",
        )
        val resMap = mutableListOf(ATTR_NAME, ATTR_DEBUGGABLE, ATTR_ALLOW_BACKUP)
        val appAttrs = mutableListOf<AxmlAttribute>()
        if (debuggable != null) {
            appAttrs += AxmlAttribute(4, 1, -1, 8, 0, TYPE_INT_BOOLEAN, if (debuggable) -1 else 0)
        }
        if (allowBackup != null) {
            appAttrs += AxmlAttribute(4, 2, -1, 8, 0, TYPE_INT_BOOLEAN, if (allowBackup) -1 else 0)
        }
        val chunks = mutableListOf<XmlChunk>(
            XmlChunk.StartNamespace(1, -1, 3, 4),
            XmlChunk.StartElement(
                lineNumber = 2,
                commentIdx = -1,
                nsIdx = -1,
                nameIdx = 5,
                attrStart = 20,
                attrSize = 20,
                idIndex = 0,
                classIndex = 0,
                styleIndex = 0,
                attributes = mutableListOf(
                    AxmlAttribute(-1, 6, 7, 8, 0, TYPE_STRING, 7),
                ),
            ),
            XmlChunk.StartElement(
                lineNumber = 3,
                commentIdx = -1,
                nsIdx = -1,
                nameIdx = 8,
                attrStart = 20,
                attrSize = 20,
                idIndex = 0,
                classIndex = 0,
                styleIndex = 0,
                attributes = appAttrs,
            ),
            XmlChunk.EndElement(3, -1, -1, 8),
            XmlChunk.EndElement(4, -1, -1, 5),
            XmlChunk.EndNamespace(4, -1, 3, 4),
        )
        return encode(ParsedAxml(strings, mutableListOf(), resMap, chunks))
    }

    private fun resolvePackageName(doc: ParsedAxml): String {
        val manifest = doc.chunks.filterIsInstance<XmlChunk.StartElement>()
            .firstOrNull { doc.strings.getOrNull(it.nameIdx) == "manifest" } ?: return ""
        val pkgAttr = manifest.attributes.firstOrNull {
            doc.strings.getOrNull(it.nameIdx) == "package"
        } ?: return ""
        return if (pkgAttr.dataType == TYPE_STRING) doc.strings.getOrNull(pkgAttr.data).orEmpty() else ""
    }

    private fun ensureAndroidNsIndex(doc: ParsedAxml): Int {
        doc.chunks.filterIsInstance<XmlChunk.StartNamespace>().forEach { ns ->
            if (doc.strings.getOrNull(ns.uriIdx) == ANDROID_NS) {
                return ns.uriIdx
            }
        }
        val prefixIdx = doc.ensurePlainString("android")
        val uriIdx = doc.ensurePlainString(ANDROID_NS)
        val manifestStartIdx = doc.chunks.indexOfFirst {
            it is XmlChunk.StartElement && doc.strings.getOrNull(it.nameIdx) == "manifest"
        }.coerceAtLeast(0)
        val manifestEndIdx = doc.chunks.indexOfLast {
            it is XmlChunk.EndElement && doc.strings.getOrNull(it.nameIdx) == "manifest"
        }
        val startLine = (doc.chunks.getOrNull(manifestStartIdx) as? XmlChunk.StartElement)?.lineNumber ?: 1
        val endLine = (doc.chunks.getOrNull(manifestEndIdx) as? XmlChunk.EndElement)?.lineNumber ?: startLine
        doc.chunks.add(
            manifestStartIdx,
            XmlChunk.StartNamespace(lineNumber = startLine, commentIdx = -1, prefixIdx = prefixIdx, uriIdx = uriIdx),
        )
        if (manifestEndIdx >= 0) {
            doc.chunks.add(
                manifestEndIdx + 2,
                XmlChunk.EndNamespace(lineNumber = endLine, commentIdx = -1, prefixIdx = prefixIdx, uriIdx = uriIdx),
            )
        } else {
            doc.chunks.add(
                XmlChunk.EndNamespace(lineNumber = endLine, commentIdx = -1, prefixIdx = prefixIdx, uriIdx = uriIdx),
            )
        }
        return uriIdx
    }

    private fun getStringAttr(
        doc: ParsedAxml,
        element: XmlChunk.StartElement,
        resId: Int,
    ): String {
        val attr = element.attributes.firstOrNull {
            doc.resourceMap.getOrNull(it.nameIdx) == resId
        } ?: return ""
        return if (attr.dataType == TYPE_STRING) doc.strings.getOrNull(attr.data).orEmpty() else ""
    }

    private fun getAttrStringByNameOrResId(
        doc: ParsedAxml,
        element: XmlChunk.StartElement,
        attrName: String,
        resId: Int,
    ): String {
        val attr = element.attributes.firstOrNull {
            doc.resourceMap.getOrNull(it.nameIdx) == resId || doc.strings.getOrNull(it.nameIdx) == attrName
        } ?: return ""
        return if (attr.dataType == TYPE_STRING) doc.strings.getOrNull(attr.data).orEmpty() else ""
    }

    private fun ensurePlayPackageQueries(
        doc: ParsedAxml,
        appElem: XmlChunk.StartElement,
    ): Boolean = ensureQueriesPackages(
        doc = doc,
        appElem = appElem,
        targetPackages = listOf("com.android.vending", "com.google.android.gms"),
    )

    private fun ensureCapturePackageQueries(
        doc: ParsedAxml,
        appElem: XmlChunk.StartElement,
    ): Boolean = ensureQueriesPackages(
        doc = doc,
        appElem = appElem,
        targetPackages = CAPTURE_TOOL_PACKAGES,
        intentActions = listOf("android.net.VpnService"),
    )

    private fun ensureQueriesPackages(
        doc: ParsedAxml,
        appElem: XmlChunk.StartElement,
        targetPackages: List<String>,
        intentActions: List<String> = emptyList(),
    ): Boolean {
        val nameAttrIdx = doc.ensureResourceAttrString("name", ATTR_NAME)
        val androidNsIdx = ensureAndroidNsIndex(doc)
        val queriesTagIdx = doc.ensurePlainString("queries")
        val packageTagIdx = doc.ensurePlainString("package")
        val intentTagIdx = if (intentActions.isNotEmpty()) doc.ensurePlainString("intent") else -1
        val actionTagIdx = if (intentActions.isNotEmpty()) doc.ensurePlainString("action") else -1

        var existingQueriesIdx = -1
        val existingPackages = hashSetOf<String>()
        val existingActions = hashSetOf<String>()
        var depth = 0
        var insideQueries = false
        var insideIntent = false
        for (idx in doc.chunks.indices) {
            when (val chunk = doc.chunks[idx]) {
                is XmlChunk.StartElement -> {
                    val tag = doc.strings.getOrNull(chunk.nameIdx)
                    if (depth == 1 && tag == "queries" && existingQueriesIdx < 0) {
                        existingQueriesIdx = idx
                        insideQueries = true
                    } else if (insideQueries && depth == 2 && tag == "package") {
                        val pkgName = getAttrStringByNameOrResId(doc, chunk, "name", ATTR_NAME)
                        if (pkgName.isNotEmpty()) {
                            existingPackages += pkgName
                        }
                    } else if (insideQueries && depth == 2 && tag == "intent") {
                        insideIntent = true
                    } else if (insideQueries && insideIntent && depth == 3 && tag == "action") {
                        val actionName = getAttrStringByNameOrResId(doc, chunk, "name", ATTR_NAME)
                        if (actionName.isNotEmpty()) {
                            existingActions += actionName
                        }
                    }
                    depth++
                }
                is XmlChunk.EndElement -> {
                    depth = (depth - 1).coerceAtLeast(0)
                    val tag = doc.strings.getOrNull(chunk.nameIdx)
                    if (depth == 2 && tag == "intent") {
                        insideIntent = false
                    } else if (depth == 1 && tag == "queries") {
                        insideQueries = false
                    }
                }
                else -> Unit
            }
        }

        val missingPackages = targetPackages.filter { it !in existingPackages }
        val missingActions = intentActions.filter { it !in existingActions }
        if (missingPackages.isEmpty() && missingActions.isEmpty()) {
            return true
        }

        val lineRef = (doc.chunks.getOrNull(existingQueriesIdx) as? XmlChunk.StartElement)?.lineNumber
            ?: appElem.lineNumber

        val addedChunks = mutableListOf<XmlChunk>()
        for (pkg in missingPackages) {
            val pkgValIdx = doc.ensurePlainString(pkg)
            addedChunks += XmlChunk.StartElement(
                lineNumber = lineRef,
                commentIdx = -1,
                nsIdx = -1,
                nameIdx = packageTagIdx,
                attrStart = 20,
                attrSize = 20,
                idIndex = 0,
                classIndex = 0,
                styleIndex = 0,
                attributes = mutableListOf(
                    AxmlAttribute(
                        nsIdx = androidNsIdx,
                        nameIdx = nameAttrIdx,
                        rawValueIdx = pkgValIdx,
                        valueSize = 8,
                        res0 = 0,
                        dataType = TYPE_STRING,
                        data = pkgValIdx,
                    ),
                ),
            )
            addedChunks += XmlChunk.EndElement(
                lineNumber = lineRef,
                commentIdx = -1,
                nsIdx = -1,
                nameIdx = packageTagIdx,
            )
        }

        for (action in missingActions) {
            val actValIdx = doc.ensurePlainString(action)
            addedChunks += XmlChunk.StartElement(
                lineNumber = lineRef,
                commentIdx = -1,
                nsIdx = -1,
                nameIdx = intentTagIdx,
                attrStart = 20,
                attrSize = 20,
                idIndex = 0,
                classIndex = 0,
                styleIndex = 0,
                attributes = mutableListOf(),
            )
            addedChunks += XmlChunk.StartElement(
                lineNumber = lineRef,
                commentIdx = -1,
                nsIdx = -1,
                nameIdx = actionTagIdx,
                attrStart = 20,
                attrSize = 20,
                idIndex = 0,
                classIndex = 0,
                styleIndex = 0,
                attributes = mutableListOf(
                    AxmlAttribute(
                        nsIdx = androidNsIdx,
                        nameIdx = nameAttrIdx,
                        rawValueIdx = actValIdx,
                        valueSize = 8,
                        res0 = 0,
                        dataType = TYPE_STRING,
                        data = actValIdx,
                    ),
                ),
            )
            addedChunks += XmlChunk.EndElement(
                lineNumber = lineRef,
                commentIdx = -1,
                nsIdx = -1,
                nameIdx = actionTagIdx,
            )
            addedChunks += XmlChunk.EndElement(
                lineNumber = lineRef,
                commentIdx = -1,
                nsIdx = -1,
                nameIdx = intentTagIdx,
            )
        }

        if (existingQueriesIdx >= 0) {
            doc.chunks.addAll(existingQueriesIdx + 1, addedChunks)
        } else {
            val queriesStart = XmlChunk.StartElement(
                lineNumber = lineRef,
                commentIdx = -1,
                nsIdx = -1,
                nameIdx = queriesTagIdx,
                attrStart = 20,
                attrSize = 20,
                idIndex = 0,
                classIndex = 0,
                styleIndex = 0,
                attributes = mutableListOf(),
            )
            val queriesEnd = XmlChunk.EndElement(
                lineNumber = lineRef,
                commentIdx = -1,
                nsIdx = -1,
                nameIdx = queriesTagIdx,
            )
            val currentAppIdx = doc.chunks.indexOf(appElem).coerceAtLeast(1)
            val block = mutableListOf<XmlChunk>(queriesStart)
            block.addAll(addedChunks)
            block.add(queriesEnd)
            doc.chunks.addAll(currentAppIdx, block)
        }
        return true
    }

    private fun normalizeClassName(rawName: String, packageName: String): String {
        val trimmed = rawName.trim()
        if (trimmed.isEmpty()) return ""
        if (trimmed.startsWith(".")) {
            return if (packageName.isNotEmpty()) "$packageName$trimmed" else trimmed.removePrefix(".")
        }
        if (!trimmed.contains(".") && packageName.isNotEmpty()) {
            return "$packageName.$trimmed"
        }
        return trimmed
    }

    private fun setOrInsertStringAttr(
        doc: ParsedAxml,
        element: XmlChunk.StartElement,
        nsIdx: Int,
        attrNameIdx: Int,
        resId: Int,
        valueStrIdx: Int,
    ) {
        val existing = element.attributes.firstOrNull { attr ->
            attr.nameIdx == attrNameIdx || doc.resourceMap.getOrNull(attr.nameIdx) == resId
        }
        if (existing != null) {
            existing.rawValueIdx = valueStrIdx
            existing.dataType = TYPE_STRING
            existing.data = valueStrIdx
            return
        }

        val idAttr = if (element.idIndex in 1..element.attributes.size) element.attributes[element.idIndex - 1] else null
        val clsAttr = if (element.classIndex in 1..element.attributes.size) element.attributes[element.classIndex - 1] else null
        val styAttr = if (element.styleIndex in 1..element.attributes.size) element.attributes[element.styleIndex - 1] else null

        element.attributes.add(
            AxmlAttribute(
                nsIdx = nsIdx,
                nameIdx = attrNameIdx,
                rawValueIdx = valueStrIdx,
                valueSize = 8,
                res0 = 0,
                dataType = TYPE_STRING,
                data = valueStrIdx,
            ),
        )
        element.attributes.sortBy { attr ->
            doc.resourceMap.getOrNull(attr.nameIdx)?.toLong()?.and(0xFFFFFFFFL) ?: Long.MAX_VALUE
        }
        element.idIndex = idAttr?.let { element.attributes.indexOf(it) + 1 } ?: 0
        element.classIndex = clsAttr?.let { element.attributes.indexOf(it) + 1 } ?: 0
        element.styleIndex = styAttr?.let { element.attributes.indexOf(it) + 1 } ?: 0
    }

    private fun setOrInsertBooleanAttr(
        doc: ParsedAxml,
        element: XmlChunk.StartElement,
        nsIdx: Int,
        attrNameIdx: Int,
        resId: Int,
        value: Boolean,
    ) {
        val intVal = if (value) -1 else 0
        val existing = element.attributes.firstOrNull { attr ->
            attr.nameIdx == attrNameIdx || doc.resourceMap.getOrNull(attr.nameIdx) == resId
        }
        if (existing != null) {
            existing.rawValueIdx = -1
            existing.dataType = TYPE_INT_BOOLEAN
            existing.data = intVal
            return
        }

        val idAttr = if (element.idIndex in 1..element.attributes.size) element.attributes[element.idIndex - 1] else null
        val clsAttr = if (element.classIndex in 1..element.attributes.size) element.attributes[element.classIndex - 1] else null
        val styAttr = if (element.styleIndex in 1..element.attributes.size) element.attributes[element.styleIndex - 1] else null

        element.attributes.add(
            AxmlAttribute(
                nsIdx = nsIdx,
                nameIdx = attrNameIdx,
                rawValueIdx = -1,
                valueSize = 8,
                res0 = 0,
                dataType = TYPE_INT_BOOLEAN,
                data = intVal,
            ),
        )
        element.attributes.sortBy { attr ->
            doc.resourceMap.getOrNull(attr.nameIdx)?.toLong()?.and(0xFFFFFFFFL) ?: Long.MAX_VALUE
        }
        element.idIndex = idAttr?.let { element.attributes.indexOf(it) + 1 } ?: 0
        element.classIndex = clsAttr?.let { element.attributes.indexOf(it) + 1 } ?: 0
        element.styleIndex = styAttr?.let { element.attributes.indexOf(it) + 1 } ?: 0
    }

    private fun parse(bytes: ByteArray): ParsedAxml {
        require(bytes.size >= 8) { "Invalid binary AndroidManifest.xml (too small)." }
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val rootType = buf.getShort(0).toInt() and 0xFFFF
        val rootHeaderSize = buf.getShort(2).toInt() and 0xFFFF
        require(rootType == RES_XML_TYPE) { "Manifest is not binary AXML (header=0x${rootType.toString(16)})." }

        var offset = rootHeaderSize
        var strings = mutableListOf<String>()
        var styles = mutableListOf<MutableList<StyleSpan>>()
        val resourceMap = mutableListOf<Int>()
        val chunks = mutableListOf<XmlChunk>()

        while (offset + 8 <= bytes.size) {
            val type = buf.getShort(offset).toInt() and 0xFFFF
            val headerSize = buf.getShort(offset + 2).toInt() and 0xFFFF
            val chunkSize = buf.getInt(offset + 4)
            require(chunkSize >= 8 && offset + chunkSize <= bytes.size) {
                "Corrupt AXML chunk at $offset (size=$chunkSize)."
            }

            when (type) {
                RES_STRING_POOL_TYPE -> {
                    val parsed = parseStringPool(bytes, offset, headerSize)
                    strings = parsed.first
                    styles = parsed.second
                }
                RES_XML_RESOURCE_MAP_TYPE -> {
                    var pos = offset + headerSize
                    while (pos + 4 <= offset + chunkSize) {
                        resourceMap.add(buf.getInt(pos))
                        pos += 4
                    }
                }
                RES_XML_START_NAMESPACE_TYPE -> {
                    chunks += XmlChunk.StartNamespace(
                        lineNumber = buf.getInt(offset + 8),
                        commentIdx = buf.getInt(offset + 12),
                        prefixIdx = buf.getInt(offset + headerSize),
                        uriIdx = buf.getInt(offset + headerSize + 4),
                    )
                }
                RES_XML_END_NAMESPACE_TYPE -> {
                    chunks += XmlChunk.EndNamespace(
                        lineNumber = buf.getInt(offset + 8),
                        commentIdx = buf.getInt(offset + 12),
                        prefixIdx = buf.getInt(offset + headerSize),
                        uriIdx = buf.getInt(offset + headerSize + 4),
                    )
                }
                RES_XML_START_ELEMENT_TYPE -> {
                    val lineNumber = buf.getInt(offset + 8)
                    val commentIdx = buf.getInt(offset + 12)
                    val extOff = offset + headerSize
                    val nsIdx = buf.getInt(extOff)
                    val nameIdx = buf.getInt(extOff + 4)
                    val attrStart = buf.getShort(extOff + 8).toInt() and 0xFFFF
                    val attrSize = buf.getShort(extOff + 10).toInt() and 0xFFFF
                    val attrCount = buf.getShort(extOff + 12).toInt() and 0xFFFF
                    val idIndex = buf.getShort(extOff + 14).toInt() and 0xFFFF
                    val classIndex = buf.getShort(extOff + 16).toInt() and 0xFFFF
                    val styleIndex = buf.getShort(extOff + 18).toInt() and 0xFFFF

                    val attrs = mutableListOf<AxmlAttribute>()
                    var attrOff = extOff + attrStart
                    for (i in 0 until attrCount) {
                        attrs += AxmlAttribute(
                            nsIdx = buf.getInt(attrOff),
                            nameIdx = buf.getInt(attrOff + 4),
                            rawValueIdx = buf.getInt(attrOff + 8),
                            valueSize = buf.getShort(attrOff + 12).toInt() and 0xFFFF,
                            res0 = buf.get(attrOff + 14).toInt() and 0xFF,
                            dataType = buf.get(attrOff + 15).toInt() and 0xFF,
                            data = buf.getInt(attrOff + 16),
                        )
                        attrOff += attrSize
                    }
                    chunks += XmlChunk.StartElement(
                        lineNumber = lineNumber,
                        commentIdx = commentIdx,
                        nsIdx = nsIdx,
                        nameIdx = nameIdx,
                        attrStart = attrStart,
                        attrSize = if (attrSize >= 20) attrSize else 20,
                        idIndex = idIndex,
                        classIndex = classIndex,
                        styleIndex = styleIndex,
                        attributes = attrs,
                    )
                }
                RES_XML_END_ELEMENT_TYPE -> {
                    chunks += XmlChunk.EndElement(
                        lineNumber = buf.getInt(offset + 8),
                        commentIdx = buf.getInt(offset + 12),
                        nsIdx = buf.getInt(offset + headerSize),
                        nameIdx = buf.getInt(offset + headerSize + 4),
                    )
                }
                RES_XML_CDATA_TYPE -> {
                    val extOff = offset + headerSize
                    chunks += XmlChunk.Cdata(
                        lineNumber = buf.getInt(offset + 8),
                        commentIdx = buf.getInt(offset + 12),
                        dataIdx = buf.getInt(extOff),
                        valueSize = buf.getShort(extOff + 4).toInt() and 0xFFFF,
                        res0 = buf.get(extOff + 6).toInt() and 0xFF,
                        dataType = buf.get(extOff + 7).toInt() and 0xFF,
                        data = buf.getInt(extOff + 8),
                    )
                }
                else -> {
                    chunks += XmlChunk.RawChunk(bytes.copyOfRange(offset, offset + chunkSize))
                }
            }

            offset += chunkSize
        }

        return ParsedAxml(strings, styles, resourceMap, chunks)
    }

    private fun parseStringPool(
        bytes: ByteArray,
        offset: Int,
        headerSize: Int,
    ): Pair<MutableList<String>, MutableList<MutableList<StyleSpan>>> {
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val stringCount = buf.getInt(offset + 8)
        val styleCount = buf.getInt(offset + 12)
        val flags = buf.getInt(offset + 16)
        val stringsStart = buf.getInt(offset + 20)
        val stylesStart = buf.getInt(offset + 24)
        val isUtf8 = (flags and UTF8_FLAG) != 0

        val stringOffsets = IntArray(stringCount) { i ->
            buf.getInt(offset + headerSize + i * 4)
        }
        val styleOffsets = IntArray(styleCount) { i ->
            buf.getInt(offset + headerSize + stringCount * 4 + i * 4)
        }

        val strings = MutableList(stringCount) { i ->
            var p = offset + stringsStart + stringOffsets[i]
            if (isUtf8) {
                // skip UTF-16 char length (1 or 2 bytes)
                val b0 = bytes[p++].toInt() and 0xFF
                if ((b0 and 0x80) != 0) p++
                // read UTF-8 byte length (1 or 2 bytes)
                val l0 = bytes[p++].toInt() and 0xFF
                val utf8Len = if ((l0 and 0x80) != 0) {
                    val l1 = bytes[p++].toInt() and 0xFF
                    ((l0 and 0x7F) shl 8) or l1
                } else {
                    l0
                }
                String(bytes, p, utf8Len, Charsets.UTF_8)
            } else {
                val s0 = buf.getShort(p).toInt() and 0xFFFF
                p += 2
                val utf16Len = if ((s0 and 0x8000) != 0) {
                    val s1 = buf.getShort(p).toInt() and 0xFFFF
                    p += 2
                    ((s0 and 0x7FFF) shl 16) or s1
                } else {
                    s0
                }
                String(bytes, p, utf16Len * 2, Charsets.UTF_16LE)
            }
        }

        val styles = MutableList(styleCount) { i ->
            val spans = mutableListOf<StyleSpan>()
            var p = offset + stylesStart + styleOffsets[i]
            while (p + 4 <= bytes.size) {
                val nameIdx = buf.getInt(p)
                if (nameIdx == -1) break
                spans += StyleSpan(
                    nameIdx = nameIdx,
                    firstChar = buf.getInt(p + 4),
                    lastChar = buf.getInt(p + 8),
                )
                p += 12
            }
            spans
        }

        return strings to styles
    }

    private fun encode(doc: ParsedAxml): ByteArray {
        val stringPoolBytes = encodeStringPool(doc.strings, doc.styles)
        val resMapBytes = encodeResourceMap(doc.resourceMap)
        val xmlBodyOut = ByteArrayOutputStream()

        doc.chunks.forEach { chunk ->
            when (chunk) {
                is XmlChunk.StartNamespace -> {
                    val b = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
                    b.putShort(RES_XML_START_NAMESPACE_TYPE.toShort())
                    b.putShort(16)
                    b.putInt(24)
                    b.putInt(chunk.lineNumber)
                    b.putInt(chunk.commentIdx)
                    b.putInt(chunk.prefixIdx)
                    b.putInt(chunk.uriIdx)
                    xmlBodyOut.write(b.array())
                }
                is XmlChunk.EndNamespace -> {
                    val b = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
                    b.putShort(RES_XML_END_NAMESPACE_TYPE.toShort())
                    b.putShort(16)
                    b.putInt(24)
                    b.putInt(chunk.lineNumber)
                    b.putInt(chunk.commentIdx)
                    b.putInt(chunk.prefixIdx)
                    b.putInt(chunk.uriIdx)
                    xmlBodyOut.write(b.array())
                }
                is XmlChunk.StartElement -> {
                    val chunkSize = 36 + chunk.attributes.size * 20
                    val b = ByteBuffer.allocate(chunkSize).order(ByteOrder.LITTLE_ENDIAN)
                    b.putShort(RES_XML_START_ELEMENT_TYPE.toShort())
                    b.putShort(16)
                    b.putInt(chunkSize)
                    b.putInt(chunk.lineNumber)
                    b.putInt(chunk.commentIdx)
                    b.putInt(chunk.nsIdx)
                    b.putInt(chunk.nameIdx)
                    b.putShort(20) // attrStart
                    b.putShort(20) // attrSize
                    b.putShort(chunk.attributes.size.toShort())
                    b.putShort(chunk.idIndex.toShort())
                    b.putShort(chunk.classIndex.toShort())
                    b.putShort(chunk.styleIndex.toShort())
                    chunk.attributes.forEach { attr ->
                        b.putInt(attr.nsIdx)
                        b.putInt(attr.nameIdx)
                        b.putInt(attr.rawValueIdx)
                        b.putShort(8)
                        b.put(attr.res0.toByte())
                        b.put(attr.dataType.toByte())
                        b.putInt(attr.data)
                    }
                    xmlBodyOut.write(b.array())
                }
                is XmlChunk.EndElement -> {
                    val b = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
                    b.putShort(RES_XML_END_ELEMENT_TYPE.toShort())
                    b.putShort(16)
                    b.putInt(24)
                    b.putInt(chunk.lineNumber)
                    b.putInt(chunk.commentIdx)
                    b.putInt(chunk.nsIdx)
                    b.putInt(chunk.nameIdx)
                    xmlBodyOut.write(b.array())
                }
                is XmlChunk.Cdata -> {
                    val b = ByteBuffer.allocate(28).order(ByteOrder.LITTLE_ENDIAN)
                    b.putShort(RES_XML_CDATA_TYPE.toShort())
                    b.putShort(16)
                    b.putInt(28)
                    b.putInt(chunk.lineNumber)
                    b.putInt(chunk.commentIdx)
                    b.putInt(chunk.dataIdx)
                    b.putShort(8)
                    b.put(chunk.res0.toByte())
                    b.put(chunk.dataType.toByte())
                    b.putInt(chunk.data)
                    xmlBodyOut.write(b.array())
                }
                is XmlChunk.RawChunk -> xmlBodyOut.write(chunk.bytes)
            }
        }

        val xmlBody = xmlBodyOut.toByteArray()
        val totalSize = 8 + stringPoolBytes.size + resMapBytes.size + xmlBody.size
        val out = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN)
        out.putShort(RES_XML_TYPE.toShort())
        out.putShort(8)
        out.putInt(totalSize)
        out.put(stringPoolBytes)
        out.put(resMapBytes)
        out.put(xmlBody)
        return out.array()
    }

    private fun encodeStringPool(
        strings: List<String>,
        styles: List<List<StyleSpan>>,
    ): ByteArray {
        val headerSize = 28
        val stringOffsets = IntArray(strings.size)
        val stringData = ByteArrayOutputStream()

        strings.forEachIndexed { i, str ->
            stringOffsets[i] = stringData.size()
            val utf16 = str.toByteArray(Charsets.UTF_16LE)
            val charLen = utf16.size / 2
            if (charLen > 0x7FFF) {
                val hi = ((charLen shr 16) and 0x7FFF) or 0x8000
                val lo = charLen and 0xFFFF
                stringData.write(hi and 0xFF)
                stringData.write((hi shr 8) and 0xFF)
                stringData.write(lo and 0xFF)
                stringData.write((lo shr 8) and 0xFF)
            } else {
                stringData.write(charLen and 0xFF)
                stringData.write((charLen shr 8) and 0xFF)
            }
            stringData.write(utf16)
            stringData.write(0)
            stringData.write(0)
        }
        while (stringData.size() % 4 != 0) {
            stringData.write(0)
        }

        val styleOffsets = IntArray(styles.size)
        val styleData = ByteArrayOutputStream()
        styles.forEachIndexed { i, spanList ->
            styleOffsets[i] = styleData.size()
            val spanBuf = ByteBuffer.allocate(spanList.size * 12 + 4).order(ByteOrder.LITTLE_ENDIAN)
            spanList.forEach { span ->
                spanBuf.putInt(span.nameIdx)
                spanBuf.putInt(span.firstChar)
                spanBuf.putInt(span.lastChar)
            }
            spanBuf.putInt(-1)
            styleData.write(spanBuf.array())
        }
        if (styles.isNotEmpty()) {
            val endMarker = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
            endMarker.putInt(-1)
            endMarker.putInt(-1)
            styleData.write(endMarker.array())
        }
        while (styleData.size() % 4 != 0) {
            styleData.write(0)
        }

        val stringBytes = stringData.toByteArray()
        val styleBytes = styleData.toByteArray()
        val stringsStart = headerSize + strings.size * 4 + styles.size * 4
        val stylesStart = if (styles.isEmpty()) 0 else stringsStart + stringBytes.size
        val chunkSize = stringsStart + stringBytes.size + styleBytes.size

        val out = ByteBuffer.allocate(chunkSize).order(ByteOrder.LITTLE_ENDIAN)
        out.putShort(RES_STRING_POOL_TYPE.toShort())
        out.putShort(headerSize.toShort())
        out.putInt(chunkSize)
        out.putInt(strings.size)
        out.putInt(styles.size)
        out.putInt(0) // UTF-16LE unsorted
        out.putInt(stringsStart)
        out.putInt(stylesStart)
        stringOffsets.forEach { out.putInt(it) }
        styleOffsets.forEach { out.putInt(it) }
        out.put(stringBytes)
        out.put(styleBytes)
        return out.array()
    }

    private fun encodeResourceMap(resourceMap: List<Int>): ByteArray {
        if (resourceMap.isEmpty()) return ByteArray(0)
        val chunkSize = 8 + resourceMap.size * 4
        val out = ByteBuffer.allocate(chunkSize).order(ByteOrder.LITTLE_ENDIAN)
        out.putShort(RES_XML_RESOURCE_MAP_TYPE.toShort())
        out.putShort(8)
        out.putInt(chunkSize)
        resourceMap.forEach { out.putInt(it) }
        return out.array()
    }
}
