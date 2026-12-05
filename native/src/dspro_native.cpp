#include <jni.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <string>
#include <vector>

namespace {

constexpr int kFlagRoot = 1;
constexpr int kFlagDebugger = 1 << 4;
constexpr int kFlagModifiedGuard = 1 << 6;
constexpr int kFlagAntiDump = 1 << 8;
constexpr int kFlagNativeProtection = 1 << 11;

// 32-byte native armor key split + XOR-masked in .rodata so raw strings never expose it cleanly.
// Unmasked runtime bytes MUST match ApkProtectionProcessor.NATIVE_ARMOR_KEY.
constexpr uint8_t kNativeMask = 0x5Du;
constexpr uint8_t kMaskedArmorKey[32] = {
    0x39 ^ kNativeMask, 0xA4 ^ kNativeMask, 0x1F ^ kNativeMask, 0x72 ^ kNativeMask,
    0xC8 ^ kNativeMask, 0x51 ^ kNativeMask, 0x9E ^ kNativeMask, 0x06 ^ kNativeMask,
    0x4B ^ kNativeMask, 0xE2 ^ kNativeMask, 0x87 ^ kNativeMask, 0x2D ^ kNativeMask,
    0xF3 ^ kNativeMask, 0x69 ^ kNativeMask, 0x14 ^ kNativeMask, 0xBA ^ kNativeMask,
    0x7E ^ kNativeMask, 0x35 ^ kNativeMask, 0xD1 ^ kNativeMask, 0x08 ^ kNativeMask,
    0x62 ^ kNativeMask, 0xAF ^ kNativeMask, 0x44 ^ kNativeMask, 0x90 ^ kNativeMask,
    0x1C ^ kNativeMask, 0xEC ^ kNativeMask, 0x59 ^ kNativeMask, 0x83 ^ kNativeMask,
    0x27 ^ kNativeMask, 0xC1 ^ kNativeMask, 0x70 ^ kNativeMask, 0xB5 ^ kNativeMask,
};

// Static capability marker verified by DS PRO app when importing or downloading .so files.
__attribute__((used))
static const char kDsProNativeMarker[] = "DSPRO_NATIVE_ENGINE_V1";

std::atomic<int> gArmedFlags{0};
std::atomic<bool> gWatchdogStarted{false};
std::atomic<bool> gDexHeadersArmed{false};
std::atomic<bool> gThreatDetected{false};
pthread_mutex_t gWatchdogMutex = PTHREAD_MUTEX_INITIALIZER;

inline uint32_t rotl32(uint32_t v, int shift) {
    shift &= 31;
    return (shift == 0) ? v : ((v << shift) | (v >> (32 - shift)));
}

inline uint8_t rotl8(uint8_t v, int shift) {
    shift &= 7;
    return static_cast<uint8_t>((shift == 0) ? v : ((v << shift) | (v >> (8 - shift))));
}

bool readSmallFile(const char* path, char* out, size_t maxBytes, size_t* outLen) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    size_t total = 0;
    while (total + 1 < maxBytes) {
        ssize_t n = read(fd, out + total, maxBytes - 1 - total);
        if (n <= 0) break;
        total += static_cast<size_t>(n);
    }
    close(fd);
    out[total] = '\0';
    if (outLen) *outLen = total;
    return total > 0;
}

bool containsIgnoreCase(const char* haystack, const char* needle) {
    if (!haystack || !needle || !*needle) return false;
    size_t nlen = strlen(needle);
    for (const char* p = haystack; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] != '\0') {
            char a = p[i];
            char b = needle[i];
            if (a >= 'A' && a <= 'Z') a = static_cast<char>(a + ('a' - 'A'));
            if (b >= 'A' && b <= 'Z') b = static_cast<char>(b + ('a' - 'A'));
            if (a != b) break;
            ++i;
        }
        if (i == nlen) return true;
    }
    return false;
}

void decodeObfStr(const uint8_t* enc, size_t len, uint8_t xorKey, char* out) {
    for (size_t i = 0; i < len; ++i) {
        out[i] = static_cast<char>(enc[i] ^ xorKey ^ static_cast<uint8_t>(i * 13));
    }
    out[len] = '\0';
}

bool parseTracerPidNonZero(const char* statusText) {
    const char* key = "TracerPid:";
    const char* pos = strstr(statusText, key);
    if (!pos) return false;
    pos += strlen(key);
    while (*pos == ' ' || *pos == '\t') ++pos;
    long val = strtol(pos, nullptr, 10);
    if (val != 0) return true;
    const char* st = strstr(statusText, "State:");
    if (st) {
        st += 6;
        while (*st == ' ' || *st == '\t') ++st;
        // Lowercase 't' is tracing stop (ptrace); avoid uppercase 'T' (SIGSTOP/freezer).
        if (*st == 't') return true;
    }
    return false;
}

bool checkTracerPidAllThreads() {
    char buf[4096];
    if (readSmallFile("/proc/self/status", buf, sizeof(buf), nullptr)) {
        if (parseTracerPidNonZero(buf)) return true;
    }
    if (readSmallFile("/proc/self/wchan", buf, sizeof(buf), nullptr)) {
        if (strstr(buf, "ptrace_stop") != nullptr) return true;
    }
    DIR* dir = opendir("/proc/self/task");
    if (!dir) return false;
    struct dirent* ent = nullptr;
    bool found = false;
    while ((ent = readdir(dir)) != nullptr) {
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
        char path[128];
        int written = snprintf(path, sizeof(path), "/proc/self/task/%s/status", ent->d_name);
        if (written > 0 && static_cast<size_t>(written) < sizeof(path)) {
            if (readSmallFile(path, buf, sizeof(buf), nullptr) && parseTracerPidNonZero(buf)) {
                found = true;
                break;
            }
        }
    }
    closedir(dir);
    return found;
}

bool checkMapsForThreats(int flags) {
    int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;

    // Runtime-decoded precise signatures (XOR 0x73) avoiding substring collisions (e.g. "friday", "exposed").
    static const uint8_t sFridaAgent[] = {'f'^0x73, ('r'^0x73^13), ('i'^0x73^26), ('d'^0x73^39), ('a'^0x73^52), ('-'^0x73^65), ('a'^0x73^78), ('g'^0x73^91), ('e'^0x73^104), ('n'^0x73^117), ('t'^0x73^130)};
    static const uint8_t sFridaServer[] = {'f'^0x73, ('r'^0x73^13), ('i'^0x73^26), ('d'^0x73^39), ('a'^0x73^52), ('-'^0x73^65), ('s'^0x73^78), ('e'^0x73^91), ('r'^0x73^104), ('v'^0x73^117), ('e'^0x73^130), ('r'^0x73^143)};
    static const uint8_t sLibFrida[] = {'l'^0x73, ('i'^0x73^13), ('b'^0x73^26), ('f'^0x73^39), ('r'^0x73^52), ('i'^0x73^65), ('d'^0x73^78), ('a'^0x73^91)};
    static const uint8_t sLibGadget[] = {'l'^0x73, ('i'^0x73^13), ('b'^0x73^26), ('g'^0x73^39), ('a'^0x73^52), ('d'^0x73^65), ('g'^0x73^78), ('e'^0x73^91), ('t'^0x73^104)};
    static const uint8_t sFridaGadget[] = {'f'^0x73, ('r'^0x73^13), ('i'^0x73^26), ('d'^0x73^39), ('a'^0x73^52), ('-'^0x73^65), ('g'^0x73^78), ('a'^0x73^91), ('d'^0x73^104), ('g'^0x73^117), ('e'^0x73^130), ('t'^0x73^143)};
    static const uint8_t sLibHluda[] = {'l'^0x73, ('i'^0x73^13), ('b'^0x73^26), ('h'^0x73^39), ('l'^0x73^52), ('u'^0x73^65), ('d'^0x73^78), ('a'^0x73^91)};
    static const uint8_t sLibFlorida[] = {'l'^0x73, ('i'^0x73^13), ('b'^0x73^26), ('f'^0x73^39), ('l'^0x73^52), ('o'^0x73^65), ('r'^0x73^78), ('i'^0x73^91), ('d'^0x73^104), ('a'^0x73^117)};
    static const uint8_t sLinjector[] = {'l'^0x73, ('i'^0x73^13), ('n'^0x73^26), ('j'^0x73^39), ('e'^0x73^52), ('c'^0x73^65), ('t'^0x73^78), ('o'^0x73^91), ('r'^0x73^104)};
    static const uint8_t sLsposed[] = {'l'^0x73, ('s'^0x73^13), ('p'^0x73^26), ('o'^0x73^39), ('s'^0x73^52), ('e'^0x73^65), ('d'^0x73^78)};
    static const uint8_t sEdxposed[] = {'e'^0x73, ('d'^0x73^13), ('x'^0x73^26), ('p'^0x73^39), ('o'^0x73^52), ('s'^0x73^65), ('e'^0x73^78), ('d'^0x73^91)};
    static const uint8_t sLibXposed[] = {'l'^0x73, ('i'^0x73^13), ('b'^0x73^26), ('x'^0x73^39), ('p'^0x73^52), ('o'^0x73^65), ('s'^0x73^78), ('e'^0x73^91), ('d'^0x73^104)};
    static const uint8_t sXposedBridge[] = {'x'^0x73, ('p'^0x73^13), ('o'^0x73^26), ('s'^0x73^39), ('e'^0x73^52), ('d'^0x73^65), ('b'^0x73^78), ('r'^0x73^91), ('i'^0x73^104), ('d'^0x73^117), ('g'^0x73^130), ('e'^0x73^143)};
    static const uint8_t sLspatch[] = {'l'^0x73, ('s'^0x73^13), ('p'^0x73^26), ('a'^0x73^39), ('t'^0x73^52), ('c'^0x73^65), ('h'^0x73^78)};
    static const uint8_t sLsplant[] = {'l'^0x73, ('s'^0x73^13), ('p'^0x73^26), ('l'^0x73^39), ('a'^0x73^52), ('n'^0x73^65), ('t'^0x73^78)};
    static const uint8_t sSigbypass[] = {'s'^0x73, ('i'^0x73^13), ('g'^0x73^26), ('b'^0x73^39), ('y'^0x73^52), ('p'^0x73^65), ('a'^0x73^78), ('s'^0x73^91), ('s'^0x73^104)};
    static const uint8_t sDexdump[] = {'d'^0x73, ('e'^0x73^13), ('x'^0x73^26), ('d'^0x73^39), ('u'^0x73^52), ('m'^0x73^65), ('p'^0x73^78)};
    static const uint8_t sDumpdex[] = {'d'^0x73, ('u'^0x73^13), ('m'^0x73^26), ('p'^0x73^39), ('d'^0x73^52), ('e'^0x73^65), ('x'^0x73^78)};
    static const uint8_t sBlackdex[] = {'b'^0x73, ('l'^0x73^13), ('a'^0x73^26), ('c'^0x73^39), ('k'^0x73^52), ('d'^0x73^65), ('e'^0x73^78), ('x'^0x73^91)};
    static const uint8_t sBlackbox[] = {'b'^0x73, ('l'^0x73^13), ('a'^0x73^26), ('c'^0x73^39), ('k'^0x73^52), ('b'^0x73^65), ('o'^0x73^78), ('x'^0x73^91)};
    static const uint8_t sYoupk[] = {'y'^0x73, ('o'^0x73^13), ('u'^0x73^26), ('p'^0x73^39), ('k'^0x73^52)};
    static const uint8_t sFupk[] = {'f'^0x73, ('u'^0x73^13), ('p'^0x73^26), ('k'^0x73^39), ('3'^0x73^52)};
    static const uint8_t sFart[] = {'l'^0x73, ('i'^0x73^13), ('b'^0x73^26), ('f'^0x73^39), ('a'^0x73^52), ('r'^0x73^65), ('t'^0x73^78)};
    static const uint8_t sDrizzle[] = {'d'^0x73, ('r'^0x73^13), ('i'^0x73^26), ('z'^0x73^39), ('z'^0x73^52), ('l'^0x73^65), ('e'^0x73^78), ('d'^0x73^91), ('u'^0x73^104), ('m'^0x73^117), ('p'^0x73^130), ('e'^0x73^143), ('r'^0x73^156)};
    static const uint8_t sDexExtractor[] = {'d'^0x73, ('e'^0x73^13), ('x'^0x73^26), ('e'^0x73^39), ('x'^0x73^52), ('t'^0x73^65), ('r'^0x73^78), ('a'^0x73^91), ('c'^0x73^104), ('t'^0x73^117), ('o'^0x73^130), ('r'^0x73^143)};
    static const uint8_t sZygisk[] = {'z'^0x73, ('y'^0x73^13), ('g'^0x73^26), ('i'^0x73^39), ('s'^0x73^52), ('k'^0x73^65)};
    static const uint8_t sShamiko[] = {'s'^0x73, ('h'^0x73^13), ('a'^0x73^26), ('m'^0x73^39), ('i'^0x73^52), ('k'^0x73^65), ('o'^0x73^78)};
    static const uint8_t sLibRiru[] = {'l'^0x73, ('i'^0x73^13), ('b'^0x73^26), ('r'^0x73^39), ('i'^0x73^52), ('r'^0x73^65), ('u'^0x73^78)};
    static const uint8_t sMagisk[] = {'m'^0x73, ('a'^0x73^13), ('g'^0x73^26), ('i'^0x73^39), ('s'^0x73^52), ('k'^0x73^65)};
    static const uint8_t sLibSubstrate[] = {'l'^0x73, ('i'^0x73^13), ('b'^0x73^26), ('s'^0x73^39), ('u'^0x73^52), ('b'^0x73^65), ('s'^0x73^78), ('t'^0x73^91), ('r'^0x73^104), ('a'^0x73^117), ('t'^0x73^130), ('e'^0x73^143)};
    static const uint8_t sLibDobby[] = {'l'^0x73, ('i'^0x73^13), ('b'^0x73^26), ('d'^0x73^39), ('o'^0x73^52), ('b'^0x73^65), ('b'^0x73^78), ('y'^0x73^91)};
    static const uint8_t sLibPine[] = {'l'^0x73, ('i'^0x73^13), ('b'^0x73^26), ('p'^0x73^39), ('i'^0x73^52), ('n'^0x73^65), ('e'^0x73^78)};
    static const uint8_t sLibWhale[] = {'l'^0x73, ('i'^0x73^13), ('b'^0x73^26), ('w'^0x73^39), ('h'^0x73^52), ('a'^0x73^65), ('l'^0x73^78), ('e'^0x73^91)};
    static const uint8_t sSandhook[] = {'s'^0x73, ('a'^0x73^13), ('n'^0x73^26), ('d'^0x73^39), ('h'^0x73^52), ('o'^0x73^65), ('o'^0x73^78), ('k'^0x73^91)};
    static const uint8_t sBinMt[] = {'b'^0x73, ('i'^0x73^13), ('n'^0x73^26), ('.'^0x73^39), ('m'^0x73^52), ('t'^0x73^65), ('.'^0x73^78), ('p'^0x73^91), ('l'^0x73^104), ('u'^0x73^117), ('s'^0x73^130)};
    static const uint8_t sCcBinMt[] = {'c'^0x73, ('c'^0x73^13), ('.'^0x73^26), ('b'^0x73^39), ('i'^0x73^52), ('n'^0x73^65), ('m'^0x73^78), ('t'^0x73^91)};
    static const uint8_t sNpHook[] = {'n'^0x73, ('p'^0x73^13), ('_'^0x73^26), ('h'^0x73^39), ('o'^0x73^52), ('o'^0x73^65), ('k'^0x73^78)};
    static const uint8_t sNpMgr[] = {'n'^0x73, ('p'^0x73^13), ('m'^0x73^26), ('a'^0x73^39), ('n'^0x73^52), ('a'^0x73^65), ('g'^0x73^78), ('e'^0x73^91), ('r'^0x73^104)};

    char tFridaAgent[24], tFridaServer[24], tLibFrida[24], tLibGadget[24], tFridaGadget[24];
    char tLibHluda[24], tLibFlorida[24], tLinjector[24];
    char tLsposed[24], tEdxposed[24], tLibXposed[24], tXposedBridge[24];
    char tLspatch[24], tLsplant[24], tSigbypass[24];
    char tDexdump[24], tDumpdex[24], tBlackdex[24], tBlackbox[24], tYoupk[24], tFupk[24], tFart[24];
    char tDrizzle[24], tDexExtractor[24];
    char tZygisk[24], tShamiko[24], tLibRiru[24], tMagisk[24], tLibSubstrate[24];
    char tLibDobby[24], tLibPine[24], tLibWhale[24], tSandhook[24], tBinMt[24], tCcBinMt[24], tNpHook[24], tNpMgr[24];
    decodeObfStr(sFridaAgent, sizeof(sFridaAgent), 0x73, tFridaAgent);
    decodeObfStr(sFridaServer, sizeof(sFridaServer), 0x73, tFridaServer);
    decodeObfStr(sLibFrida, sizeof(sLibFrida), 0x73, tLibFrida);
    decodeObfStr(sLibGadget, sizeof(sLibGadget), 0x73, tLibGadget);
    decodeObfStr(sFridaGadget, sizeof(sFridaGadget), 0x73, tFridaGadget);
    decodeObfStr(sLibHluda, sizeof(sLibHluda), 0x73, tLibHluda);
    decodeObfStr(sLibFlorida, sizeof(sLibFlorida), 0x73, tLibFlorida);
    decodeObfStr(sLinjector, sizeof(sLinjector), 0x73, tLinjector);
    decodeObfStr(sLsposed, sizeof(sLsposed), 0x73, tLsposed);
    decodeObfStr(sEdxposed, sizeof(sEdxposed), 0x73, tEdxposed);
    decodeObfStr(sLibXposed, sizeof(sLibXposed), 0x73, tLibXposed);
    decodeObfStr(sXposedBridge, sizeof(sXposedBridge), 0x73, tXposedBridge);
    decodeObfStr(sLspatch, sizeof(sLspatch), 0x73, tLspatch);
    decodeObfStr(sLsplant, sizeof(sLsplant), 0x73, tLsplant);
    decodeObfStr(sSigbypass, sizeof(sSigbypass), 0x73, tSigbypass);
    decodeObfStr(sDexdump, sizeof(sDexdump), 0x73, tDexdump);
    decodeObfStr(sDumpdex, sizeof(sDumpdex), 0x73, tDumpdex);
    decodeObfStr(sBlackdex, sizeof(sBlackdex), 0x73, tBlackdex);
    decodeObfStr(sBlackbox, sizeof(sBlackbox), 0x73, tBlackbox);
    decodeObfStr(sYoupk, sizeof(sYoupk), 0x73, tYoupk);
    decodeObfStr(sFupk, sizeof(sFupk), 0x73, tFupk);
    decodeObfStr(sFart, sizeof(sFart), 0x73, tFart);
    decodeObfStr(sDrizzle, sizeof(sDrizzle), 0x73, tDrizzle);
    decodeObfStr(sDexExtractor, sizeof(sDexExtractor), 0x73, tDexExtractor);
    decodeObfStr(sZygisk, sizeof(sZygisk), 0x73, tZygisk);
    decodeObfStr(sShamiko, sizeof(sShamiko), 0x73, tShamiko);
    decodeObfStr(sLibRiru, sizeof(sLibRiru), 0x73, tLibRiru);
    decodeObfStr(sMagisk, sizeof(sMagisk), 0x73, tMagisk);
    decodeObfStr(sLibSubstrate, sizeof(sLibSubstrate), 0x73, tLibSubstrate);
    decodeObfStr(sLibDobby, sizeof(sLibDobby), 0x73, tLibDobby);
    decodeObfStr(sLibPine, sizeof(sLibPine), 0x73, tLibPine);
    decodeObfStr(sLibWhale, sizeof(sLibWhale), 0x73, tLibWhale);
    decodeObfStr(sSandhook, sizeof(sSandhook), 0x73, tSandhook);
    decodeObfStr(sBinMt, sizeof(sBinMt), 0x73, tBinMt);
    decodeObfStr(sCcBinMt, sizeof(sCcBinMt), 0x73, tCcBinMt);
    decodeObfStr(sNpHook, sizeof(sNpHook), 0x73, tNpHook);
    decodeObfStr(sNpMgr, sizeof(sNpMgr), 0x73, tNpMgr);

    bool checkHooks = (flags & (kFlagAntiDump | kFlagModifiedGuard | kFlagDebugger | kFlagNativeProtection)) != 0;
    bool checkRoot = (flags & kFlagRoot) != 0;

    std::string carry;
    char chunk[4096];
    bool threat = false;
    ssize_t n = 0;
    while ((n = read(fd, chunk, sizeof(chunk))) > 0) {
        carry.append(chunk, static_cast<size_t>(n));
        size_t start = 0;
        while (true) {
            size_t nl = carry.find('\n', start);
            if (nl == std::string::npos) break;
            carry[nl] = '\0';
            const char* line = carry.c_str() + start;
            if (checkHooks && (
                    containsIgnoreCase(line, tFridaAgent) ||
                    containsIgnoreCase(line, tFridaServer) ||
                    containsIgnoreCase(line, tLibFrida) ||
                    containsIgnoreCase(line, tLibGadget) ||
                    containsIgnoreCase(line, tFridaGadget) ||
                    containsIgnoreCase(line, tLibHluda) ||
                    containsIgnoreCase(line, tLibFlorida) ||
                    containsIgnoreCase(line, tLinjector) ||
                    containsIgnoreCase(line, "re.frida") ||
                    containsIgnoreCase(line, "memfd:frida") ||
                    containsIgnoreCase(line, tLsposed) ||
                    containsIgnoreCase(line, tEdxposed) ||
                    containsIgnoreCase(line, tLibXposed) ||
                    containsIgnoreCase(line, tXposedBridge) ||
                    containsIgnoreCase(line, tLspatch) ||
                    containsIgnoreCase(line, tLsplant) ||
                    containsIgnoreCase(line, tSigbypass) ||
                    containsIgnoreCase(line, tDexdump) ||
                    containsIgnoreCase(line, tDumpdex) ||
                    containsIgnoreCase(line, tBlackdex) ||
                    containsIgnoreCase(line, tBlackbox) ||
                    containsIgnoreCase(line, tYoupk) ||
                    containsIgnoreCase(line, tFupk) ||
                    containsIgnoreCase(line, tFart) ||
                    containsIgnoreCase(line, tDrizzle) ||
                    containsIgnoreCase(line, tDexExtractor) ||
                    containsIgnoreCase(line, tLibSubstrate) ||
                    containsIgnoreCase(line, tLibDobby) ||
                    containsIgnoreCase(line, tLibPine) ||
                    containsIgnoreCase(line, tLibWhale) ||
                    containsIgnoreCase(line, tSandhook) ||
                    containsIgnoreCase(line, tBinMt) ||
                    containsIgnoreCase(line, tCcBinMt) ||
                    containsIgnoreCase(line, tNpHook) ||
                    containsIgnoreCase(line, tNpMgr) ||
                    containsIgnoreCase(line, tShamiko) ||
                    containsIgnoreCase(line, tLibRiru) ||
                    containsIgnoreCase(line, "memfd:zygisk") ||
                    containsIgnoreCase(line, "memfd:shamiko") ||
                    containsIgnoreCase(line, "memfd:lspatch") ||
                    (containsIgnoreCase(line, "/data/local/tmp/") &&
                        (containsIgnoreCase(line, ".so") || containsIgnoreCase(line, ".dex"))))) {
                threat = true;
                break;
            }
            if (checkRoot && (containsIgnoreCase(line, tMagisk) || containsIgnoreCase(line, tZygisk))) {
                threat = true;
                break;
            }
            start = nl + 1;
        }
        if (threat) break;
        if (start > 0) {
            carry.erase(0, start);
        } else if (carry.size() > 8192) {
            carry.clear();
        }
    }
    close(fd);
    return threat;
}

bool checkRootMountOrSu(int flags) {
    if ((flags & kFlagRoot) == 0) return false;
    const char* suPaths[] = {
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/vendor/bin/su",
        "/data/local/su",
        "/data/local/bin/su",
        "/data/local/xbin/su",
        "/debug_ramdisk/su",
    };
    for (const char* p : suPaths) {
        if (access(p, F_OK) == 0) return true;
    }
    char buf[8192];
    if (readSmallFile("/proc/self/mountinfo", buf, sizeof(buf), nullptr)) {
        if (containsIgnoreCase(buf, "magisk") ||
            containsIgnoreCase(buf, "zygisk") ||
            containsIgnoreCase(buf, "apatch") ||
            containsIgnoreCase(buf, "kernelsu")) {
            return true;
        }
    }
    return false;
}

bool checkTcpDumpPorts(int flags) {
    if ((flags & (kFlagAntiDump | kFlagDebugger | kFlagNativeProtection)) == 0) return false;
    const char* procFiles[] = {"/proc/net/tcp", "/proc/net/tcp6"};
    char buf[8192];
    for (const char* pf : procFiles) {
        if (!readSmallFile(pf, buf, sizeof(buf), nullptr)) continue;
        // Port 27042 (0x69A2 - Frida), Port 27043 (0x69A3), Port 23946 (0x5D8A - android_server)
        if (strstr(buf, ":69A2 ") != nullptr ||
            strstr(buf, ":69A3 ") != nullptr ||
            strstr(buf, ":5D8A ") != nullptr) {
            return true;
        }
    }
    return false;
}

bool isCandidateDexAnonymousMap(const char* perms, unsigned long offset, const char* path) {
    (void)offset;
    // Scan only readable, non-executable private ('p') or shared ('s') mappings;
    // never touch executable code pages (r-xp/rwxp).
    if (perms[0] != 'r' || perms[2] != '-' || (perms[3] != 'p' && perms[3] != 's')) {
        return false;
    }
    if (path == nullptr || path[0] == '\0') {
        // Anonymous VMAs (r--p, rw-p, r--s, rw-s) where ART MemMap/OpenMemory places in-memory DEXes.
        return true;
    }
    if (strncmp(path, "/memfd:", 7) == 0 || strncmp(path, "memfd:", 6) == 0) {
        if (strstr(path, "jit-cache") != nullptr ||
            strstr(path, "dalvik-jit") != nullptr ||
            strstr(path, "boot-image") != nullptr ||
            strstr(path, "gralloc") != nullptr ||
            strstr(path, "webview") != nullptr ||
            strstr(path, "chrome") != nullptr ||
            strstr(path, "SurfaceFlinger") != nullptr ||
            strstr(path, "hwui") != nullptr) {
            return false;
        }
        return true;
    }
    if (strncmp(path, "/dev/ashmem", 11) == 0 || strncmp(path, "/dev/zero", 9) == 0) {
        if (strstr(path, "gralloc") != nullptr ||
            strstr(path, "webview") != nullptr ||
            strstr(path, "chrome") != nullptr ||
            strstr(path, "jit") != nullptr) {
            return false;
        }
        return true;
    }
    if (strncmp(path, "[heap]", 6) == 0) {
        return true;
    }
    if (strncmp(path, "[anon:dalvik-", 13) == 0) {
        if (strstr(path, "stack") != nullptr ||
            strstr(path, "Signal") != nullptr ||
            strstr(path, "LinearAlloc") != nullptr ||
            strstr(path, "zygote") != nullptr ||
            strstr(path, "main space") != nullptr ||
            strstr(path, "region space") != nullptr ||
            strstr(path, "free list") != nullptr ||
            strstr(path, "non moving space") != nullptr ||
            strstr(path, "alloc space") != nullptr ||
            strstr(path, "mark") != nullptr ||
            strstr(path, "bitmap") != nullptr ||
            strstr(path, "card") != nullptr ||
            strstr(path, "lock") != nullptr ||
            strstr(path, "jit") != nullptr ||
            strstr(path, "indirect") != nullptr ||
            strstr(path, "thread") != nullptr) {
            return false;
        }
        return true;
    }
    if (strncmp(path, "[anon:scudo", 11) == 0 ||
        strncmp(path, "[anon:libc_malloc", 17) == 0 ||
        strncmp(path, "[anon:jemalloc", 14) == 0 ||
        strncmp(path, "[anon:bionic", 12) == 0) {
        return true;
    }
    if (strncmp(path, "[anon:", 6) == 0) {
        // Cover OpenMemory / MemMap / art-mmap / ashmem / OEM VMA names while skipping graphics & thread stacks.
        if (strstr(path, "gralloc") != nullptr ||
            strstr(path, "webview") != nullptr ||
            strstr(path, "chrome") != nullptr ||
            strstr(path, "SurfaceFlinger") != nullptr ||
            strstr(path, "hwui") != nullptr ||
            strstr(path, "jit") != nullptr ||
            strstr(path, "stack") != nullptr ||
            strstr(path, "Signal") != nullptr) {
            return false;
        }
        return true;
    }
    return false;
}

bool safeReadMemory(const void* addr, void* outBuf, size_t len, int pipeFds[2]) {
    const uint8_t* src = static_cast<const uint8_t*>(addr);
    size_t writtenTotal = 0;
    while (writtenTotal < len) {
        ssize_t w = write(pipeFds[1], src + writtenTotal, len - writtenTotal);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            // Drain any partial bytes written so pipe stays synchronized for next call.
            while (writtenTotal > 0) {
                uint8_t discard[512];
                size_t chunk = (writtenTotal < sizeof(discard)) ? writtenTotal : sizeof(discard);
                ssize_t d = read(pipeFds[0], discard, chunk);
                if (d <= 0) break;
                writtenTotal -= static_cast<size_t>(d);
            }
            return false;
        }
        writtenTotal += static_cast<size_t>(w);
    }
    uint8_t* dst = static_cast<uint8_t*>(outBuf);
    size_t readTotal = 0;
    while (readTotal < len) {
        ssize_t r = read(pipeFds[0], dst + readTotal, len - readTotal);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            return false;
        }
        readTotal += static_cast<size_t>(r);
    }
    return true;
}

inline uint32_t readLe32(const uint8_t* p, size_t off) {
    return static_cast<uint32_t>(p[off]) |
           (static_cast<uint32_t>(p[off + 1]) << 8) |
           (static_cast<uint32_t>(p[off + 2]) << 16) |
           (static_cast<uint32_t>(p[off + 3]) << 24);
}

bool matchesDexHeaderAtPage(const uint8_t* ptr, size_t regionRemaining) {
    if (regionRemaining < 0x70u) return false;
    // "dex\n03x\0" or "dex\n04x\0" (matches 035, 037, 038, 039, 040, 041)
    if (ptr[0] != 0x64 || ptr[1] != 0x65 || ptr[2] != 0x78 || ptr[3] != 0x0A ||
        ptr[4] != 0x30 || (ptr[5] != 0x33 && ptr[5] != 0x34) ||
        ptr[6] < '0' || ptr[6] > '9' || ptr[7] != 0x00) {
        return false;
    }
    uint32_t fileSize = readLe32(ptr, 32);
    uint32_t headerSize = readLe32(ptr, 36);
    uint32_t endianTag = readLe32(ptr, 40);
    uint32_t mapOff = readLe32(ptr, 52);
    uint32_t stringIdsOff = readLe32(ptr, 60);
    if (headerSize != 0x70u) return false;
    if (endianTag != 0x12345678u) return false;
    if (fileSize < 0x70u || fileSize > regionRemaining) return false;
    if (mapOff < 0x70u || mapOff >= fileSize) return false;
    if (stringIdsOff != 0u && (stringIdsOff < 0x70u || stringIdsOff >= fileSize)) return false;
    return true;
}

int eraseInMemoryDexHeaders() {
    int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;

    std::string mapsContent;
    char buf[4096];
    ssize_t n = 0;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        mapsContent.append(buf, static_cast<size_t>(n));
        if (mapsContent.size() > 6 * 1024 * 1024) break;
    }
    close(fd);

    int pipeFds[2] = {-1, -1};
    if (pipe2(pipeFds, O_CLOEXEC) != 0) {
        return 0;
    }

    long rawPageSize = sysconf(_SC_PAGESIZE);
    size_t pageSize = (rawPageSize > 0) ? static_cast<size_t>(rawPageSize) : 4096u;
    std::vector<uint8_t> pageBuf(pageSize + 0x70u);
    int wipedCount = 0;

    size_t pos = 0;
    while (pos < mapsContent.size()) {
        size_t nl = mapsContent.find('\n', pos);
        if (nl == std::string::npos) nl = mapsContent.size();
        std::string line = mapsContent.substr(pos, nl - pos);
        pos = nl + 1;

        unsigned long start = 0, end = 0;
        char perms[8] = {0};
        char pathBuf[512] = {0};
        unsigned long offset = 0, inode = 0;
        char dev[16] = {0};
        int parsed = sscanf(
            line.c_str(),
            "%lx-%lx %7s %lx %15s %lu %511[^\n]",
            &start, &end, perms, &offset, dev, &inode, pathBuf
        );
        if (parsed < 6) continue;
        if (end <= start) continue;
        size_t regionSize = static_cast<size_t>(end - start);
        if (regionSize < 0x70u || regionSize > 256u * 1024u * 1024u) continue;

        const char* trimmedPath = pathBuf;
        while (*trimmedPath == ' ') ++trimmedPath;
        if (!isCandidateDexAnonymousMap(perms, offset, trimmedPath)) continue;

        int origProt = PROT_READ;
        if (perms[1] == 'w') origProt |= PROT_WRITE;
        bool alreadyWritable = (origProt & PROT_WRITE) != 0;

        // Scan each page safely via kernel pipe copy so transient/unmapped/guard pages never SIGSEGV.
        // Reading pageSize + 0x70 catches both page-aligned DexFile VMAs and unaligned heap/multi-DEX headers.
        for (uintptr_t addr = static_cast<uintptr_t>(start);
             addr < static_cast<uintptr_t>(end);
             addr += pageSize) {
            size_t rem = static_cast<size_t>(static_cast<uintptr_t>(end) - addr);
            if (rem < 0x70u) break;

            size_t readLen = (rem > pageSize)
                ? ((pageSize + 0x70u < rem) ? (pageSize + 0x70u) : rem)
                : rem;
            if (!safeReadMemory(reinterpret_cast<const void*>(addr), pageBuf.data(), readLen, pipeFds)) {
                size_t fallbackLen = (rem < pageSize) ? rem : pageSize;
                if (readLen > fallbackLen &&
                    safeReadMemory(reinterpret_cast<const void*>(addr), pageBuf.data(), fallbackLen, pipeFds)) {
                    readLen = fallbackLen;
                } else {
                    continue;
                }
            }

            size_t offLimit = (rem > pageSize) ? pageSize : (readLen - 0x70u + 1u);
            for (size_t off = 0; off < offLimit && (off + 0x70u) <= readLen; off += 4u) {
                if (pageBuf[off] != 0x64 || pageBuf[off + 1] != 0x65 ||
                    pageBuf[off + 2] != 0x78 || pageBuf[off + 3] != 0x0A) {
                    continue;
                }
                if (!matchesDexHeaderAtPage(pageBuf.data() + off, rem - off)) {
                    continue;
                }

                uint32_t dexFileSize = readLe32(pageBuf.data() + off, 32);
                uintptr_t targetAddr = addr + off;
                uintptr_t protStart = targetAddr & ~(static_cast<uintptr_t>(pageSize) - 1u);
                size_t protLen = ((targetAddr + 64u) > (protStart + pageSize)) ? (pageSize * 2u) : pageSize;
                if (protStart + protLen > static_cast<uintptr_t>(end)) {
                    protLen = static_cast<size_t>(static_cast<uintptr_t>(end) - protStart);
                }

#ifdef MADV_DONTDUMP
                if (perms[3] == 'p') {
                    size_t madvLen = dexFileSize;
                    if (madvLen > static_cast<size_t>(static_cast<uintptr_t>(end) - protStart)) {
                        madvLen = static_cast<size_t>(static_cast<uintptr_t>(end) - protStart);
                    }
                    madvise(reinterpret_cast<void*>(protStart), madvLen, MADV_DONTDUMP);
                }
#endif

                bool canWrite = alreadyWritable ||
                                (mprotect(reinterpret_cast<void*>(protStart), protLen, PROT_READ | PROT_WRITE) == 0);
                if (canWrite) {
                    uint8_t* rwPtr = reinterpret_cast<uint8_t*>(targetAddr);
                    // Re-verify magic before write, then wipe magic+checksum+sha1 (0..32),
                    // endian_tag (40..44 = 0x12345678), and string_ids_off (60..64 = 0x70)
                    // so neither magic nor headerless (0x70 + 0x12345678 / string_ids_off) scanners recover the DEX.
                    // Preserve file_size (32..36), header_size=0x70 (36..40), and section counts/data bounds so ART never crashes.
                    if (rwPtr[0] == 0x64 && rwPtr[1] == 0x65 && rwPtr[2] == 0x78 && rwPtr[3] == 0x0A) {
                        memset(rwPtr, 0, 32);
                        memset(rwPtr + 40, 0, 4);
                        memset(rwPtr + 60, 0, 4);
                        ++wipedCount;
                    }
                    if (!alreadyWritable) {
                        mprotect(reinterpret_cast<void*>(protStart), protLen, origProt);
                    }
                }
            }
        }
    }
    close(pipeFds[0]);
    close(pipeFds[1]);
    return wipedCount;
}

int evaluateThreats(int flags) {
    if ((flags & (kFlagDebugger | kFlagAntiDump | kFlagModifiedGuard | kFlagNativeProtection)) != 0) {
        if (checkTracerPidAllThreads()) return 101;
    }
    if (checkMapsForThreats(flags)) return 102;
    if (checkRootMountOrSu(flags)) return 103;
    if (checkTcpDumpPorts(flags)) return 104;
    return 0;
}

void* watchdogThreadMain(void*) {
    unsigned int tick = 0;
    while (true) {
        usleep(350000);  // 350ms interval
        ++tick;
        int flags = gArmedFlags.load(std::memory_order_acquire);
        if (flags == 0) continue;
        // Erase in-memory DEX headers aggressively during startup and periodically thereafter.
        if ((flags & (kFlagAntiDump | kFlagNativeProtection)) != 0) {
            bool dexArmed = gDexHeadersArmed.load(std::memory_order_acquire);
            if ((dexArmed && (tick <= 4 || (tick % 3 == 0))) || (!dexArmed && tick >= 6 && (tick % 3 == 0))) {
                eraseInMemoryDexHeaders();
            }
        }
        int err = evaluateThreats(flags);
        if (err != 0) {
            gThreatDetected.store(true, std::memory_order_release);
            _exit(137);
        }
    }
    return nullptr;
}

void ensureWatchdogStarted() {
    if (gWatchdogStarted.load(std::memory_order_acquire)) return;
    pthread_mutex_lock(&gWatchdogMutex);
    if (!gWatchdogStarted.load(std::memory_order_relaxed)) {
        pthread_t tid;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&tid, &attr, watchdogThreadMain, nullptr) == 0) {
            gWatchdogStarted.store(true, std::memory_order_release);
        }
        pthread_attr_destroy(&attr);
    }
    pthread_mutex_unlock(&gWatchdogMutex);
}

void applyProcessHardening() {
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    struct rlimit rl {};
    rl.rlim_cur = 0;
    rl.rlim_max = 0;
    setrlimit(RLIMIT_CORE, &rl);
}

jint nativeArmAndCheck(JNIEnv* env, jclass, jint flags, jstring, jint op) {
    (void)env;
    applyProcessHardening();
    int combinedFlags = gArmedFlags.fetch_or(flags, std::memory_order_acq_rel) | flags;
    if (op == 1) {
        ensureWatchdogStarted();
    }
    int err = evaluateThreats(combinedFlags);
    if (err != 0) {
        gThreatDetected.store(true, std::memory_order_release);
    }
    return err;
}

// Deterministic 32-byte native key derivation mixer.
// Identical ARX Feistel formula is paired inside ApkProtectionProcessor.nativeDeriveMix,
// so protected apps cannot decrypt DEX/Guard vaults without a clean, un-tampered libdspro_native.so.
jbyteArray nativeMixKey(JNIEnv* env, jclass, jbyteArray challengeArr, jbyteArray mixArr, jint domain) {
    if (!challengeArr || !mixArr) return nullptr;
    jsize cLen = env->GetArrayLength(challengeArr);
    jsize mLen = env->GetArrayLength(mixArr);
    if (cLen < 16 || mLen < 16) return nullptr;

    std::vector<uint8_t> chal(static_cast<size_t>(cLen));
    std::vector<uint8_t> mix(static_cast<size_t>(mLen));
    env->GetByteArrayRegion(challengeArr, 0, cLen, reinterpret_cast<jbyte*>(chal.data()));
    env->GetByteArrayRegion(mixArr, 0, mLen, reinterpret_cast<jbyte*>(mix.data()));

    int flags = gArmedFlags.load(std::memory_order_acquire);
    int checkFlags = (flags != 0) ? flags : kFlagNativeProtection;
    bool poisoned = gThreatDetected.load(std::memory_order_acquire) || (evaluateThreats(checkFlags) != 0);

    uint8_t armor[32];
    for (int i = 0; i < 32; ++i) {
        armor[i] = kMaskedArmorKey[i] ^ kNativeMask;
        if (poisoned) {
            armor[i] ^= static_cast<uint8_t>(0xA5u + i);
        }
    }

    uint32_t s[8];
    for (int i = 0; i < 8; ++i) {
        int idx = i * 4;
        uint32_t a = static_cast<uint32_t>(armor[idx]) |
                     (static_cast<uint32_t>(armor[idx + 1]) << 8) |
                     (static_cast<uint32_t>(armor[idx + 2]) << 16) |
                     (static_cast<uint32_t>(armor[idx + 3]) << 24);
        uint32_t c = static_cast<uint32_t>(chal[idx % cLen]) |
                     (static_cast<uint32_t>(chal[(idx + 1) % cLen]) << 8) |
                     (static_cast<uint32_t>(chal[(idx + 2) % cLen]) << 16) |
                     (static_cast<uint32_t>(chal[(idx + 3) % cLen]) << 24);
        uint32_t m = static_cast<uint32_t>(mix[idx % mLen]) |
                     (static_cast<uint32_t>(mix[(idx + 1) % mLen]) << 8) |
                     (static_cast<uint32_t>(mix[(idx + 2) % mLen]) << 16) |
                     (static_cast<uint32_t>(mix[(idx + 3) % mLen]) << 24);
        s[i] = a ^ rotl32(c, (i * 5 + 3)) ^ rotl32(m, (i * 7 + 1)) ^ (0x9E3779B9u * static_cast<uint32_t>(domain + i + 1));
    }

    for (int round = 0; round < 24; ++round) {
        for (int i = 0; i < 8; ++i) {
            uint32_t next = s[(i + 1) & 7];
            uint32_t prev = s[(i + 7) & 7];
            s[i] += rotl32(next ^ prev, (round + i * 3) & 31);
            s[i] ^= 0x85EBCA6Bu * static_cast<uint32_t>(round + 1);
            s[i] = rotl32(s[i], 11);
        }
    }

    uint8_t out[32];
    for (int i = 0; i < 8; ++i) {
        uint32_t w = s[i];
        out[i * 4 + 0] = static_cast<uint8_t>(w & 0xFFu);
        out[i * 4 + 1] = static_cast<uint8_t>((w >> 8) & 0xFFu);
        out[i * 4 + 2] = static_cast<uint8_t>((w >> 16) & 0xFFu);
        out[i * 4 + 3] = static_cast<uint8_t>((w >> 24) & 0xFFu);
    }
    for (int i = 0; i < 32; ++i) {
        uint8_t cb = chal[i % cLen];
        uint8_t mb = mix[(i * 3) % mLen];
        out[i] ^= static_cast<uint8_t>(rotl8(cb, (i & 7)) ^ mb ^ armor[i]);
    }
    memset(armor, 0, sizeof(armor));

    jbyteArray result = env->NewByteArray(32);
    if (result) {
        env->SetByteArrayRegion(result, 0, 32, reinterpret_cast<const jbyte*>(out));
    }
    memset(out, 0, sizeof(out));
    return result;
}

jint nativeControl(JNIEnv*, jclass, jint op) {
    if (op == 1) {
        applyProcessHardening();
        gDexHeadersArmed.store(true, std::memory_order_release);
        if ((gArmedFlags.load(std::memory_order_acquire) & (kFlagAntiDump | kFlagNativeProtection)) != 0) {
            return eraseInMemoryDexHeaders();
        }
        return 0;
    }
    if (op == 2) {
        return evaluateThreats(gArmedFlags.load(std::memory_order_acquire));
    }
    if (op == 3) {
        volatile const char* marker = kDsProNativeMarker;
        return static_cast<jint>(marker[0]);
    }
    return 0;
}

const JNINativeMethod kMethods[] = {
    {"_na", "(ILjava/lang/String;I)I", reinterpret_cast<void*>(nativeArmAndCheck)},
    {"_nb", "([B[BI)[B", reinterpret_cast<void*>(nativeMixKey)},
    {"_nc", "(I)I", reinterpret_cast<void*>(nativeControl)},
};

void tryRegisterForClass(JNIEnv* env, const char* className) {
    jclass cls = env->FindClass(className);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
    }
    if (cls != nullptr) {
        env->RegisterNatives(cls, kMethods, sizeof(kMethods) / sizeof(kMethods[0]));
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
        env->DeleteLocalRef(cls);
    }
}

}  // namespace

extern "C" {

JNIEXPORT jint JNICALL Java_com_dspro_core_DsProNative__1na(
    JNIEnv* env, jclass cls, jint flags, jstring apkPath, jint op) {
    return nativeArmAndCheck(env, cls, flags, apkPath, op);
}

JNIEXPORT jbyteArray JNICALL Java_com_dspro_core_DsProNative__1nb(
    JNIEnv* env, jclass cls, jbyteArray challengeArr, jbyteArray mixArr, jint domain) {
    return nativeMixKey(env, cls, challengeArr, mixArr, domain);
}

JNIEXPORT jint JNICALL Java_com_dspro_core_DsProNative__1nc(
    JNIEnv* env, jclass cls, jint op) {
    return nativeControl(env, cls, op);
}

JNIEXPORT jint JNICALL Java_com_dspro_guard_DsProGuardNative__1na(
    JNIEnv* env, jclass cls, jint flags, jstring apkPath, jint op) {
    return nativeArmAndCheck(env, cls, flags, apkPath, op);
}

JNIEXPORT jbyteArray JNICALL Java_com_dspro_guard_DsProGuardNative__1nb(
    JNIEnv* env, jclass cls, jbyteArray challengeArr, jbyteArray mixArr, jint domain) {
    return nativeMixKey(env, cls, challengeArr, mixArr, domain);
}

JNIEXPORT jint JNICALL Java_com_dspro_guard_DsProGuardNative__1nc(
    JNIEnv* env, jclass cls, jint op) {
    return nativeControl(env, cls, op);
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    applyProcessHardening();
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK || env == nullptr) {
        return JNI_ERR;
    }
    tryRegisterForClass(env, "com/dspro/core/DsProNative");
    tryRegisterForClass(env, "com/dspro/guard/DsProGuardNative");
    return JNI_VERSION_1_6;
}

}  // extern "C"

