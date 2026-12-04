package com.dspro.guard;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Application;
import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ProviderInfo;
import android.content.pm.ResolveInfo;
import android.content.res.AssetManager;
import android.content.res.Resources;
import android.database.Cursor;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.ProxyInfo;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Debug;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.system.Os;
import android.util.Log;
import android.view.WindowManager;
import android.widget.Toast;

import dalvik.system.BaseDexClassLoader;
import dalvik.system.DexFile;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.IOException;
import java.io.InputStream;
import java.lang.ref.WeakReference;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.zip.Adler32;
import java.util.zip.Inflater;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/**
 * Runtime protection guard compiled into ds_pro_guard.dex and injected into protected APKs.
 * Reads encrypted binary security configuration from assets/dspro_guard.bin, wipes keys immediately,
 * dynamically mounts encrypted assets from assets/dspro_res.bin when present, enforces DEX Integrity,
 * Device Certificate & runtime security checks, and runs a low-overhead background watchdog.
 */
public final class DsProGuardProvider extends ContentProvider {

    private static final String TAG = /*O*/"DsProGuard"/*O*/;

    private static final int FLAG_DETECT_ROOT = 1;
    private static final int FLAG_DETECT_DEBUGGER = 1 << 4;
    private static final int FLAG_ANTI_SCREENSHOT = 1 << 5;
    private static final int FLAG_ANTI_TAMPERING = 1 << 6;
    private static final int FLAG_ANTI_DUMP = 1 << 8;
    private static final int FLAG_DEX_INTEGRITY = 1 << 9;
    private static final int FLAG_DEVICE_CERTIFICATE = 1 << 10;
    private static final int FLAG_NATIVE_PROTECTION = 1 << 11;

    private static final String POLICY_ASSET = /*O*/"dspro_guard.bin"/*O*/;
    private static final String RESOURCE_VAULT_FILE = /*O*/"dspro_res.bin"/*O*/;
    private static final String RESOURCE_VAULT_ASSET = /*O*/"assets/dspro_res.bin"/*O*/;
    private static volatile String configuredCoreLoaderClass = null;
    private static volatile byte[] cachedManifestSha256 = null;
    private static volatile Boolean cachedHasResourceVault = null;
    private static volatile boolean providerCreated = false;
    private static volatile boolean bootstrapped = false;
    private static volatile boolean watchdogStarted = false;
    private static volatile String pendingWarningTitle = null;
    private static volatile String pendingWarningMessage = null;
    private static volatile boolean warningCrashScheduled = false;
    private static volatile WeakReference<Activity> foregroundActivityRef = new WeakReference<>(null);
    private static volatile WeakReference<Activity> shownWarningDialogActivityRef = new WeakReference<>(null);
    private static volatile ProxySelector originalProxySelector = null;
    private static volatile boolean captureNetworkGuardInstalled = false;
    private static volatile boolean captureCallbackRegistered = false;
    private static volatile long lastAsyncCaptureScanAt = 0L;
    private static volatile String cachedInstalledCaptureTool = null;
    private static volatile long cachedCaptureToolCheckedAt = 0L;
    private static volatile String cachedCaptureThreat = null;
    private static volatile boolean cachedSystemMitmFound = false;
    private static volatile long cachedSystemMitmCheckedAt = 0L;

    static boolean isGuardWatchdogStarted() {
        return watchdogStarted;
    }

    public static boolean _w() {
        return watchdogStarted;
    }

    private static volatile boolean resourcesMounted = false;
    private static volatile Object cachedResourcesLoader = null;
    private static volatile String cachedLegacyAssetPath = null;
    private static final Map<Resources, Boolean> attachedResourcesMap =
        Collections.synchronizedMap(new WeakHashMap<Resources, Boolean>());
    private static final Map<AssetManager, Boolean> attachedAssetsMap =
        Collections.synchronizedMap(new WeakHashMap<AssetManager, Boolean>());

    static String _xs(int seed, byte[] data) {
        int s = seed ^ 0x5A3C96E1;
        byte[] out = new byte[data.length];
        for (int i = 0; i < data.length; i++) {
            s ^= (s << 13);
            s ^= (s >>> 17);
            s ^= (s << 5);
            int rot = ((s >>> 16) + i * 19) & 0xFF;
            out[i] = (byte) ((data[i] & 0xFF) ^ (s & 0xFF) ^ rot);
        }
        return new String(out, StandardCharsets.UTF_8);
    }

    static final class _V {
        static byte[] _g0b() {
            return new byte[] {
                (byte) 0x8E, (byte) 0x19, (byte) 0x52, (byte) 0xC6, (byte) 0x30, (byte) 0x7B, (byte) 0xEA, (byte) 0x43,
                (byte) 0x95, (byte) 0x2D, (byte) 0x64, (byte) 0xF8, (byte) 0x0A, (byte) 0xB1, (byte) 0x57, (byte) 0xDC,
                (byte) 0x48, (byte) 0x83, (byte) 0x1F, (byte) 0xA6, (byte) 0x6E, (byte) 0x35, (byte) 0xC9, (byte) 0x12,
                (byte) 0x74, (byte) 0xEB, (byte) 0x20, (byte) 0x9A, (byte) 0x5B, (byte) 0x07, (byte) 0xD3, (byte) 0x61
            };
        }

        static byte[] _r0b() {
            return new byte[] {
                (byte) 0xC4, (byte) 0x63, (byte) 0x9A, (byte) 0x08, (byte) 0x4D, (byte) 0xF1, (byte) 0x25, (byte) 0xB6,
                (byte) 0x7C, (byte) 0x30, (byte) 0xE9, (byte) 0x52, (byte) 0x1B, (byte) 0x8E, (byte) 0x67, (byte) 0xD0,
                (byte) 0x39, (byte) 0xA1, (byte) 0x44, (byte) 0xF7, (byte) 0x12, (byte) 0x8B, (byte) 0x5E, (byte) 0x06,
                (byte) 0xD9, (byte) 0x73, (byte) 0x2A, (byte) 0xB4, (byte) 0x61, (byte) 0xE5, (byte) 0x18, (byte) 0x9F
            };
        }

        static byte[] _m0b() {
            return new byte[] {
                (byte) 0x92, (byte) 0x3F, (byte) 0x76, (byte) 0xE1, (byte) 0x58, (byte) 0x14, (byte) 0xAD, (byte) 0x69,
                (byte) 0x0B, (byte) 0xC2, (byte) 0x4E, (byte) 0x87, (byte) 0x31, (byte) 0xF5, (byte) 0x6A, (byte) 0x1D,
                (byte) 0xB8, (byte) 0x23, (byte) 0xDF, (byte) 0x4C, (byte) 0x80, (byte) 0x57, (byte) 0x09, (byte) 0xE6,
                (byte) 0x64, (byte) 0x1F, (byte) 0x95, (byte) 0x3A, (byte) 0xC7, (byte) 0x72, (byte) 0xA0, (byte) 0x2B
            };
        }
    }

    private static byte[] _g0a() {
        return new byte[] {
            (byte) 0x3B, (byte) 0xF2, (byte) 0x68, (byte) 0x14, (byte) 0x9D, (byte) 0xA5, (byte) 0x41, (byte) 0x8C,
            (byte) 0x0E, (byte) 0x73, (byte) 0xDA, (byte) 0x26, (byte) 0xB9, (byte) 0x50, (byte) 0xE4, (byte) 0x17,
            (byte) 0x6F, (byte) 0xC0, (byte) 0x32, (byte) 0x98, (byte) 0x5D, (byte) 0x04, (byte) 0xEB, (byte) 0x79,
            (byte) 0xA2, (byte) 0x1B, (byte) 0x84, (byte) 0x4C, (byte) 0xD1, (byte) 0x65, (byte) 0x37, (byte) 0xFA
        };
    }

    private static byte[] _r0a() {
        return new byte[] {
            (byte) 0x55, (byte) 0xA9, (byte) 0x1E, (byte) 0x83, (byte) 0xCC, (byte) 0x37, (byte) 0x70, (byte) 0xE2,
            (byte) 0x24, (byte) 0x91, (byte) 0x6B, (byte) 0x0F, (byte) 0xD8, (byte) 0x46, (byte) 0xBA, (byte) 0x59,
            (byte) 0x02, (byte) 0xFD, (byte) 0x49, (byte) 0x84, (byte) 0x6E, (byte) 0x13, (byte) 0xC5, (byte) 0x3A,
            (byte) 0x97, (byte) 0x28, (byte) 0xE1, (byte) 0x5C, (byte) 0xB0, (byte) 0x76, (byte) 0x0D, (byte) 0xA4
        };
    }

    private static byte[] _m0a() {
        return new byte[] {
            (byte) 0x4A, (byte) 0xD5, (byte) 0x21, (byte) 0x97, (byte) 0x0C, (byte) 0x68, (byte) 0xF3, (byte) 0x3E,
            (byte) 0x85, (byte) 0xB0, (byte) 0x19, (byte) 0x74, (byte) 0xCE, (byte) 0x42, (byte) 0xA6, (byte) 0x5B,
            (byte) 0x17, (byte) 0xE8, (byte) 0x61, (byte) 0x33, (byte) 0x9D, (byte) 0x05, (byte) 0xBC, (byte) 0x4F,
            (byte) 0x7A, (byte) 0xD2, (byte) 0x26, (byte) 0x89, (byte) 0xEF, (byte) 0x10, (byte) 0x54, (byte) 0xC3
        };
    }

    private static byte[] combineShards(byte[] partA, byte[] partB, int domain) {
        byte[] out = new byte[32];
        for (int i = 0; i < 32; i++) {
            int a = partA[i] & 0xFF;
            int b = partB[(i * 7 + domain) & 31] & 0xFF;
            int rotB = ((b << 3) | (b >>> 5)) & 0xFF;
            out[i] = (byte) ((a ^ rotB ^ ((domain + i * 17) & 0xFF)) & 0xFF);
        }
        return out;
    }

    private static byte[] guardKeySlot() {
        byte[] a = _g0a();
        byte[] b = _V._g0b();
        try {
            return combineShards(a, b, 0x22);
        } finally {
            wipe(a);
            wipe(b);
        }
    }

    private static byte[] resKeySlot() {
        byte[] a = _r0a();
        byte[] b = _V._r0b();
        try {
            return combineShards(a, b, 0x33);
        } finally {
            wipe(a);
            wipe(b);
        }
    }

    private static byte[] mixKeySlot() {
        byte[] a = _m0a();
        byte[] b = _V._m0b();
        try {
            return combineShards(a, b, 0x44);
        } finally {
            wipe(a);
            wipe(b);
        }
    }

    private static final class GuardPolicy {
        final int flags;
        final List<String> integrityEntries;
        final List<String> dexIntegrityEntries;
        final String nativeDigestsSpec;

        GuardPolicy(
            int flags,
            List<String> integrityEntries,
            List<String> dexIntegrityEntries,
            String nativeDigestsSpec
        ) {
            this.flags = flags;
            this.integrityEntries = integrityEntries;
            this.dexIntegrityEntries = dexIntegrityEntries;
            this.nativeDigestsSpec = nativeDigestsSpec != null ? nativeDigestsSpec : "";
        }

        boolean has(int flag) {
            return (flags & flag) != 0;
        }
    }

    @Override
    public boolean onCreate() {
        providerCreated = true;
        final Context context = getContext();
        if (context != null) {
            ensureInitialized(context);
        }
        return true;
    }

    /**
     * Anti-removal bootstrap invoked directly from Application.onCreate or main Activity.onCreate
     * when running in Guard-only mode (without Core DEX loader). Verifies that our stealth
     * ContentProvider declaration has not been stripped from AndroidManifest.xml.
     */
    public static void _b() {
        if (providerCreated || bootstrapped) {
            return;
        }
        synchronized (DsProGuardProvider.class) {
            if (providerCreated || bootstrapped) {
                return;
            }
            Application app = tryResolveCurrentApplication();
            if (app == null) {
                hardKillOnThreat(/*O*/"Runtime initialization missing"/*O*/);
                return;
            }
            if (!isProviderDeclaredInManifest(app)) {
                hardKillOnThreat(/*O*/"Runtime provider removed"/*O*/);
                return;
            }
            bootstrapped = true;
            ensureInitialized(app);
        }
    }

    private static Application tryResolveCurrentApplication() {
        try {
            Class<?> atCls = Class.forName(/*O*/"android.app.ActivityThread"/*O*/);
            Method curApp = atCls.getDeclaredMethod(/*O*/"currentApplication"/*O*/);
            curApp.setAccessible(true);
            Object app = curApp.invoke(null);
            if (app instanceof Application) {
                return (Application) app;
            }
            Method curAt = atCls.getDeclaredMethod(/*O*/"currentActivityThread"/*O*/);
            curAt.setAccessible(true);
            Object at = curAt.invoke(null);
            if (at != null) {
                Method getApp = atCls.getDeclaredMethod(/*O*/"getApplication"/*O*/);
                getApp.setAccessible(true);
                Object got = getApp.invoke(at);
                if (got instanceof Application) {
                    return (Application) got;
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static boolean isProviderDeclaredInManifest(Context context) {
        try {
            PackageManager pm = context.getPackageManager();
            String pkg = context.getPackageName();
            if (pm == null || pkg == null || pkg.isEmpty()) {
                return false;
            }
            PackageInfo info;
            if (Build.VERSION.SDK_INT >= 33) {
                info = Api33.getPackageInfoWithProviders(pm, pkg);
            } else {
                info = pm.getPackageInfo(pkg, PackageManager.GET_PROVIDERS);
            }
            if (info == null) {
                return true;
            }
            ProviderInfo[] providers = info.providers;
            if (providers == null || providers.length == 0) {
                return false;
            }
            String expectedName = DsProGuardProvider.class.getName();
            for (ProviderInfo pi : providers) {
                if (pi != null && expectedName.equals(pi.name)) {
                    return pi.enabled;
                }
            }
            return false;
        } catch (Throwable ignored) {
            return true;
        }
    }

    private static synchronized void ensureInitialized(final Context context) {
        if (context == null) {
            return;
        }
        final GuardPolicy policy = readEncryptedPolicy(context);
        if (policy != null) {
            enforceChecks(context, policy);
        }

        mountEncryptedResourcesIfNeeded(context);

        final Context appCtx = context.getApplicationContext();
        if (appCtx != null) {
            attachResourcesIfMounted(appCtx);
        }

        final boolean antiScreenshot = policy != null && policy.has(FLAG_ANTI_SCREENSHOT);
        final boolean detectDebugger = policy != null && policy.has(FLAG_DETECT_DEBUGGER);
        final boolean detectRoot = policy != null && policy.has(FLAG_DETECT_ROOT);
        final boolean antiDump = policy != null && policy.has(FLAG_ANTI_DUMP);
        final boolean antiTampering = policy != null && policy.has(FLAG_ANTI_TAMPERING);
        final boolean dexIntegrity = policy != null && policy.has(FLAG_DEX_INTEGRITY);
        final boolean deviceCertificate = policy != null && policy.has(FLAG_DEVICE_CERTIFICATE);

        if (appCtx instanceof Application) {
            ((Application) appCtx).registerActivityLifecycleCallbacks(
                new Application.ActivityLifecycleCallbacks() {
                    @Override
                    public void onActivityPreCreated(Activity activity, Bundle savedInstanceState) {
                        if (antiTampering) {
                            ensureCaptureNetworkGuardIntact(activity);
                            String captureFailure = checkInMemoryCaptureThreat();
                            if (captureFailure != null) {
                                hardKillOnThreat(captureFailure);
                            }
                        }
                        attachResourcesIfMounted(activity);
                    }

                    @Override
                    public void onActivityCreated(Activity activity, Bundle savedInstanceState) {
                        if (antiTampering) {
                            ensureCaptureNetworkGuardIntact(activity);
                            String captureFailure = checkInMemoryCaptureThreat();
                            if (captureFailure != null) {
                                hardKillOnThreat(captureFailure);
                            }
                        }
                        attachResourcesIfMounted(activity);
                        if (antiScreenshot && activity.getWindow() != null) {
                            activity.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
                        }
                        if (pendingWarningMessage != null) {
                            showWarningDialog(activity, pendingWarningTitle, pendingWarningMessage);
                        }
                    }

                    @Override
                    public void onActivityStarted(Activity activity) {
                        if (antiTampering) {
                            ensureCaptureNetworkGuardIntact(activity);
                            String captureFailure = checkInMemoryCaptureThreat();
                            if (captureFailure != null) {
                                hardKillOnThreat(captureFailure);
                            }
                        }
                    }

                    @Override
                    public void onActivityResumed(Activity activity) {
                        foregroundActivityRef = new WeakReference<>(activity);
                        if (antiScreenshot && activity.getWindow() != null) {
                            activity.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
                        }
                        if (pendingWarningMessage != null) {
                            showWarningDialog(activity, pendingWarningTitle, pendingWarningMessage);
                        }
                        if (antiTampering) {
                            ensureCaptureNetworkGuardIntact(activity);
                            String captureFailure = checkInMemoryCaptureThreat();
                            if (captureFailure != null) {
                                hardKillOnThreat(captureFailure);
                            }
                            triggerAsyncCaptureScan(activity);
                        }
                        if (detectDebugger && isDebuggerAttachedFast()) {
                            crashWithReason(/*O*/"Debugger detected"/*O*/);
                        }
                    }

                    @Override
                    public void onActivityPaused(Activity activity) {
                        if (foregroundActivityRef.get() == activity) {
                            foregroundActivityRef = new WeakReference<>(null);
                        }
                    }

                    @Override
                    public void onActivityStopped(Activity activity) {
                    }

                    @Override
                    public void onActivitySaveInstanceState(Activity activity, Bundle outState) {
                    }

                    @Override
                    public void onActivityDestroyed(Activity activity) {
                    }
                }
            );
        }

        if (policy != null && (detectRoot || antiDump || detectDebugger || antiTampering || dexIntegrity || deviceCertificate)) {
            startLiveWatchdog(appCtx != null ? appCtx : context, policy);
        }
    }

    private static synchronized void mountEncryptedResourcesIfNeeded(Context context) {
        if (context == null || isIsolatedProcess()) {
            return;
        }
        String coreClsName = configuredCoreLoaderClass;
        if (coreClsName != null && !coreClsName.isEmpty()) {
            try {
                Class<?> coreCls = Class.forName(coreClsName, false, context.getClassLoader());
                Method bridgeMethod = coreCls.getDeclaredMethod(/*O*/"_x"/*O*/, int.class, Object.class);
                bridgeMethod.setAccessible(true);
                bridgeMethod.invoke(null, Integer.valueOf(1), context);
                return;
            } catch (ClassNotFoundException ignored) {
            } catch (Throwable t) {
                if (t.getCause() instanceof SecurityException) {
                    throw (SecurityException) t.getCause();
                }
            }
        }

        if (resourcesMounted) {
            attachResourcesIfMounted(context);
            return;
        }
        if (Boolean.FALSE.equals(cachedHasResourceVault)) {
            return;
        }

        byte[] blob;
        try (InputStream in = context.getAssets().open(RESOURCE_VAULT_FILE)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream(8192);
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
            blob = out.toByteArray();
            cachedHasResourceVault = Boolean.TRUE;
        } catch (Throwable ignored) {
            cachedHasResourceVault = Boolean.FALSE;
            return;
        }

        String apkPath;
        String pkg;
        try {
            apkPath = context.getPackageCodePath();
            pkg = context.getPackageName();
        } catch (Throwable ignored) {
            wipe(blob);
            return;
        }
        if (apkPath == null || apkPath.isEmpty() || pkg == null || pkg.isEmpty()) {
            wipe(blob);
            return;
        }

        byte[] salt = null;
        byte[] key = null;
        byte[] plainZip = null;
        byte[] resSeed = null;
        byte[] mixSeed = null;
        byte[] headerMask = null;
        byte[] manifestSha256 = null;
        try {
            if (blob.length <= 28) {
                crashWithReason(/*O*/"Encrypted resource vault tampered"/*O*/);
                return;
            }
            byte[] cachedSha = cachedManifestSha256;
            if (cachedSha != null && cachedSha.length == 32) {
                manifestSha256 = Arrays.copyOf(cachedSha, 32);
            } else {
                try (ZipFile zip = new ZipFile(apkPath)) {
                    manifestSha256 = sha256ZipEntryBytes(zip, /*O*/"AndroidManifest.xml"/*O*/);
                }
            }
            resSeed = resKeySlot();
            mixSeed = mixKeySlot();
            byte[] pkgBytes = pkg.getBytes(StandardCharsets.UTF_8);
            MessageDigest md = MessageDigest.getInstance(/*O*/"SHA-256"/*O*/);
            md.update(mixSeed);
            md.update(/*O*/":RM:"/*O*/.getBytes(StandardCharsets.UTF_8));
            md.update(pkgBytes);
            md.update(manifestSha256, 0, 16);
            headerMask = md.digest();

            salt = new byte[16];
            byte[] iv = new byte[12];
            for (int i = 0; i < 16; i++) {
                salt[i] = (byte) (blob[i] ^ headerMask[i]);
            }
            for (int i = 0; i < 12; i++) {
                iv[i] = (byte) (blob[16 + i] ^ headerMask[16 + i]);
            }
            wipe(headerMask);

            md.reset();
            md.update(resSeed);
            md.update(pkgBytes);
            md.update(mixSeed);
            md.update(salt);
            md.update(manifestSha256);
            md.update(/*O*/":DSPRO_RES_V7:"/*O*/.getBytes(StandardCharsets.UTF_8));
            key = md.digest();
            Cipher cipher = Cipher.getInstance(/*O*/"AES/GCM/NoPadding"/*O*/);
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
            plainZip = cipher.doFinal(blob, 28, blob.length - 28);
            polyStreamXor(plainZip, key, mixSeed, iv, 0x31);

            try {
                File cacheDir = context.getCodeCacheDir();
                if (cacheDir == null) {
                    cacheDir = context.getCacheDir();
                }
                if (cacheDir != null && !cacheDir.exists()) {
                    cacheDir.mkdirs();
                }

                boolean mountedApi30 = false;
                if (Build.VERSION.SDK_INT >= 30) {
                    File tmp = File.createTempFile(/*O*/".rv_"/*O*/, ".apk", cacheDir);
                    ParcelFileDescriptor pfd = null;
                    try {
                        try (FileOutputStream fos = new FileOutputStream(tmp)) {
                            fos.write(plainZip);
                            fos.flush();
                        }
                        pfd = ParcelFileDescriptor.open(tmp, ParcelFileDescriptor.MODE_READ_ONLY);
                        tmp.delete();
                        Object loader = Api30.loadFromApkFd(pfd);
                        if (loader != null) {
                            cachedResourcesLoader = loader;
                            mountedApi30 = true;
                        }
                    } catch (Throwable ignored) {
                    } finally {
                        if (pfd != null) {
                            try {
                                pfd.close();
                            } catch (Throwable ignored) {
                            }
                        }
                        tmp.delete();
                    }
                }
                if (!mountedApi30) {
                    File vaultFile = new File(cacheDir, /*O*/".rv_"/*O*/ + Integer.toHexString(apkPath.hashCode()) + ".apk");
                    if (vaultFile.exists()) {
                        vaultFile.setWritable(true);
                        vaultFile.delete();
                    }
                    try (FileOutputStream fos = new FileOutputStream(vaultFile)) {
                        fos.write(plainZip);
                        fos.flush();
                    }
                    vaultFile.setReadOnly();
                    vaultFile.deleteOnExit();
                    cachedLegacyAssetPath = vaultFile.getAbsolutePath();
                }
                resourcesMounted = true;
                attachResourcesIfMounted(context);
            } catch (Throwable ignored) {
            }
        } catch (SecurityException se) {
            throw se;
        } catch (Throwable t) {
            crashWithReason(/*O*/"Encrypted resource vault verification failed"/*O*/);
        } finally {
            wipe(blob);
            wipe(salt);
            wipe(key);
            wipe(plainZip);
            wipe(resSeed);
            wipe(mixSeed);
            wipe(headerMask);
            wipe(manifestSha256);
        }
    }

    private static void attachResourcesIfMounted(Context context) {
        if (context == null) {
            return;
        }
        String coreClsName = configuredCoreLoaderClass;
        if (coreClsName != null && !coreClsName.isEmpty()) {
            try {
                Class<?> coreCls = Class.forName(coreClsName, false, context.getClassLoader());
                Method bridgeMethod = coreCls.getDeclaredMethod(/*O*/"_x"/*O*/, int.class, Object.class);
                bridgeMethod.setAccessible(true);
                bridgeMethod.invoke(null, Integer.valueOf(2), context);
                return;
            } catch (ClassNotFoundException ignored) {
            } catch (Throwable ignored) {
            }
        }

        if (!resourcesMounted) {
            return;
        }
        try {
            Resources res = context.getResources();
            if (res == null) {
                return;
            }
            if (Build.VERSION.SDK_INT >= 30 && cachedResourcesLoader != null) {
                synchronized (attachedResourcesMap) {
                    if (!Boolean.TRUE.equals(attachedResourcesMap.get(res))) {
                        if (Api30.addLoader(res, cachedResourcesLoader)) {
                            attachedResourcesMap.put(res, Boolean.TRUE);
                        }
                    }
                }
            } else if (cachedLegacyAssetPath != null) {
                AssetManager am = res.getAssets();
                if (am != null) {
                    synchronized (attachedAssetsMap) {
                        if (!Boolean.TRUE.equals(attachedAssetsMap.get(am))) {
                            if (!tryAttachLegacyApkAssetsFirst(am, cachedLegacyAssetPath)) {
                                Method addAssetPath = AssetManager.class.getDeclaredMethod("addAssetPath", String.class);
                                addAssetPath.setAccessible(true);
                                addAssetPath.invoke(am, cachedLegacyAssetPath);
                            }
                            attachedAssetsMap.put(am, Boolean.TRUE);
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static boolean tryAttachLegacyApkAssetsFirst(AssetManager am, String vaultPath) {
        if (Build.VERSION.SDK_INT < 28 || Build.VERSION.SDK_INT >= 30 || am == null || vaultPath == null) {
            return false;
        }
        try {
            Class<?> apkAssetsCls = Class.forName(/*O*/"android.content.res.ApkAssets"/*O*/);
            Method loadFromPath = apkAssetsCls.getDeclaredMethod("loadFromPath", String.class);
            loadFromPath.setAccessible(true);
            Object vaultAssets = loadFromPath.invoke(null, vaultPath);
            if (vaultAssets == null) {
                return false;
            }
            Method getApkAssets = AssetManager.class.getDeclaredMethod("getApkAssets");
            getApkAssets.setAccessible(true);
            Object[] current = (Object[]) getApkAssets.invoke(am);
            if (current == null) {
                return false;
            }
            Method getAssetPath = apkAssetsCls.getDeclaredMethod("getAssetPath");
            getAssetPath.setAccessible(true);
            for (Object item : current) {
                if (vaultPath.equals(getAssetPath.invoke(item))) {
                    return true;
                }
            }
            Object combined = java.lang.reflect.Array.newInstance(apkAssetsCls, current.length + 1);
            for (int i = 0; i < current.length; i++) {
                java.lang.reflect.Array.set(combined, i, current[i]);
            }
            java.lang.reflect.Array.set(combined, current.length, vaultAssets);
            Method setApkAssets = AssetManager.class.getDeclaredMethod("setApkAssets", combined.getClass(), boolean.class);
            setApkAssets.setAccessible(true);
            setApkAssets.invoke(am, combined, Boolean.TRUE);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static void enforceChecks(Context context, GuardPolicy policy) {
        // Fast main-thread startup path (<5ms): only in-memory debugger/tag checks and synchronous
        // capture network guard installation; heavy ZIP/PM/Attestation/root/procfs checks run immediately
        // on the background watchdog thread at cycle 0 (0ms delay).
        if (policy.has(FLAG_DETECT_DEBUGGER) && isDebuggerAttachedFast()) {
            crashWithReason(/*O*/"Debugger detected"/*O*/);
        }
        if (policy.has(FLAG_DETECT_ROOT)) {
            String tags = Build.TAGS;
            if (tags != null && tags.contains("test-keys")) {
                crashWithReason(/*O*/"Root detected"/*O*/);
            }
        }
        if (policy.has(FLAG_ANTI_TAMPERING)) {
            installCaptureResistantNetworkGuard(context);
            String captureFailure = checkInMemoryCaptureThreat();
            if (captureFailure != null) {
                hardKillOnThreat(captureFailure);
            }
        }
        if (policy.has(FLAG_NATIVE_PROTECTION)) {
            DsProGuardNative.armAndCheck(true, policy.flags, context.getPackageCodePath(), context);
            if (policy.has(FLAG_ANTI_DUMP) || DsProGuardNative.isLoaded()) {
                DsProGuardNative.eraseMemoryDexHeaders();
            }
        }
    }

    private static synchronized void startLiveWatchdog(final Context appContext, final GuardPolicy policy) {
        if (watchdogStarted || appContext == null) {
            return;
        }
        watchdogStarted = true;
        final Handler mainHandler = new Handler(Looper.getMainLooper());
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                int cycle = 0;
                boolean attestedOnce = false;
                boolean fullIntegrityChecked = false;
                boolean fullDexChecked = false;
                while (true) {
                    try {
                        long sleepMs;
                        if (cycle == 0) {
                            sleepMs = 0L;
                        } else if (policy.has(FLAG_ANTI_TAMPERING) || policy.has(FLAG_ANTI_DUMP)) {
                            sleepMs = (cycle < 3) ? 800L : 2200L;
                        } else {
                            sleepMs = (cycle < 3) ? 1500L : 5000L;
                        }
                        if (sleepMs > 0L) {
                            Thread.sleep(sleepMs);
                        }
                    } catch (InterruptedException ignored) {
                        return;
                    }
                    try {
                        if (policy.has(FLAG_DETECT_ROOT) && (cycle == 0 || (cycle % 20 == 0)) && isDeviceRooted()) {
                            triggerMainCrash(mainHandler, /*O*/"Root detected"/*O*/);
                            return;
                        }
                        if (policy.has(FLAG_ANTI_TAMPERING)) {
                            ensureCaptureNetworkGuardIntact(appContext);
                            boolean deepCap = (cycle == 0) || (cycle % 10 == 0);
                            String captureFailure = checkNetworkCaptureFailure(appContext, deepCap, cycle > 0);
                            if (captureFailure != null) {
                                cachedCaptureThreat = captureFailure;
                                hardKillOnThreat(captureFailure);
                                return;
                            }
                            if (!fullIntegrityChecked) {
                                fullIntegrityChecked = true;
                                if (!verifyApkIntegrity(appContext, policy.integrityEntries)) {
                                    hardKillOnThreat(/*O*/"APK tampering detected"/*O*/);
                                    return;
                                }
                            } else if (cycle % 20 == 0 && !verifyCriticalApkIntegrity(appContext, policy.integrityEntries, isCoreInitialized(appContext))) {
                                hardKillOnThreat(/*O*/"APK tampering detected"/*O*/);
                                return;
                            }
                        }
                        if (policy.has(FLAG_DEVICE_CERTIFICATE)) {
                            boolean runAttestation = !attestedOnce;
                            attestedOnce = true;
                            if (runAttestation || (cycle % 16 == 0)) {
                                String certFailure = checkDeviceCertificateFailure(appContext, runAttestation);
                                if (certFailure != null) {
                                    warnAndScheduleCrash(appContext, /*O*/"DS PRO Device Certificate Warning"/*O*/, certFailure);
                                    return;
                                }
                            }
                        }
                        if (policy.has(FLAG_DETECT_DEBUGGER) && isDebuggerAttached()) {
                            triggerMainCrash(mainHandler, /*O*/"Debugger attached at runtime"/*O*/);
                            return;
                        }
                        boolean coreMonActive = isCoreWatchdogRunning(appContext);
                        if (policy.has(FLAG_ANTI_DUMP) && !coreMonActive) {
                            boolean deepScan = (cycle == 0) || (cycle % 8 == 0);
                            if (isMemoryDumpDetected(appContext, deepScan)) {
                                triggerMainCrash(mainHandler, /*O*/"Runtime memory / DEX dump blocked"/*O*/);
                                return;
                            }
                        }
                        if (policy.has(FLAG_NATIVE_PROTECTION)) {
                            if (cycle == 0 || (cycle % 20 == 0)) {
                                if (!verifyNativeLibrariesIntact(appContext, policy.nativeDigestsSpec)) {
                                    hardKillOnThreat(/*O*/"Native shield tampered"/*O*/);
                                    return;
                                }
                            }
                            if (cycle == 0 || (cycle % 4 == 0)) {
                                DsProGuardNative.eraseMemoryDexHeaders();
                            }
                            if (DsProGuardNative.pollNativeStatus() != 0) {
                                hardKillOnThreat(/*O*/"Native runtime threat blocked"/*O*/);
                                return;
                            }
                        }
                        if (policy.has(FLAG_DEX_INTEGRITY)) {
                            if (!fullDexChecked) {
                                fullDexChecked = true;
                                if (!verifyDexIntegrity(appContext, policy.dexIntegrityEntries)) {
                                    triggerMainCrash(mainHandler, /*O*/"DEX integrity violation detected"/*O*/);
                                    return;
                                }
                            } else if (cycle % 12 == 0 && !verifyDexStructureQuick(appContext, policy.dexIntegrityEntries)) {
                                triggerMainCrash(mainHandler, /*O*/"DEX integrity violation detected"/*O*/);
                                return;
                            }
                        }
                    } catch (SecurityException se) {
                        triggerMainCrash(mainHandler, se.getMessage() != null ? se.getMessage() : /*O*/"DS PRO Security violation"/*O*/);
                        return;
                    } catch (Throwable ignored) {
                    }
                    cycle++;
                }
            }
        }, /*O*/"ds-guard-mon"/*O*/);
        t.setPriority(Thread.MIN_PRIORITY);
        t.setDaemon(true);
        t.start();
    }

    private static boolean isCoreInitialized(Context context) {
        String coreClsName = configuredCoreLoaderClass;
        if (context == null || coreClsName == null || coreClsName.isEmpty()) {
            return false;
        }
        try {
            Class<?> coreCls = Class.forName(coreClsName, false, context.getClassLoader());
            Method m = coreCls.getDeclaredMethod(/*O*/"_x"/*O*/, int.class, Object.class);
            m.setAccessible(true);
            return Boolean.TRUE.equals(m.invoke(null, Integer.valueOf(3), null));
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean isCoreWatchdogRunning(Context context) {
        String coreClsName = configuredCoreLoaderClass;
        if (context == null || coreClsName == null || coreClsName.isEmpty()) {
            return false;
        }
        try {
            Class<?> coreCls = Class.forName(coreClsName, false, context.getClassLoader());
            Method m = coreCls.getDeclaredMethod(/*O*/"_x"/*O*/, int.class, Object.class);
            m.setAccessible(true);
            return Boolean.TRUE.equals(m.invoke(null, Integer.valueOf(4), null));
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static synchronized void warnAndScheduleCrash(
        final Context context,
        final String title,
        final String reason
    ) {
        final String fullMsg = reason.startsWith(/*O*/"DS PRO Security:"/*O*/)
            ? reason
            : /*O*/"DS PRO Security: "/*O*/ + reason;
        final String dialogTitle = (title != null && !title.isEmpty())
            ? title
            : /*O*/"DS PRO Security Warning"/*O*/;
        pendingWarningTitle = dialogTitle;
        pendingWarningMessage = fullMsg;
        if (warningCrashScheduled) {
            return;
        }
        warningCrashScheduled = true;
        Log.e(TAG, fullMsg);
        final Context appOrCtx = (context != null && context.getApplicationContext() != null)
            ? context.getApplicationContext()
            : context;
        final Handler mainHandler = new Handler(Looper.getMainLooper());
        mainHandler.post(new Runnable() {
            @Override
            public void run() {
                try {
                    if (appOrCtx != null) {
                        Toast.makeText(appOrCtx, fullMsg, Toast.LENGTH_LONG).show();
                    }
                } catch (Throwable ignored) {
                }
                Activity act = foregroundActivityRef.get();
                if (act != null && !act.isFinishing() && !act.isDestroyed()) {
                    showWarningDialog(act, dialogTitle, fullMsg);
                }
            }
        });
        mainHandler.postDelayed(new Runnable() {
            @Override
            public void run() {
                try {
                    throw new SecurityException(fullMsg);
                } finally {
                    Process.killProcess(Process.myPid());
                }
            }
        }, 1600L);
    }

    private static void showWarningDialog(
        final Activity activity,
        final String title,
        final String message
    ) {
        if (activity == null || activity.isFinishing() || activity.isDestroyed()) {
            return;
        }
        if (shownWarningDialogActivityRef.get() == activity) {
            return;
        }
        shownWarningDialogActivityRef = new WeakReference<>(activity);
        try {
            new AlertDialog.Builder(activity)
                .setTitle(title != null && !title.isEmpty() ? title : /*O*/"DS PRO Security Warning"/*O*/)
                .setMessage(message)
                .setCancelable(false)
                .show();
        } catch (Throwable ignored) {
        }
    }

    private static void triggerMainCrash(Handler mainHandler, final String reason) {
        final String fullMsg = reason.startsWith(/*O*/"DS PRO Security:"/*O*/)
            ? reason
            : /*O*/"DS PRO Security: "/*O*/ + reason;
        Log.e(TAG, fullMsg);
        mainHandler.postAtFrontOfQueue(new Runnable() {
            @Override
            public void run() {
                throw new SecurityException(fullMsg);
            }
        });
        try {
            Thread.sleep(100L);
        } catch (InterruptedException ignored) {
        }
        Process.killProcess(Process.myPid());
    }

    private static GuardPolicy readEncryptedPolicy(Context context) {
        final String pkg = context.getPackageName();

        byte[] blob = null;
        byte[] salt = null;
        byte[] keyBytes = null;
        byte[] plain = null;
        byte[] guardSeed = null;
        byte[] mixSeed = null;
        byte[] headerMask = null;
        byte[] manifestSha256 = null;
        try (InputStream in = context.getAssets().open(POLICY_ASSET)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream(1024);
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
            blob = out.toByteArray();
        } catch (Throwable ignored) {
            return null;
        }

        if (blob.length <= 28) {
            crashWithReason(/*O*/"Security policy tampered"/*O*/);
            return null;
        }

        try {
            try (ZipFile apkZip = new ZipFile(context.getPackageCodePath())) {
                manifestSha256 = sha256ZipEntryBytes(apkZip, /*O*/"AndroidManifest.xml"/*O*/);
                cachedManifestSha256 = Arrays.copyOf(manifestSha256, manifestSha256.length);
                cachedHasResourceVault = Boolean.valueOf(apkZip.getEntry(RESOURCE_VAULT_ASSET) != null);
            }
            guardSeed = guardKeySlot();
            mixSeed = mixKeySlot();
            byte[] pkgBytes = pkg.getBytes(StandardCharsets.UTF_8);
            MessageDigest md = MessageDigest.getInstance(/*O*/"SHA-256"/*O*/);
            md.update(mixSeed);
            md.update(/*O*/":GM:"/*O*/.getBytes(StandardCharsets.UTF_8));
            md.update(pkgBytes);
            md.update(manifestSha256, 0, 16);
            headerMask = md.digest();

            salt = new byte[16];
            byte[] iv = new byte[12];
            for (int i = 0; i < 16; i++) {
                salt[i] = (byte) (blob[i] ^ headerMask[i]);
            }
            for (int i = 0; i < 12; i++) {
                iv[i] = (byte) (blob[16 + i] ^ headerMask[16 + i]);
            }
            wipe(headerMask);

            md.reset();
            md.update(guardSeed);
            md.update(pkgBytes);
            md.update(mixSeed);
            md.update(salt);
            md.update(manifestSha256);
            md.update(/*O*/":DSPRO_GCFG_V7:"/*O*/.getBytes(StandardCharsets.UTF_8));
            keyBytes = md.digest();

            Cipher cipher = Cipher.getInstance(/*O*/"AES/GCM/NoPadding"/*O*/);
            cipher.init(
                Cipher.DECRYPT_MODE,
                new SecretKeySpec(keyBytes, "AES"),
                new GCMParameterSpec(128, iv)
            );
            plain = cipher.doFinal(blob, 28, blob.length - 28);
            polyStreamXor(plain, keyBytes, mixSeed, iv, 0x52);
            String text = new String(plain, StandardCharsets.UTF_8);
            String[] lines = text.split("\n", -1);
            if (lines.length < 3) {
                crashWithReason(/*O*/"Security policy tampered"/*O*/);
                return null;
            }
            int flags = Integer.parseInt(lines[0].trim());
            String coreClassHeader = lines[1].trim();
            configuredCoreLoaderClass = (!coreClassHeader.isEmpty() && !/*O*/"NONE"/*O*/.equals(coreClassHeader))
                ? coreClassHeader
                : null;
            int integrityCount = Integer.parseInt(lines[2].trim());
            List<String> integrityEntries = new ArrayList<>(Math.max(0, integrityCount));
            for (int i = 0; i < integrityCount && (3 + i) < lines.length; i++) {
                String row = lines[3 + i].trim();
                if (!row.isEmpty()) {
                    integrityEntries.add(row);
                }
            }
            int dexCountIdx = 3 + integrityCount;
            List<String> dexIntegrityEntries = Collections.emptyList();
            int extraStartIdx = dexCountIdx;
            if (dexCountIdx < lines.length && !lines[dexCountIdx].trim().isEmpty()) {
                int dexIntegrityCount = Integer.parseInt(lines[dexCountIdx].trim());
                List<String> parsedDex = new ArrayList<>(Math.max(0, dexIntegrityCount));
                for (int i = 0; i < dexIntegrityCount && (dexCountIdx + 1 + i) < lines.length; i++) {
                    String row = lines[dexCountIdx + 1 + i].trim();
                    if (!row.isEmpty()) {
                        parsedDex.add(row);
                    }
                }
                dexIntegrityEntries = Collections.unmodifiableList(parsedDex);
                extraStartIdx = dexCountIdx + 1 + Math.max(0, dexIntegrityCount);
            }
            String nativeDigestsSpec = "";
            for (int idx = extraStartIdx; idx < lines.length; idx++) {
                String row = lines[idx].trim();
                if (row.startsWith(/*O*/"NATIVE:"/*O*/)) {
                    nativeDigestsSpec = row.substring(7).trim();
                    break;
                }
            }
            return new GuardPolicy(
                flags,
                Collections.unmodifiableList(integrityEntries),
                dexIntegrityEntries,
                nativeDigestsSpec
            );
        } catch (SecurityException se) {
            throw se;
        } catch (Throwable t) {
            crashWithReason(/*O*/"Security policy tampered"/*O*/);
            return null;
        } finally {
            wipe(blob);
            wipe(salt);
            wipe(keyBytes);
            wipe(plain);
            wipe(guardSeed);
            wipe(mixSeed);
            wipe(headerMask);
            wipe(manifestSha256);
        }
    }

    private static void polyStreamXor(byte[] data, byte[] keyBytes, byte[] mixSeed, byte[] iv, int domain) throws Exception {
        if (data == null || data.length == 0) {
            return;
        }
        MessageDigest sha256 = MessageDigest.getInstance(/*O*/"SHA-256"/*O*/);
        sha256.update(keyBytes);
        sha256.update(mixSeed);
        sha256.update(iv);
        sha256.update((byte) (domain & 0xFF));
        byte[] seed = sha256.digest();

        long s0 = readBeLong(seed, 0);
        long s1 = readBeLong(seed, 8);
        long s2 = readBeLong(seed, 16);
        long s3 = readBeLong(seed, 24);
        wipe(seed);

        final long c1 = 0x9E3779B97F4A7C15L;
        final long c2 = 0xBF58476D1CE4E5B9L;
        final long c3 = 0x94D049BB133111EBL;

        int idx = 0;
        int len = data.length;
        while (idx < len) {
            s0 += c1;
            long z = s0;
            s1 = Long.rotateLeft(s1, 17) ^ s2;
            z ^= s1;
            s2 += s3;
            s3 = Long.rotateLeft(s3, 45) ^ z;
            z = (z ^ (z >>> 30)) * c2;
            z = (z ^ (z >>> 27)) * c3;
            z ^= (z >>> 31);

            int chunk = Math.min(8, len - idx);
            for (int b = 0; b < chunk; b++) {
                int k = (int) ((z >>> (b * 8)) & 0xFFL);
                data[idx + b] = (byte) (data[idx + b] ^ k);
            }
            idx += chunk;
        }
    }

    private static long readBeLong(byte[] bytes, int off) {
        long v = 0L;
        for (int i = 0; i < 8; i++) {
            v = (v << 8) | (bytes[off + i] & 0xFFL);
        }
        return v;
    }

    private static boolean verifyDexStructureQuick(Context context, List<String> expectedEntries) {
        if (context == null || expectedEntries == null || expectedEntries.isEmpty()) {
            return false;
        }
        try (ZipFile apkZip = new ZipFile(context.getPackageCodePath())) {
            Map<String, Integer> expectedSizes = new HashMap<>(expectedEntries.size());
            for (String row : expectedEntries) {
                String[] parts = row.split("\\|", 4);
                if (parts.length != 4) {
                    return false;
                }
                expectedSizes.put(parts[3].trim(), Integer.parseInt(parts[2].trim()));
            }
            int apkDexCount = 0;
            Enumeration<? extends ZipEntry> entries = apkZip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry e = entries.nextElement();
                String name = e.getName();
                if (isRootClassesDex(name)) {
                    apkDexCount++;
                    Integer expectedSize = expectedSizes.get(name);
                    if (expectedSize == null || e.getSize() != expectedSize.longValue()) {
                        return false;
                    }
                }
            }
            return apkDexCount == expectedSizes.size();
        } catch (Throwable t) {
            return false;
        }
    }

    private static boolean verifyDexIntegrity(Context context, List<String> expectedEntries) {
        if (context == null || expectedEntries == null || expectedEntries.isEmpty()) {
            return false;
        }
        try (ZipFile apkZip = new ZipFile(context.getPackageCodePath())) {
            Map<String, String> expectedByName = new HashMap<>(expectedEntries.size());
            for (String row : expectedEntries) {
                String[] parts = row.split("\\|", 4);
                if (parts.length != 4) {
                    return false;
                }
                expectedByName.put(parts[3].trim(), row);
            }

            // Ensure no extra/untracked classes*.dex was injected into the APK root
            int apkDexCount = 0;
            Enumeration<? extends ZipEntry> entries = apkZip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry e = entries.nextElement();
                String name = e.getName();
                if (isRootClassesDex(name)) {
                    apkDexCount++;
                    if (!expectedByName.containsKey(name)) {
                        return false;
                    }
                }
            }
            if (apkDexCount != expectedByName.size()) {
                return false;
            }

            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            for (Map.Entry<String, String> target : expectedByName.entrySet()) {
                String entryName = target.getKey();
                String[] parts = target.getValue().split("\\|", 4);
                String expectedSha256 = parts[0].trim().toLowerCase(Locale.US);
                long expectedAdler = Long.parseLong(parts[1].trim());
                int expectedSize = Integer.parseInt(parts[2].trim());

                ZipEntry entry = apkZip.getEntry(entryName);
                if (entry == null) {
                    return false;
                }
                byte[] dexBytes;
                try (InputStream in = apkZip.getInputStream(entry)) {
                    ByteArrayOutputStream out = new ByteArrayOutputStream(Math.max(1024, expectedSize));
                    byte[] buf = new byte[32768];
                    int n;
                    while ((n = in.read(buf)) != -1) {
                        out.write(buf, 0, n);
                    }
                    dexBytes = out.toByteArray();
                }

                if (dexBytes.length != expectedSize || dexBytes.length < 0x70) {
                    return false;
                }
                if (dexBytes[0] != 'd' || dexBytes[1] != 'e' || dexBytes[2] != 'x' || dexBytes[3] != '\n') {
                    return false;
                }
                ByteBuffer hdr = ByteBuffer.wrap(dexBytes, 0, 0x70).order(ByteOrder.LITTLE_ENDIAN);
                if (hdr.getInt(32) != dexBytes.length || hdr.getInt(36) != 0x70 || hdr.getInt(40) != 0x12345678) {
                    return false;
                }

                long headerAdler = hdr.getInt(8) & 0xFFFFFFFFL;
                Adler32 adler = new Adler32();
                adler.update(dexBytes, 12, dexBytes.length - 12);
                if (headerAdler != expectedAdler || adler.getValue() != headerAdler) {
                    return false;
                }

                sha1.reset();
                sha1.update(dexBytes, 32, dexBytes.length - 32);
                byte[] actualSha1 = sha1.digest();
                for (int i = 0; i < 20; i++) {
                    if (actualSha1[i] != dexBytes[12 + i]) {
                        return false;
                    }
                }

                sha256.reset();
                sha256.update(dexBytes);
                if (!expectedSha256.equals(toLowerHex(sha256.digest()))) {
                    return false;
                }
            }
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    private static boolean isRootClassesDex(String name) {
        if (name == null || !name.startsWith("classes") || !name.endsWith(".dex") || name.indexOf('/') >= 0) {
            return false;
        }
        String middle = name.substring("classes".length(), name.length() - ".dex".length());
        if (middle.isEmpty()) {
            return true;
        }
        for (int i = 0; i < middle.length(); i++) {
            char c = middle.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    private static boolean isLibSoEntry(String name) {
        return name != null && name.startsWith("lib/") && name.endsWith(".so");
    }

    private static void wipe(byte[] bytes) {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    private static final char[] HEX_CHARS = "0123456789abcdef".toCharArray();

    private static String toLowerHex(byte[] bytes) {
        char[] chars = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            chars[i * 2] = HEX_CHARS[v >>> 4];
            chars[i * 2 + 1] = HEX_CHARS[v & 0x0F];
        }
        return new String(chars);
    }

    private static boolean isMemoryDumpDetected(Context context, boolean deepScan) {
        if (isDebuggerAttached() || hasSuspiciousJavaThreadNames() || hasHookedInstrumentation()
            || hasHookedPackageManager() || hasVirtualContainerHints(context)) {
            return true;
        }
        if (!deepScan) {
            return false;
        }
        String pkg = (context != null) ? context.getPackageName() : null;
        if (hasHookedSystemMethods() || hasSuspiciousProcThreadNames() || hasSuspiciousOpenFds(pkg)) {
            return true;
        }
        boolean checkPkgInMaps = false;
        if (context != null && !isIsolatedProcess()) {
            String cmdline = readCmdline();
            if (!cmdline.isEmpty()) {
                if (pkg != null && !pkg.isEmpty() && !cmdline.startsWith(pkg)) {
                    checkPkgInMaps = true;
                }
            }
        }
        if (scanProcMaps(pkg, checkPkgInMaps)) {
            return true;
        }
        if (containsFridaListeningPort(/*O*/"/proc/net/tcp"/*O*/)
            || containsFridaListeningPort(/*O*/"/proc/net/tcp6"/*O*/)
            || containsInFile(/*O*/"/proc/net/unix"/*O*/, /*O*/"frida-agent"/*O*/, /*O*/"frida-server"/*O*/, /*O*/"re.frida"/*O*/, /*O*/"linjector"/*O*/, /*O*/"libhluda"/*O*/, /*O*/"libflorida"/*O*/, /*O*/"blackdex"/*O*/, /*O*/"lspatch"/*O*/)) {
            return true;
        }
        return false;
    }

    private static boolean hasHookedPackageManager() {
        try {
            Class<?> atCls = Class.forName(/*O*/"android.app.ActivityThread"/*O*/);
            Field sPmField = atCls.getDeclaredField(/*O*/"sPackageManager"/*O*/);
            sPmField.setAccessible(true);
            Object sPm = sPmField.get(null);
            if (sPm != null && java.lang.reflect.Proxy.isProxyClass(sPm.getClass())) {
                return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static boolean hasVirtualContainerHints(Context context) {
        if (context == null) {
            return false;
        }
        String lowerPkg = safeLower(context.getPackageName());
        String apkPath = safeLower(context.getPackageCodePath());
        boolean foreignDataDir = (apkPath.contains(/*O*/"/data/data/"/*O*/) || apkPath.contains(/*O*/"/data/user/"/*O*/))
            && (lowerPkg.isEmpty() || !apkPath.contains("/" + lowerPkg));
        if (foreignDataDir
            || apkPath.contains(/*O*/"/sdcard/"/*O*/)
            || apkPath.contains(/*O*/"/storage/emulated/"/*O*/)
            || apkPath.contains(/*O*/"/virtual/"/*O*/)
            || apkPath.contains(/*O*/"blackbox"/*O*/)
            || apkPath.contains(/*O*/"blackdex"/*O*/)
            || apkPath.contains(/*O*/"sandvxposed"/*O*/)
            || apkPath.contains(/*O*/"dualspace"/*O*/)
            || apkPath.contains(/*O*/"virtualapp"/*O*/)
            || apkPath.contains(/*O*/"cloneapp"/*O*/)) {
            return true;
        }
        try {
            String filesDir = safeLower(context.getFilesDir().getAbsolutePath());
            if (filesDir.contains(/*O*/"/virtual/"/*O*/)
                || filesDir.contains(/*O*/"blackbox"/*O*/)
                || filesDir.contains(/*O*/"blackdex"/*O*/)
                || filesDir.contains(/*O*/"sandvxposed"/*O*/)
                || filesDir.contains(/*O*/"dualspace"/*O*/)
                || filesDir.contains(/*O*/"virtualapp"/*O*/)
                || filesDir.contains(/*O*/"com.lbe.parallel"/*O*/)
                || filesDir.contains(/*O*/"parallel.space"/*O*/)
                || filesDir.contains(/*O*/"parallel_intl"/*O*/)
                || filesDir.contains(/*O*/"cloneapp"/*O*/)) {
                return true;
            }
        } catch (Throwable ignored) {
        }
        if (!isIsolatedProcess()) {
            String cmdline = readCmdline();
            if (!cmdline.isEmpty()) {
                String lowerCmd = cmdline.toLowerCase(Locale.US);
                if (lowerCmd.contains(/*O*/"blackdex"/*O*/)
                    || lowerCmd.contains(/*O*/"blackbox"/*O*/)
                    || lowerCmd.contains(/*O*/"virtualapp"/*O*/)
                    || lowerCmd.contains(/*O*/"io.va."/*O*/)
                    || lowerCmd.contains(/*O*/"com.lody"/*O*/)
                    || lowerCmd.contains(/*O*/"sandvxposed"/*O*/)
                    || lowerCmd.contains(/*O*/"dualspace"/*O*/)
                    || lowerCmd.contains(/*O*/"com.lbe.parallel"/*O*/)
                    || lowerCmd.contains(/*O*/"parallel.space"/*O*/)
                    || lowerCmd.contains(/*O*/"cloneapp"/*O*/)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean hasSuspiciousJavaThreadNames() {
        try {
            ThreadGroup root = Thread.currentThread().getThreadGroup();
            while (root != null && root.getParent() != null) {
                root = root.getParent();
            }
            if (root != null) {
                int count = root.activeCount();
                Thread[] list = new Thread[count + 16];
                int n = root.enumerate(list, true);
                boolean seenGdb = false;
                boolean seenGmain = false;
                for (int i = 0; i < n; i++) {
                    Thread th = list[i];
                    if (th == null) continue;
                    String lower = safeLower(th.getName());
                    if (lower.contains(/*O*/"gum-js-loop"/*O*/)
                        || lower.contains(/*O*/"pool-frida"/*O*/)
                        || lower.contains(/*O*/"frida-thread"/*O*/)
                        || lower.contains(/*O*/"linjector"/*O*/)
                        || lower.contains(/*O*/"blackdex"/*O*/)
                        || lower.contains(/*O*/"fupk3"/*O*/)
                        || lower.contains(/*O*/"dumpdex"/*O*/)
                        || lower.contains(/*O*/"drizzledumper"/*O*/)) {
                        return true;
                    }
                    if (/*O*/"gdbus"/*O*/.equals(lower)) seenGdb = true;
                    if (/*O*/"gmain"/*O*/.equals(lower) || /*O*/"pool-spawner"/*O*/.equals(lower)) seenGmain = true;
                }
                if (seenGdb && seenGmain) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static String readCmdline() {
        try (InputStream in = new FileInputStream(/*O*/"/proc/self/cmdline"/*O*/)) {
            byte[] buf = new byte[256];
            int n = in.read(buf);
            if (n <= 0) return "";
            int end = 0;
            while (end < n && buf[end] != 0) end++;
            return new String(buf, 0, end, StandardCharsets.UTF_8).trim();
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static boolean hasHookedInstrumentation() {
        try {
            Class<?> atCls = Class.forName(/*O*/"android.app.ActivityThread"/*O*/);
            Method curAt = atCls.getDeclaredMethod(/*O*/"currentActivityThread"/*O*/);
            Object at = curAt.invoke(null);
            if (at != null) {
                Field f = atCls.getDeclaredField("mInstrumentation");
                f.setAccessible(true);
                Object inst = f.get(at);
                if (inst != null) {
                    String cls = safeLower(inst.getClass().getName());
                    if (cls.contains(/*O*/"blackbox"/*O*/)
                        || cls.contains(/*O*/"blackdex"/*O*/)
                        || cls.contains(/*O*/"virtual"/*O*/)
                        || cls.contains(/*O*/"lody"/*O*/)
                        || cls.contains(/*O*/"sandhook"/*O*/)
                        || cls.contains(/*O*/"xposed"/*O*/)
                        || cls.contains(/*O*/"lsposed"/*O*/)
                        || cls.contains(/*O*/"lspatch"/*O*/)
                        || cls.contains(/*O*/"dualspace"/*O*/)
                        || cls.contains(/*O*/"clone"/*O*/)) {
                        return true;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static boolean scanProcMaps(String packageName, boolean requirePkgApk) {
        String lowerPkg = (requirePkgApk && packageName != null) ? packageName.toLowerCase(Locale.US) : null;
        boolean foundPkgApk = !requirePkgApk;
        try (BufferedReader reader = new BufferedReader(new FileReader(/*O*/"/proc/self/maps"/*O*/), 16384)) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.indexOf('/') < 0 && line.indexOf('[') < 0 && line.indexOf(':') < 0) {
                    continue;
                }
                if (!foundPkgApk && lowerPkg != null && containsIgnoreCase(line, lowerPkg) && containsIgnoreCase(line, ".apk")) {
                    foundPkgApk = true;
                }
                if (containsIgnoreCase(line, /*O*/"blackdex"/*O*/)
                    || containsIgnoreCase(line, /*O*/"blackbox"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libnmmvm"/*O*/)
                    || containsIgnoreCase(line, /*O*/"dumpdex"/*O*/)
                    || containsIgnoreCase(line, /*O*/"fupk3"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libfart"/*O*/)
                    || containsIgnoreCase(line, /*O*/"fart_art"/*O*/)
                    || containsIgnoreCase(line, /*O*/"youpk"/*O*/)
                    || containsIgnoreCase(line, /*O*/"dexdump"/*O*/)
                    || containsIgnoreCase(line, /*O*/"drizzledumper"/*O*/)
                    || containsIgnoreCase(line, /*O*/"dexextractor"/*O*/)
                    || containsIgnoreCase(line, /*O*/"frida-agent"/*O*/)
                    || containsIgnoreCase(line, /*O*/"frida-gadget"/*O*/)
                    || containsIgnoreCase(line, /*O*/"frida-server"/*O*/)
                    || containsIgnoreCase(line, /*O*/"frida-helper"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libgadget"/*O*/)
                    || containsIgnoreCase(line, /*O*/".gadget.so"/*O*/)
                    || containsIgnoreCase(line, /*O*/"re.frida"/*O*/)
                    || containsIgnoreCase(line, /*O*/"memfd:frida"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libfrida"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libhluda"/*O*/)
                    || containsIgnoreCase(line, /*O*/"hluda-"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libflorida"/*O*/)
                    || containsIgnoreCase(line, /*O*/"florida-"/*O*/)
                    || containsIgnoreCase(line, /*O*/"linjector"/*O*/)
                    || containsIgnoreCase(line, /*O*/"lspatch"/*O*/)
                    || containsIgnoreCase(line, /*O*/"liblspatch"/*O*/)
                    || containsIgnoreCase(line, /*O*/"memfd:lspatch"/*O*/)
                    || containsIgnoreCase(line, /*O*/"sigbypass"/*O*/)
                    || containsIgnoreCase(line, /*O*/"bin.mt.plus"/*O*/)
                    || containsIgnoreCase(line, /*O*/"cc.binmt"/*O*/)
                    || containsIgnoreCase(line, /*O*/"npmanager"/*O*/)
                    || containsIgnoreCase(line, /*O*/"np_hook"/*O*/)
                    || containsIgnoreCase(line, /*O*/"sandhook"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libyahfa"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libpine"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libepic"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libwhale"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libdobby"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libsubstrate"/*O*/)
                    || containsIgnoreCase(line, /*O*/"zygisk"/*O*/)
                    || containsIgnoreCase(line, /*O*/"memfd:zygisk"/*O*/)
                    || containsIgnoreCase(line, /*O*/"shamiko"/*O*/)
                    || containsIgnoreCase(line, /*O*/"memfd:shamiko"/*O*/)
                    || containsIgnoreCase(line, /*O*/"lspd"/*O*/)
                    || containsIgnoreCase(line, /*O*/"lsposed"/*O*/)
                    || containsIgnoreCase(line, /*O*/"edxposed"/*O*/)
                    || containsIgnoreCase(line, /*O*/"xposedbridge"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libxposed"/*O*/)
                    || containsIgnoreCase(line, /*O*/"liblsplant"/*O*/)
                    || containsIgnoreCase(line, /*O*/"lsplant"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libshadowhook"/*O*/)
                    || containsIgnoreCase(line, /*O*/"shadowhook"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libbytehook"/*O*/)
                    || containsIgnoreCase(line, /*O*/"bytehook"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libxhook"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libandfix"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libartfix"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libriru"/*O*/)
                    || (containsIgnoreCase(line, /*O*/"/data/local/tmp/"/*O*/)
                        && (containsIgnoreCase(line, ".so") || containsIgnoreCase(line, ".dex")))) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
            return false;
        }
        return requirePkgApk && !foundPkgApk;
    }

    private static boolean containsIgnoreCase(String text, String lowerNeedle) {
        if (text == null || lowerNeedle == null) {
            return false;
        }
        int needleLen = lowerNeedle.length();
        if (needleLen == 0) {
            return true;
        }
        int limit = text.length() - needleLen;
        if (limit < 0) {
            return false;
        }
        char firstLower = lowerNeedle.charAt(0);
        char firstUpper = (firstLower >= 'a' && firstLower <= 'z') ? (char) (firstLower - 32) : firstLower;
        for (int i = 0; i <= limit; i++) {
            char c = text.charAt(i);
            if (c != firstLower && c != firstUpper) {
                continue;
            }
            if (text.regionMatches(true, i, lowerNeedle, 0, needleLen)) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasHookedSystemMethods() {
        try {
            Method doFinalMethod = Cipher.class.getDeclaredMethod("doFinal", byte[].class);
            if (Modifier.isNative(doFinalMethod.getModifiers())) {
                return true;
            }
            Method initMethod = Cipher.class.getDeclaredMethod("init", int.class, Key.class, AlgorithmParameterSpec.class);
            if (Modifier.isNative(initMethod.getModifiers())) {
                return true;
            }
            Method digestMethod = MessageDigest.class.getDeclaredMethod("digest", byte[].class);
            if (Modifier.isNative(digestMethod.getModifiers())) {
                return true;
            }
            Method loadClassMethod = ClassLoader.class.getDeclaredMethod("loadClass", String.class);
            if (Modifier.isNative(loadClassMethod.getModifiers())) {
                return true;
            }
            Method findClassMethod = BaseDexClassLoader.class.getDeclaredMethod("findClass", String.class);
            if (Modifier.isNative(findClassMethod.getModifiers())) {
                return true;
            }
            Method inflateMethod = Inflater.class.getDeclaredMethod("inflate", byte[].class);
            if (Modifier.isNative(inflateMethod.getModifiers())) {
                return true;
            }
            if (Build.VERSION.SDK_INT >= 26 && Api26.hasHookedInMemoryDexClassLoader()) {
                return true;
            }
            try {
                Method openDex = DexFile.class.getDeclaredMethod("openDexFile", String.class, String.class, int.class);
                if (Modifier.isNative(openDex.getModifiers())) {
                    return true;
                }
            } catch (Throwable ignored) {
            }
            if (hasNativeHookedNamedMethod(System.class, /*O*/"loadLibrary"/*O*/)
                || hasNativeHookedNamedMethod(Runtime.class, /*O*/"loadLibrary0"/*O*/)) {
                return true;
            }
            try {
                Class<?> dplCls = Class.forName(/*O*/"dalvik.system.DexPathList"/*O*/);
                if (hasNativeHookedNamedMethod(dplCls, /*O*/"makeInMemoryDexElements"/*O*/)
                    || hasNativeHookedNamedMethod(dplCls, /*O*/"makeDexElements"/*O*/)) {
                    return true;
                }
            } catch (Throwable ignored) {
            }
            if (hasSuspiciousPreloadEnv() || hasSuspiciousClassLoaderChain()) {
                return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static boolean hasNativeHookedNamedMethod(Class<?> cls, String name) {
        try {
            for (Method m : cls.getDeclaredMethods()) {
                if (name.equals(m.getName()) && Modifier.isNative(m.getModifiers())) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static boolean hasSuspiciousPreloadEnv() {
        String ldPreload = safeLower(System.getenv(/*O*/"LD_PRELOAD"/*O*/));
        String clsPath = safeLower(System.getenv(/*O*/"CLASSPATH"/*O*/));
        String combined = ldPreload + " " + clsPath;
        return combined.contains(/*O*/"frida"/*O*/)
            || combined.contains(/*O*/"gadget"/*O*/)
            || combined.contains(/*O*/"xposed"/*O*/)
            || combined.contains(/*O*/"lsposed"/*O*/)
            || combined.contains(/*O*/"lspatch"/*O*/)
            || combined.contains(/*O*/"edhooker"/*O*/)
            || combined.contains(/*O*/"substrate"/*O*/);
    }

    private static boolean hasSuspiciousClassLoaderChain() {
        ClassLoader cl = DsProGuardProvider.class.getClassLoader();
        int depth = 0;
        while (cl != null && depth < 12) {
            String name = safeLower(cl.getClass().getName());
            if (name.contains(/*O*/"xposed"/*O*/)
                || name.contains(/*O*/"lsposed"/*O*/)
                || name.contains(/*O*/"lspatch"/*O*/)
                || name.contains(/*O*/"blackbox"/*O*/)
                || name.contains(/*O*/"blackdex"/*O*/)
                || name.contains(/*O*/"sandhook"/*O*/)
                || name.contains(/*O*/"frida"/*O*/)) {
                return true;
            }
            cl = cl.getParent();
            depth++;
        }
        return false;
    }

    private static boolean hasSuspiciousOpenFds(String packageName) {
        String lowerPkg = packageName != null ? packageName.toLowerCase(Locale.US) : "";
        try {
            File fdDir = new File(/*O*/"/proc/self/fd"/*O*/);
            File[] fds = fdDir.listFiles();
            if (fds == null) {
                return false;
            }
            for (File fd : fds) {
                String rawPath;
                try {
                    rawPath = Os.readlink(fd.getAbsolutePath());
                } catch (Throwable ignored) {
                    continue;
                }
                if (rawPath == null || rawPath.isEmpty()) {
                    continue;
                }
                if (rawPath.startsWith("socket:[")
                    || rawPath.startsWith("pipe:[")
                    || rawPath.startsWith("anon_inode:")
                    || rawPath.startsWith("/dev/")) {
                    continue;
                }
                String path = safeLower(rawPath);
                if (path.contains(/*O*/"frida-agent"/*O*/)
                    || path.contains(/*O*/"frida-gadget"/*O*/)
                    || path.contains(/*O*/"frida-server"/*O*/)
                    || path.contains(/*O*/"libgadget"/*O*/)
                    || path.contains(/*O*/"re.frida"/*O*/)
                    || path.contains(/*O*/"memfd:frida"/*O*/)
                    || path.contains(/*O*/"libhluda"/*O*/)
                    || path.contains(/*O*/"hluda-"/*O*/)
                    || path.contains(/*O*/"libflorida"/*O*/)
                    || path.contains(/*O*/"florida-"/*O*/)
                    || path.contains(/*O*/"lspatch"/*O*/)
                    || path.contains(/*O*/"blackdex"/*O*/)
                    || path.contains(/*O*/"blackbox"/*O*/)
                    || path.contains(/*O*/"dumpdex"/*O*/)
                    || path.contains(/*O*/"fupk"/*O*/)
                    || path.contains(/*O*/"libfart"/*O*/)
                    || path.contains(/*O*/"youpk"/*O*/)
                    || path.contains(/*O*/"drizzledumper"/*O*/)) {
                    return true;
                }
                if (path.endsWith(".dex")
                    && (path.contains(/*O*/"/sdcard/"/*O*/)
                        || path.contains(/*O*/"/storage/emulated/"/*O*/)
                        || path.contains(/*O*/"/data/local/tmp/"/*O*/)
                        || path.contains(/*O*/"/dump"/*O*/)
                        || ((path.contains(/*O*/"/data/data/"/*O*/) || path.contains(/*O*/"/data/user/"/*O*/))
                            && !lowerPkg.isEmpty()
                            && !path.contains(lowerPkg)
                            && !path.contains(/*O*/"com.google.android.gms"/*O*/)
                            && !path.contains(/*O*/"com.android.vending"/*O*/)
                            && !path.contains(/*O*/"com.google.android.webview"/*O*/)
                            && !path.contains(/*O*/"com.android.webview"/*O*/)
                            && !path.contains(/*O*/"com.android.chrome"/*O*/)))) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static boolean hasSuspiciousProcThreadNames() {
        try {
            File taskDir = new File(/*O*/"/proc/self/task"/*O*/);
            File[] tasks = taskDir.listFiles();
            if (tasks == null) {
                return false;
            }
            boolean seenGdb = false;
            boolean seenGmain = false;
            for (File task : tasks) {
                File commFile = new File(task, "comm");
                if (!commFile.isFile()) continue;
                try (BufferedReader br = new BufferedReader(new FileReader(commFile))) {
                    String line = br.readLine();
                    if (line != null) {
                        String lower = line.trim().toLowerCase(Locale.US);
                        if (lower.contains(/*O*/"gum-js-loop"/*O*/)
                            || lower.contains(/*O*/"pool-frida"/*O*/)
                            || lower.contains(/*O*/"frida-thread"/*O*/)
                            || lower.contains(/*O*/"linjector"/*O*/)
                            || lower.contains(/*O*/"blackdex"/*O*/)
                            || lower.contains(/*O*/"fupk3"/*O*/)
                            || lower.contains(/*O*/"dumpdex"/*O*/)
                            || lower.contains(/*O*/"drizzledumper"/*O*/)) {
                            return true;
                        }
                        if (/*O*/"gdbus"/*O*/.equals(lower)) seenGdb = true;
                        if (/*O*/"gmain"/*O*/.equals(lower) || /*O*/"pool-spawner"/*O*/.equals(lower)) seenGmain = true;
                    }
                } catch (Throwable ignored) {
                }
            }
            if (seenGdb && seenGmain) {
                return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static boolean isDeviceRooted() {
        String tags = Build.TAGS;
        if (tags != null && tags.contains("test-keys")) {
            return true;
        }
        String[] paths = {
            /*O*/"/system/app/Superuser.apk"/*O*/,
            /*O*/"/sbin/su"/*O*/,
            /*O*/"/system/bin/su"/*O*/,
            /*O*/"/system/xbin/su"/*O*/,
            /*O*/"/data/local/xbin/su"/*O*/,
            /*O*/"/data/local/bin/su"/*O*/,
            /*O*/"/system/sd/xbin/su"/*O*/,
            /*O*/"/system/bin/failsafe/su"/*O*/,
            /*O*/"/data/local/su"/*O*/,
            /*O*/"/su/bin/su"/*O*/,
            /*O*/"/vendor/bin/su"/*O*/,
            /*O*/"/magisk/.core/bin/su"/*O*/
        };
        for (String path : paths) {
            if (new File(path).exists()) {
                return true;
            }
        }
        String pathEnv = System.getenv("PATH");
        if (pathEnv != null) {
            for (String dir : pathEnv.split(":")) {
                if (new File(dir, "su").exists() || new File(dir, /*O*/"magisk"/*O*/).exists()) {
                    return true;
                }
            }
        }
        return containsInFile(/*O*/"/proc/mounts"/*O*/, /*O*/"magisk"/*O*/, /*O*/"kernelsu"/*O*/, /*O*/"apatch"/*O*/, /*O*/"zygisk"/*O*/)
            || containsInFile(/*O*/"/proc/self/mountinfo"/*O*/, /*O*/"magisk"/*O*/, /*O*/"kernelsu"/*O*/, /*O*/"apatch"/*O*/, /*O*/"zygisk"/*O*/);
    }

    private static boolean isDebuggerAttachedFast() {
        return Debug.isDebuggerConnected() || Debug.waitingForDebugger();
    }

    private static boolean readStatusTracerNonZero(File statusFile) {
        try (BufferedReader reader = new BufferedReader(new FileReader(statusFile))) {
            String line;
            String prefix = /*O*/"TracerPid:"/*O*/;
            while ((line = reader.readLine()) != null) {
                if (line.startsWith(prefix)) {
                    String val = line.substring(prefix.length()).trim();
                    return !"0".equals(val) && !val.isEmpty();
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static boolean isDebuggerAttached() {
        if (isDebuggerAttachedFast()) {
            return true;
        }
        if (readStatusTracerNonZero(new File(/*O*/"/proc/self/status"/*O*/))) {
            return true;
        }
        try {
            File taskDir = new File(/*O*/"/proc/self/task"/*O*/);
            File[] tasks = taskDir.listFiles();
            if (tasks != null) {
                for (File t : tasks) {
                    File st = new File(t, /*O*/"status"/*O*/);
                    if (st.isFile() && readStatusTracerNonZero(st)) {
                        return true;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        try (BufferedReader reader = new BufferedReader(new FileReader(/*O*/"/proc/self/wchan"/*O*/))) {
            String wchan = reader.readLine();
            if (wchan != null && wchan.toLowerCase(Locale.US).contains(/*O*/"ptrace_stop"/*O*/)) {
                return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static String checkDeviceCertificateFailure(Context context, boolean includeAttestation) {
        if (context == null || isIsolatedProcess()) {
            return null;
        }
        try {
            PackageManager pm = context.getPackageManager();
            if (pm != null) {
                String playErr = checkCertifiedSystemPackage(pm, /*O*/"com.android.vending"/*O*/, /*O*/"Google Play Store"/*O*/);
                if (playErr != null) {
                    return playErr;
                }
                String gmsErr = checkCertifiedSystemPackage(pm, /*O*/"com.google.android.gms"/*O*/, /*O*/"Google Play Services"/*O*/);
                if (gmsErr != null) {
                    return gmsErr;
                }
            }
        } catch (Throwable ignored) {
        }

        String tags = Build.TAGS;
        if (tags != null && tags.contains(/*O*/"test-keys"/*O*/)) {
            return /*O*/"Device certificate missing: unsigned test-keys ROM"/*O*/;
        }

        String bootState = readSystemProperty(/*O*/"ro.boot.verifiedbootstate"/*O*/).toLowerCase(Locale.US);
        if (/*O*/"orange"/*O*/.equals(bootState) || /*O*/"yellow"/*O*/.equals(bootState) || /*O*/"red"/*O*/.equals(bootState)) {
            return /*O*/"Device certificate failed: Verified Boot unlocked"/*O*/;
        }
        String flashLocked = readSystemProperty(/*O*/"ro.boot.flash.locked"/*O*/);
        if ("0".equals(flashLocked)) {
            return /*O*/"Device certificate failed: Bootloader unlocked"/*O*/;
        }
        String vbmetaState = readSystemProperty(/*O*/"ro.boot.vbmeta.device_state"/*O*/).toLowerCase(Locale.US);
        if (/*O*/"unlocked"/*O*/.equals(vbmetaState)) {
            return /*O*/"Device certificate failed: vbmeta device unlocked"/*O*/;
        }

        if (includeAttestation) {
            String attestErr = checkHardwareRootOfTrust();
            if (attestErr != null) {
                return attestErr;
            }
        }
        return null;
    }

    private static String checkCertifiedSystemPackage(PackageManager pm, String pkg, String label) {
        ApplicationInfo info;
        try {
            int flags = (Build.VERSION.SDK_INT >= 24) ? Api24.matchDisabledComponentsFlag() : 0;
            info = pm.getApplicationInfo(pkg, flags);
        } catch (PackageManager.NameNotFoundException nnf) {
            return /*O*/"Device certificate missing: "/*O*/ + label + /*O*/" not installed"/*O*/;
        } catch (Throwable ignored) {
            return null;
        }
        if (info == null) {
            return /*O*/"Device certificate missing: "/*O*/ + label + /*O*/" unavailable"/*O*/;
        }
        try {
            int state = pm.getApplicationEnabledSetting(pkg);
            if (!info.enabled
                || state == PackageManager.COMPONENT_ENABLED_STATE_DISABLED
                || state == PackageManager.COMPONENT_ENABLED_STATE_DISABLED_USER
                || (Build.VERSION.SDK_INT >= 21 && state == 4)) {
                return /*O*/"Device certificate invalid: "/*O*/ + label + /*O*/" is disabled"/*O*/;
            }
        } catch (Throwable ignored) {
        }
        int sysMask = ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP;
        if ((info.flags & sysMask) == 0) {
            return /*O*/"Device certificate unverified: unofficial "/*O*/ + label;
        }
        return null;
    }

    private static String readSystemProperty(String key) {
        try {
            Class<?> sp = Class.forName(/*O*/"android.os.SystemProperties"/*O*/);
            Method get = sp.getMethod("get", String.class, String.class);
            Object val = get.invoke(null, key, "");
            return val != null ? val.toString().trim() : "";
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static String checkHardwareRootOfTrust() {
        if (Build.VERSION.SDK_INT < 23) {
            return null;
        }
        return Api23.checkHardwareRootOfTrust();
    }

    private static String parseAttestationRootOfTrust(byte[] derExt) {
        try {
            int[] pos = new int[] { 0 };
            if ((derExt[0] & 0xFF) == 0x04) {
                readDerLength(derExt, pos);
            }
            if (pos[0] >= derExt.length || (derExt[pos[0]] & 0xFF) != 0x30) {
                return null;
            }
            int seqLen = readDerLength(derExt, pos);
            int seqEnd = Math.min(derExt.length, pos[0] + seqLen);

            // KeyDescription fields:
            // [0] attestationVersion, [1] attestationSecurityLevel, [2] keymasterVersion,
            // [3] keymasterSecurityLevel, [4] attestationChallenge, [5] uniqueId,
            // [6] softwareEnforced, [7] teeEnforced
            long attestationSecLevel = -1;
            int teeStart = -1;
            int teeEnd = -1;
            for (int field = 0; field < 8 && pos[0] < seqEnd; field++) {
                int tag = derExt[pos[0]] & 0xFF;
                int fLen = readDerLength(derExt, pos);
                int fStart = pos[0];
                int fEnd = Math.min(seqEnd, fStart + fLen);
                if (field == 1 && (tag == 0x0A || tag == 0x02) && fLen > 0 && fLen <= 4) {
                    long val = 0;
                    for (int k = fStart; k < fEnd; k++) {
                        val = (val << 8) | (derExt[k] & 0xFF);
                    }
                    attestationSecLevel = val;
                } else if (field == 7 && tag == 0x30) {
                    teeStart = fStart;
                    teeEnd = fEnd;
                }
                pos[0] = fEnd;
            }

            // Skip if not TEE/StrongBox hardware attested
            if (attestationSecLevel < 1 || teeStart < 0) {
                return null;
            }

            pos[0] = teeStart;
            while (pos[0] < teeEnd) {
                int tagStart = pos[0];
                int ctxTagNum = readDerTagNumber(derExt, pos);
                int tagLen = readDerLengthSilent(derExt, pos);
                int valStart = pos[0];
                int valEnd = Math.min(teeEnd, valStart + tagLen);
                if (ctxTagNum == 704 && valStart < valEnd && (derExt[valStart] & 0xFF) == 0x30) {
                    int[] rPos = new int[] { valStart };
                    int rotLen = readDerLength(derExt, rPos);
                    int rotEnd = Math.min(valEnd, rPos[0] + rotLen);
                    Boolean deviceLocked = null;
                    Integer verifiedBootState = null;
                    for (int rField = 0; rField < 3 && rPos[0] < rotEnd; rField++) {
                        int rTag = derExt[rPos[0]] & 0xFF;
                        int rLen = readDerLength(derExt, rPos);
                        int rfStart = rPos[0];
                        int rfEnd = Math.min(rotEnd, rfStart + rLen);
                        if (rField == 1 && rTag == 0x01 && rLen >= 1) {
                            deviceLocked = (derExt[rfStart] != 0);
                        } else if (rField == 2 && (rTag == 0x0A || rTag == 0x02) && rLen >= 1 && rLen <= 4) {
                            int v = 0;
                            for (int k = rfStart; k < rfEnd; k++) {
                                v = (v << 8) | (derExt[k] & 0xFF);
                            }
                            verifiedBootState = v;
                        }
                        rPos[0] = rfEnd;
                    }
                    if (Boolean.FALSE.equals(deviceLocked) || (verifiedBootState != null && verifiedBootState > 1)) {
                        return /*O*/"Device certificate failed: hardware attestation unverified"/*O*/;
                    }
                    return null;
                }
                if (valEnd <= tagStart) {
                    break;
                }
                pos[0] = valEnd;
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static int readDerTagNumber(byte[] data, int[] pos) {
        int b = data[pos[0]++] & 0xFF;
        int tagNum = b & 0x1F;
        if (tagNum == 0x1F) {
            tagNum = 0;
            while (pos[0] < data.length) {
                int next = data[pos[0]++] & 0xFF;
                tagNum = (tagNum << 7) | (next & 0x7F);
                if ((next & 0x80) == 0) {
                    break;
                }
            }
        }
        return tagNum;
    }

    private static int readDerLengthSilent(byte[] data, int[] pos) {
        if (pos[0] >= data.length) {
            return 0;
        }
        int b = data[pos[0]++] & 0xFF;
        if ((b & 0x80) == 0) {
            return b;
        }
        int numBytes = b & 0x7F;
        int len = 0;
        for (int i = 0; i < numBytes && pos[0] < data.length; i++) {
            len = (len << 8) | (data[pos[0]++] & 0xFF);
        }
        return len;
    }

    private static int readDerLength(byte[] data, int[] pos) {
        pos[0]++;
        return readDerLengthSilent(data, pos);
    }

    private static boolean verifyCriticalApkIntegrity(
        Context context,
        List<String> entries,
        boolean coreAlreadyAuthenticated
    ) {
        if (entries == null || entries.isEmpty()) {
            return false;
        }
        try (ZipFile apkZip = new ZipFile(context.getPackageCodePath())) {
            int expectedDexCount = 0;
            int expectedSoCount = 0;
            int verified = 0;
            for (String row : entries) {
                int sep = row.indexOf('|');
                if (sep <= 0) {
                    return false;
                }
                String expectedHex = row.substring(0, sep).trim().toLowerCase(Locale.US);
                String entryName = row.substring(sep + 1).trim();
                if (isRootClassesDex(entryName)) {
                    expectedDexCount++;
                } else if (isLibSoEntry(entryName)) {
                    expectedSoCount++;
                }
                ZipEntry entry = apkZip.getEntry(entryName);
                if (entry == null) {
                    return false;
                }
                boolean skipAlreadyAuthenticatedBin =
                    (coreAlreadyAuthenticated && "assets/dspro_core.bin".equals(entryName))
                        || (resourcesMounted && RESOURCE_VAULT_ASSET.equals(entryName));
                boolean isCriticalFast = !skipAlreadyAuthenticatedBin
                    && ("AndroidManifest.xml".equals(entryName)
                        || "classes.dex".equals(entryName)
                        || "classes2.dex".equals(entryName)
                        || entryName.startsWith("assets/dspro_"));
                if (isCriticalFast) {
                    String actualHex = sha256Entry(apkZip, entry);
                    if (!expectedHex.equals(actualHex)) {
                        return false;
                    }
                }
                verified++;
            }
            if (verified > 0) {
                int apkDexCount = 0;
                int apkSoCount = 0;
                Enumeration<? extends ZipEntry> zipEntries = apkZip.entries();
                while (zipEntries.hasMoreElements()) {
                    String zName = zipEntries.nextElement().getName();
                    if (isRootClassesDex(zName)) {
                        apkDexCount++;
                    } else if (isLibSoEntry(zName)) {
                        apkSoCount++;
                    }
                }
                if ((expectedDexCount > 0 && apkDexCount != expectedDexCount) || apkSoCount != expectedSoCount) {
                    return false;
                }
            }
            return verified > 0;
        } catch (Throwable t) {
            return false;
        }
    }

    private static boolean verifyApkIntegrity(Context context, List<String> entries) {
        if (entries == null || entries.isEmpty()) {
            return false;
        }
        try (ZipFile apkZip = new ZipFile(context.getPackageCodePath())) {
            int expectedDexCount = 0;
            int expectedSoCount = 0;
            int verified = 0;
            for (String row : entries) {
                int sep = row.indexOf('|');
                if (sep <= 0) {
                    return false;
                }
                String expectedHex = row.substring(0, sep).trim().toLowerCase(Locale.US);
                String entryName = row.substring(sep + 1).trim();
                if (isRootClassesDex(entryName)) {
                    expectedDexCount++;
                } else if (isLibSoEntry(entryName)) {
                    expectedSoCount++;
                }
                ZipEntry entry = apkZip.getEntry(entryName);
                if (entry == null) {
                    return false;
                }
                String actualHex = sha256Entry(apkZip, entry);
                if (!expectedHex.equals(actualHex)) {
                    return false;
                }
                verified++;
            }
            if (verified > 0) {
                int apkDexCount = 0;
                int apkSoCount = 0;
                Enumeration<? extends ZipEntry> zipEntries = apkZip.entries();
                while (zipEntries.hasMoreElements()) {
                    String zName = zipEntries.nextElement().getName();
                    if (isRootClassesDex(zName)) {
                        apkDexCount++;
                    } else if (isLibSoEntry(zName)) {
                        apkSoCount++;
                    }
                }
                if ((expectedDexCount > 0 && apkDexCount != expectedDexCount) || apkSoCount != expectedSoCount) {
                    return false;
                }
            }
            return verified > 0;
        } catch (Throwable t) {
            return false;
        }
    }

    private static boolean verifyNativeLibrariesIntact(Context context, String digestsSpec) {
        if (digestsSpec == null || digestsSpec.trim().isEmpty()) {
            return false;
        }
        try (ZipFile apkZip = new ZipFile(context.getPackageCodePath())) {
            String[] pairs = digestsSpec.split(",");
            int verified = 0;
            for (String pair : pairs) {
                String trimmed = pair.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }
                int eq = trimmed.indexOf('=');
                if (eq <= 0 || eq >= trimmed.length() - 1) {
                    return false;
                }
                String abi = trimmed.substring(0, eq).trim();
                String expectedHex = trimmed.substring(eq + 1).trim();
                ZipEntry entry = apkZip.getEntry("lib/" + abi + "/libdspro_native.so");
                if (entry == null) {
                    return false;
                }
                String actualHex = sha256Entry(apkZip, entry);
                if (!expectedHex.equalsIgnoreCase(actualHex)) {
                    return false;
                }
                verified++;
            }
            return verified > 0;
        } catch (Throwable t) {
            return false;
        }
    }

    private static byte[] sha256ZipEntryBytes(ZipFile zip, String entryName) throws Exception {
        ZipEntry e = zip.getEntry(entryName);
        if (e == null) {
            throw new SecurityException(/*O*/"Security archive tampered"/*O*/);
        }
        MessageDigest md = MessageDigest.getInstance(/*O*/"SHA-256"/*O*/);
        try (InputStream in = zip.getInputStream(e)) {
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) != -1) {
                md.update(buf, 0, n);
            }
        }
        return md.digest();
    }

    private static String sha256Entry(ZipFile zip, ZipEntry entry) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (InputStream in = zip.getInputStream(entry)) {
            byte[] buf = new byte[32 * 1024];
            int n;
            while ((n = in.read(buf)) != -1) {
                md.update(buf, 0, n);
            }
        }
        return toLowerHex(md.digest());
    }

    private static boolean containsFridaListeningPort(String tcpPath) {
        try (BufferedReader reader = new BufferedReader(new FileReader(tcpPath))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if ((containsIgnoreCase(line, ":69a2 ") || containsIgnoreCase(line, ":69a3 "))
                    && containsIgnoreCase(line, " 0a ")) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static boolean containsInFile(String filePath, String... needles) {
        try (BufferedReader reader = new BufferedReader(new FileReader(filePath))) {
            String line;
            while ((line = reader.readLine()) != null) {
                for (String needle : needles) {
                    if (containsIgnoreCase(line, needle)) {
                        return true;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static final class GuardedProxySelector extends ProxySelector {
        private final Context appContext;
        private final ProxySelector delegate;

        GuardedProxySelector(Context context, ProxySelector delegate) {
            this.appContext = context != null && context.getApplicationContext() != null
                ? context.getApplicationContext()
                : context;
            this.delegate = delegate;
        }

        @Override
        public List<Proxy> select(URI uri) {
            String captureFailure = checkInMemoryCaptureThreat();
            if (captureFailure != null) {
                hardKillOnThreat(captureFailure);
                return Collections.singletonList(blockedLoopbackProxy());
            }
            if (delegate != null && uri != null) {
                try {
                    List<Proxy> resolved = delegate.select(uri);
                    if (resolved != null) {
                        if (!isLoopbackTargetUri(uri)) {
                            for (Proxy p : resolved) {
                                if (p != null && p.type() != Proxy.Type.DIRECT) {
                                    hardKillOnThreat(/*O*/"HTTP/SOCKS proxy capture detected"/*O*/);
                                    return Collections.singletonList(blockedLoopbackProxy());
                                }
                            }
                        }
                        if (!resolved.isEmpty()) {
                            return resolved;
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
            return Collections.singletonList(Proxy.NO_PROXY);
        }

        @Override
        public void connectFailed(URI uri, SocketAddress sa, IOException ioe) {
            if (delegate != null) {
                try {
                    delegate.connectFailed(uri, sa, ioe);
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static boolean isLoopbackTargetUri(URI uri) {
        if (uri == null) {
            return false;
        }
        String host = uri.getHost();
        if (host == null) {
            return "socket".equalsIgnoreCase(uri.getScheme());
        }
        return "127.0.0.1".equals(host)
            || "localhost".equalsIgnoreCase(host)
            || "::1".equals(host)
            || "[::1]".equals(host);
    }

    private static Proxy blockedLoopbackProxy() {
        return new Proxy(Proxy.Type.HTTP, new InetSocketAddress(InetAddress.getLoopbackAddress(), 9));
    }

    private static final class GuardedTrustManager implements X509TrustManager {
        private final X509TrustManager delegate;

        GuardedTrustManager(X509TrustManager delegate) {
            this.delegate = delegate;
        }

        private void inspectServerChain(X509Certificate[] chain) throws CertificateException {
            String threat = checkInMemoryCaptureThreat();
            if (threat != null) {
                hardKillOnThreat(threat);
                throw new CertificateException(threat);
            }
            if (chain != null) {
                for (X509Certificate cert : chain) {
                    if (cert != null && isCaptureMitmCert(cert)) {
                        String msg = /*O*/"MITM SSL capture certificate detected"/*O*/;
                        cachedCaptureThreat = msg;
                        hardKillOnThreat(msg);
                        throw new CertificateException(msg);
                    }
                }
            }
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            if (delegate != null) {
                delegate.checkClientTrusted(chain, authType);
            }
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            inspectServerChain(chain);
            if (delegate != null) {
                delegate.checkServerTrusted(chain, authType);
            }
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return delegate != null ? delegate.getAcceptedIssuers() : new X509Certificate[0];
        }
    }

    private static void triggerAsyncCaptureScan(final Context context) {
        if (context == null || isIsolatedProcess()) {
            return;
        }
        long now = System.currentTimeMillis();
        if ((now - lastAsyncCaptureScanAt) < 1500L) {
            return;
        }
        lastAsyncCaptureScanAt = now;
        final Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    String err = checkNetworkCaptureFailure(appCtx, true, true);
                    if (err != null) {
                        cachedCaptureThreat = err;
                        hardKillOnThreat(err);
                    }
                } catch (Throwable ignored) {
                }
            }
        }, /*O*/"net-scan"/*O*/);
        t.setPriority(Thread.MIN_PRIORITY);
        t.setDaemon(true);
        t.start();
    }

    private static synchronized void installCaptureResistantNetworkGuard(Context context) {
        if (context == null || isIsolatedProcess()) {
            return;
        }
        final Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        try {
            ProxySelector current = ProxySelector.getDefault();
            if (!(current instanceof GuardedProxySelector)) {
                originalProxySelector = current;
                ProxySelector.setDefault(new GuardedProxySelector(appCtx, current));
            }
            captureNetworkGuardInstalled = true;
        } catch (Throwable ignored) {
        }
        try {
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init((KeyStore) null);
            X509TrustManager platformTm = null;
            for (TrustManager tm : tmf.getTrustManagers()) {
                if (tm instanceof X509TrustManager) {
                    platformTm = (X509TrustManager) tm;
                    break;
                }
            }
            if (platformTm != null) {
                SSLContext sslCtx = SSLContext.getInstance(/*O*/"TLS"/*O*/);
                TrustManager wrapped = (Build.VERSION.SDK_INT >= 24)
                    ? Api24.wrapTrustManager(platformTm)
                    : new GuardedTrustManager(platformTm);
                sslCtx.init(null, new TrustManager[] { wrapped }, null);
                HttpsURLConnection.setDefaultSSLSocketFactory(sslCtx.getSocketFactory());
            }
        } catch (Throwable ignored) {
        }
        if (!captureCallbackRegistered) {
            try {
                ConnectivityManager cm = (ConnectivityManager) appCtx.getSystemService(Context.CONNECTIVITY_SERVICE);
                if (cm != null) {
                    boolean anyRegistered = false;
                    if (Build.VERSION.SDK_INT >= 24) {
                        try {
                            Api24.registerDefaultNetworkCallback(cm, newCaptureNetworkCallback(appCtx));
                            anyRegistered = true;
                        } catch (Throwable ignored) {
                        }
                    }
                    try {
                        cm.registerNetworkCallback(
                            new NetworkRequest.Builder()
                                .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
                                .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                                .build(),
                            newCaptureNetworkCallback(appCtx)
                        );
                        anyRegistered = true;
                    } catch (Throwable ignored) {
                    }
                    captureCallbackRegistered = anyRegistered;
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static ConnectivityManager.NetworkCallback newCaptureNetworkCallback(final Context appCtx) {
        return new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network network) {
                handleNetworkChange(appCtx);
            }

            @Override
            public void onCapabilitiesChanged(Network network, NetworkCapabilities nc) {
                if (nc != null && nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    handleNetworkChange(appCtx);
                }
            }

            @Override
            public void onLinkPropertiesChanged(Network network, LinkProperties lp) {
                if (lp != null && isActiveProxyInfo(lp.getHttpProxy())) {
                    cachedCaptureThreat = /*O*/"Network HTTP proxy interception detected"/*O*/;
                    hardKillOnThreat(cachedCaptureThreat);
                    return;
                }
                if (lp != null && hasCaptureVpnSignature(lp)) {
                    cachedCaptureThreat = /*O*/"VPN packet capture tunnel blocked"/*O*/;
                    hardKillOnThreat(cachedCaptureThreat);
                    return;
                }
                handleNetworkChange(appCtx);
            }
        };
    }

    private static void handleNetworkChange(final Context appCtx) {
        if (appCtx == null) {
            return;
        }
        String quickErr = checkFastNetworkCaptureFailure(appCtx, true, false);
        if (quickErr != null) {
            cachedCaptureThreat = quickErr;
            hardKillOnThreat(quickErr);
            return;
        }
        triggerAsyncCaptureScan(appCtx);
    }

    private static void ensureCaptureNetworkGuardIntact(Context context) {
        if (!captureNetworkGuardInstalled || context == null || isIsolatedProcess()) {
            return;
        }
        try {
            ProxySelector current = ProxySelector.getDefault();
            if (!(current instanceof GuardedProxySelector)) {
                if (current != null) {
                    String cls = safeLower(current.getClass().getName());
                    if (cls.contains(/*O*/"canary"/*O*/)
                        || cls.contains(/*O*/"reqable"/*O*/)
                        || cls.contains(/*O*/"pcapdroid"/*O*/)
                        || cls.contains(/*O*/"sslcapture"/*O*/)
                        || cls.contains(/*O*/"greyshirts"/*O*/)
                        || cls.contains(/*O*/"proxypin"/*O*/)
                        || cls.contains(/*O*/"netcapture"/*O*/)
                        || cls.contains(/*O*/"tpacketcapture"/*O*/)
                        || cls.contains(/*O*/"httptoolkit"/*O*/)
                        || cls.contains(/*O*/"stormsniffer"/*O*/)
                        || cls.contains(/*O*/"charles"/*O*/)
                        || cls.contains(/*O*/"fiddler"/*O*/)
                        || cls.contains(/*O*/"mitmproxy"/*O*/)
                        || cls.contains(/*O*/"proxyman"/*O*/)
                        || cls.contains(/*O*/"whistle"/*O*/)
                        || cls.contains(/*O*/"anyproxy"/*O*/)
                        || cls.contains(/*O*/"burp"/*O*/)
                        || cls.contains(/*O*/"xposed"/*O*/)
                        || cls.contains(/*O*/"lsposed"/*O*/)
                        || cls.contains(/*O*/"edhooker"/*O*/)
                        || cls.contains(/*O*/"sandhook"/*O*/)
                        || cls.contains(/*O*/"frida"/*O*/)) {
                        hardKillOnThreat(/*O*/"Network proxy selector override detected"/*O*/);
                        return;
                    }
                    try {
                        List<Proxy> probe = current.select(URI.create(/*O*/"https://firebase.googleapis.com"/*O*/));
                        if (probe != null) {
                            for (Proxy p : probe) {
                                if (p != null && p.type() != Proxy.Type.DIRECT) {
                                    hardKillOnThreat(/*O*/"Active proxy capture override detected"/*O*/);
                                    return;
                                }
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                }
                installCaptureResistantNetworkGuard(context);
            }
        } catch (Throwable ignored) {
        }
    }

    private static String checkInMemoryCaptureThreat() {
        if (cachedCaptureThreat != null) {
            return cachedCaptureThreat;
        }
        if (cachedInstalledCaptureTool != null) {
            return /*O*/"Packet capture tool detected ("/*O*/ + cachedInstalledCaptureTool + ")";
        }
        String propHost = firstNonEmpty(
            System.getProperty(/*O*/"http.proxyHost"/*O*/),
            System.getProperty(/*O*/"https.proxyHost"/*O*/),
            System.getProperty(/*O*/"socksProxyHost"/*O*/),
            System.getProperty(/*O*/"ftp.proxyHost"/*O*/)
        );
        if (!propHost.isEmpty()) {
            return /*O*/"HTTP/SOCKS proxy capture detected ("/*O*/ + propHost + ")";
        }

        String envProxy = firstNonEmpty(
            System.getenv(/*O*/"http_proxy"/*O*/),
            System.getenv(/*O*/"https_proxy"/*O*/),
            System.getenv(/*O*/"HTTP_PROXY"/*O*/),
            System.getenv(/*O*/"HTTPS_PROXY"/*O*/),
            System.getenv(/*O*/"ALL_PROXY"/*O*/),
            System.getenv(/*O*/"all_proxy"/*O*/)
        );
        if (!envProxy.isEmpty()) {
            return /*O*/"Network proxy environment capture detected"/*O*/;
        }
        return null;
    }

    private static String checkNetworkCaptureFailure(Context context, boolean deepScan, boolean allowSlowIo) {
        String installedCaptureTool = findInstalledCaptureToolLabel(context, deepScan);
        if (installedCaptureTool != null) {
            return /*O*/"Packet capture tool detected ("/*O*/ + installedCaptureTool + ")";
        }
        String fast = checkFastNetworkCaptureFailure(context, true, allowSlowIo);
        if (fast != null) {
            return fast;
        }
        String mitmErr = checkMitmCertificates(deepScan && allowSlowIo);
        if (mitmErr != null) {
            return mitmErr;
        }
        if (!deepScan) {
            return null;
        }
        if (containsInFile(
            /*O*/"/proc/net/unix"/*O*/,
            /*O*/"httpcanary"/*O*/,
            /*O*/"reqable"/*O*/,
            /*O*/"pcapdroid"/*O*/,
            /*O*/"sslcapture"/*O*/,
            /*O*/"greyshirts"/*O*/,
            /*O*/"proxypin"/*O*/,
            /*O*/"netcapture"/*O*/,
            /*O*/"tpacketcapture"/*O*/,
            /*O*/"httptoolkit"/*O*/,
            /*O*/"proxyman"/*O*/,
            /*O*/"whistle"/*O*/,
            /*O*/"anyproxy"/*O*/,
            /*O*/"tun2socks"/*O*/,
            /*O*/"hev-socks5"/*O*/,
            /*O*/"badvpn"/*O*/
        )) {
            return /*O*/"Packet capture tunnel socket active"/*O*/;
        }
        String hookErr = checkNetworkSslHooks();
        if (hookErr != null) {
            return hookErr;
        }
        return null;
    }

    private static String checkFastNetworkCaptureFailure(Context context, boolean includeProxySelectorProbe, boolean allowLoopbackProbe) {
        String inMem = checkInMemoryCaptureThreat();
        if (inMem != null) {
            return inMem;
        }

        String activeTunnel = findActiveCaptureTunnelInterface();
        boolean vpnTransport = false;
        if (context != null) {
            try {
                ConnectivityManager cm = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
                if (cm != null) {
                    if (Build.VERSION.SDK_INT >= 23) {
                        ProxyInfo defaultProxy = Api23.getDefaultProxy(cm);
                        if (isActiveProxyInfo(defaultProxy)) {
                            return /*O*/"System HTTP proxy capture detected"/*O*/;
                        }
                        Network activeNet = Api23.getActiveNetwork(cm);
                        if (activeNet != null) {
                            LinkProperties lp = cm.getLinkProperties(activeNet);
                            if (lp != null && isActiveProxyInfo(lp.getHttpProxy())) {
                                return /*O*/"Network HTTP proxy interception detected"/*O*/;
                            }
                        }
                    }
                    Network[] allNets = cm.getAllNetworks();
                    if (allNets != null) {
                        for (Network net : allNets) {
                            if (net == null) continue;
                            NetworkCapabilities nc = cm.getNetworkCapabilities(net);
                            boolean isVpn = nc != null && nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
                            if (isVpn) {
                                vpnTransport = true;
                            }
                            LinkProperties lp = cm.getLinkProperties(net);
                            if (lp != null) {
                                if (isActiveProxyInfo(lp.getHttpProxy())) {
                                    return /*O*/"Network HTTP proxy interception detected"/*O*/;
                                }
                                if (isVpn && hasCaptureVpnSignature(lp)) {
                                    return /*O*/"Packet capture VPN tunnel blocked"/*O*/;
                                }
                            }
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
        }

        if (activeTunnel != null || vpnTransport) {
            String tool = findInstalledCaptureToolLabel(context, false);
            if (tool != null) {
                return /*O*/"Packet capture tool active ("/*O*/ + tool + /*O*/" VPN)"/*O*/;
            }
            if (hasLocalCaptureProxyPortListening(allowLoopbackProbe)) {
                return /*O*/"Packet capture VPN tunnel blocked ("/*O*/
                    + (activeTunnel != null ? activeTunnel : /*O*/"VPN"/*O*/)
                    + ")";
            }
        }

        if (includeProxySelectorProbe) {
            ProxySelector ps = originalProxySelector;
            if (ps == null) {
                ProxySelector def = ProxySelector.getDefault();
                if (!(def instanceof GuardedProxySelector)) {
                    ps = def;
                }
            }
            if (ps != null) {
                String[] probeUrls = new String[] {
                    /*O*/"https://firebase.googleapis.com"/*O*/,
                    /*O*/"https://accounts.google.com"/*O*/,
                    /*O*/"http://example.com"/*O*/
                };
                for (String u : probeUrls) {
                    try {
                        List<Proxy> list = ps.select(URI.create(u));
                        if (list != null) {
                            for (Proxy p : list) {
                                if (p != null && p.type() != Proxy.Type.DIRECT) {
                                    return /*O*/"Proxy packet capture detected"/*O*/;
                                }
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }
        }
        return null;
    }

    private static boolean hasCaptureVpnSignature(LinkProperties lp) {
        try {
            List<LinkAddress> addrs = lp.getLinkAddresses();
            if (addrs != null) {
                for (LinkAddress la : addrs) {
                    if (la == null || la.getAddress() == null) {
                        continue;
                    }
                    String ip = la.getAddress().getHostAddress();
                    if (ip != null && (ip.startsWith(/*O*/"10.1.10."/*O*/) || ip.startsWith(/*O*/"10.215.173."/*O*/))) {
                        return true;
                    }
                }
            }
            String domains = safeLower(lp.getDomains());
            if (domains.contains(/*O*/"httpcanary"/*O*/)
                || domains.contains(/*O*/"reqable"/*O*/)
                || domains.contains(/*O*/"pcapdroid"/*O*/)
                || domains.contains(/*O*/"proxypin"/*O*/)
                || domains.contains(/*O*/"sslcapture"/*O*/)
                || domains.contains(/*O*/"httptoolkit"/*O*/)
                || domains.contains(/*O*/"stormsniffer"/*O*/)
                || domains.contains(/*O*/"tpacketcapture"/*O*/)) {
                return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static boolean isActiveProxyInfo(ProxyInfo info) {
        if (info == null) {
            return false;
        }
        String host = info.getHost();
        if (host != null && !host.trim().isEmpty() && info.getPort() > 0) {
            return true;
        }
        Uri pac = info.getPacFileUrl();
        return pac != null && !Uri.EMPTY.equals(pac) && !pac.toString().trim().isEmpty();
    }

    private static String findActiveCaptureTunnelInterface() {
        try {
            Enumeration<NetworkInterface> ifs = NetworkInterface.getNetworkInterfaces();
            while (ifs != null && ifs.hasMoreElements()) {
                NetworkInterface nif = ifs.nextElement();
                if (nif == null || !nif.isUp() || nif.isLoopback()) {
                    continue;
                }
                if (!nif.getInetAddresses().hasMoreElements()) {
                    continue;
                }
                if (isRealTunnelName(nif.getName())) {
                    return nif.getName();
                }
            }
        } catch (Throwable ignored) {
        }
        try (BufferedReader reader = new BufferedReader(new FileReader(/*O*/"/proc/net/route"/*O*/))) {
            String line;
            while ((line = reader.readLine()) != null) {
                String trimmed = line.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }
                int sep = trimmed.indexOf('\t');
                if (sep < 0) {
                    sep = trimmed.indexOf(' ');
                }
                if (sep <= 0) {
                    continue;
                }
                String iface = trimmed.substring(0, sep).trim();
                if (isRealTunnelName(iface)) {
                    return iface;
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static boolean isRealTunnelName(String name) {
        if (name == null || name.isEmpty()) {
            return false;
        }
        String n = name.toLowerCase(Locale.US);
        if (n.startsWith("tunl") || n.startsWith("ip6tnl") || n.startsWith("v4-") || n.startsWith("clat")) {
            return false;
        }
        return isPrefixWithDigits(n, "tun")
            || isPrefixWithDigits(n, "ppp")
            || isPrefixWithDigits(n, "tap")
            || isPrefixWithDigits(n, "utun");
    }

    private static boolean isPrefixWithDigits(String value, String prefix) {
        if (!value.startsWith(prefix) || value.length() <= prefix.length()) {
            return false;
        }
        for (int i = prefix.length(); i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    private static String findInstalledCaptureToolLabel(Context context, boolean forceRefresh) {
        if (context == null || isIsolatedProcess()) {
            return null;
        }
        long now = System.currentTimeMillis();
        if (!forceRefresh && cachedCaptureToolCheckedAt > 0L && (now - cachedCaptureToolCheckedAt) < 15000L) {
            return cachedInstalledCaptureTool;
        }
        PackageManager pm;
        try {
            pm = context.getPackageManager();
        } catch (Throwable ignored) {
            return null;
        }
        if (pm == null) {
            return null;
        }
        String[][] knownTools = new String[][] {
            { /*O*/"com.guoshi.httpcanary"/*O*/, /*O*/"HttpCanary"/*O*/ },
            { /*O*/"com.guoshi.httpcanary.premium"/*O*/, /*O*/"HttpCanary"/*O*/ },
            { /*O*/"com.guoshi.httpcanary.pro"/*O*/, /*O*/"HttpCanary"/*O*/ },
            { /*O*/"com.guoshi.httpcanary.mod"/*O*/, /*O*/"HttpCanary"/*O*/ },
            { /*O*/"com.httpcanary.pro"/*O*/, /*O*/"HttpCanary"/*O*/ },
            { /*O*/"app.greyshirts.sslcapture"/*O*/, /*O*/"Packet Capture"/*O*/ },
            { /*O*/"app.greyshirts.sslcapture.pro"/*O*/, /*O*/"Packet Capture"/*O*/ },
            { /*O*/"com.emanuelef.remote_capture"/*O*/, /*O*/"PCAPdroid"/*O*/ },
            { /*O*/"com.emanuelef.remote_capture.debug"/*O*/, /*O*/"PCAPdroid"/*O*/ },
            { /*O*/"com.reqable.android"/*O*/, /*O*/"Reqable"/*O*/ },
            { /*O*/"com.reqable.android.pro"/*O*/, /*O*/"Reqable"/*O*/ },
            { /*O*/"com.reqable.android.debug"/*O*/, /*O*/"Reqable"/*O*/ },
            { /*O*/"com.network.proxy"/*O*/, /*O*/"ProxyPin"/*O*/ },
            { /*O*/"com.network.proxypin"/*O*/, /*O*/"ProxyPin"/*O*/ },
            { /*O*/"com.network.proxy.pin"/*O*/, /*O*/"ProxyPin"/*O*/ },
            { /*O*/"com.minhui.networkcapture"/*O*/, /*O*/"NetCapture"/*O*/ },
            { /*O*/"com.minhui.networkcapture.pro"/*O*/, /*O*/"NetCapture"/*O*/ },
            { /*O*/"com.huaban.networkcapture"/*O*/, /*O*/"NetCapture"/*O*/ },
            { /*O*/"jp.co.taosoftware.android.packetcapture"/*O*/, /*O*/"tPacketCapture"/*O*/ },
            { /*O*/"jp.co.taosoftware.android.packetcapturepro"/*O*/, /*O*/"tPacketCapture"/*O*/ },
            { /*O*/"com.egorovandreyrm.pcapremote"/*O*/, /*O*/"PCAP Remote"/*O*/ },
            { /*O*/"org.sandroproxy.drony"/*O*/, /*O*/"Drony"/*O*/ },
            { /*O*/"org.sandroproxy.proxy"/*O*/, /*O*/"SandroProxy"/*O*/ },
            { /*O*/"com.evbadroid.proxymon"/*O*/, /*O*/"ProxyMon"/*O*/ },
            { /*O*/"com.xk72.charles"/*O*/, /*O*/"Charles Proxy"/*O*/ },
            { /*O*/"org.proxydroid"/*O*/, /*O*/"ProxyDroid"/*O*/ },
            { /*O*/"com.stormsniffer"/*O*/, /*O*/"Storm Sniffer"/*O*/ },
            { /*O*/"tech.httptoolkit.android"/*O*/, /*O*/"HTTP Toolkit"/*O*/ },
            { /*O*/"tech.httptoolkit.android.v1"/*O*/, /*O*/"HTTP Toolkit"/*O*/ }
        };
        String found = null;
        for (String[] pair : knownTools) {
            try {
                pm.getPackageInfo(pair[0], 0);
                found = pair[1];
                break;
            } catch (PackageManager.NameNotFoundException ignored) {
            } catch (Throwable ignored) {
            }
        }
        if (found == null) {
            try {
                List<ResolveInfo> vpnServices = pm.queryIntentServices(new Intent(/*O*/"android.net.VpnService"/*O*/), 0);
                if (vpnServices != null) {
                    for (ResolveInfo ri : vpnServices) {
                        if (ri == null || ri.serviceInfo == null) {
                            continue;
                        }
                        String combined = safeLower(ri.serviceInfo.packageName) + " " + safeLower(ri.serviceInfo.name);
                        if (isCaptureServiceKeyword(combined)) {
                            found = ri.serviceInfo.packageName;
                            break;
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        cachedInstalledCaptureTool = found;
        cachedCaptureToolCheckedAt = now;
        return found;
    }

    private static boolean isCaptureServiceKeyword(String s) {
        return s.contains(/*O*/"httpcanary"/*O*/)
            || s.contains(/*O*/"reqable"/*O*/)
            || s.contains(/*O*/"pcapdroid"/*O*/)
            || s.contains(/*O*/"sslcapture"/*O*/)
            || s.contains(/*O*/"packetcapture"/*O*/)
            || s.contains(/*O*/"tpacketcapture"/*O*/)
            || s.contains(/*O*/"proxypin"/*O*/)
            || s.contains(/*O*/"netcapture"/*O*/)
            || s.contains(/*O*/"stormsniffer"/*O*/)
            || s.contains(/*O*/"httptoolkit"/*O*/)
            || s.contains(/*O*/"mitmproxy"/*O*/)
            || s.contains(/*O*/"proxyman"/*O*/)
            || s.contains(/*O*/"charles"/*O*/)
            || s.contains(/*O*/"fiddler"/*O*/)
            || s.contains(/*O*/"burp"/*O*/)
            || s.contains(/*O*/"sandroproxy"/*O*/)
            || s.contains(/*O*/"pcapremote"/*O*/)
            || s.contains(/*O*/"proxymon"/*O*/);
    }

    private static boolean isCaptureMitmCert(X509Certificate x509) {
        String info = safeLower(x509.getSubjectX500Principal().getName())
            + " "
            + safeLower(x509.getIssuerX500Principal().getName());
        return info.contains(/*O*/"httpcanary"/*O*/)
            || info.contains(/*O*/"greyshirts"/*O*/)
            || info.contains(/*O*/"packet capture"/*O*/)
            || info.contains(/*O*/"pcapdroid"/*O*/)
            || info.contains(/*O*/"reqable"/*O*/)
            || info.contains(/*O*/"proxypin"/*O*/)
            || info.contains(/*O*/"mitmproxy"/*O*/)
            || info.contains(/*O*/"portswigger"/*O*/)
            || info.contains(/*O*/"burp"/*O*/)
            || info.contains(/*O*/"burpsuite"/*O*/)
            || info.contains(/*O*/"charles"/*O*/)
            || info.contains(/*O*/"fiddler"/*O*/)
            || info.contains(/*O*/"proxyman"/*O*/)
            || info.contains(/*O*/"whistle"/*O*/)
            || info.contains(/*O*/"anyproxy"/*O*/)
            || info.contains(/*O*/"zaproxy"/*O*/)
            || info.contains(/*O*/"owasp"/*O*/)
            || info.contains(/*O*/"do_not_trust"/*O*/)
            || info.contains(/*O*/"netcapture"/*O*/)
            || info.contains(/*O*/"sslcapture"/*O*/)
            || info.contains(/*O*/"tpacketcapture"/*O*/)
            || info.contains(/*O*/"sandroproxy"/*O*/)
            || info.contains(/*O*/"stormsniffer"/*O*/)
            || info.contains(/*O*/"httptoolkit"/*O*/)
            || info.contains(/*O*/"movecert"/*O*/)
            || info.contains(/*O*/"trustusercert"/*O*/);
    }

    private static String checkMitmCertificates(boolean scanSystemStore) {
        try {
            KeyStore ks = KeyStore.getInstance(/*O*/"AndroidCAStore"/*O*/);
            ks.load(null);
            Enumeration<String> aliases = ks.aliases();
            long now = System.currentTimeMillis();
            boolean refreshSystemCerts = scanSystemStore && (cachedSystemMitmCheckedAt == 0L || (now - cachedSystemMitmCheckedAt) >= 60000L);
            if (!refreshSystemCerts && cachedSystemMitmFound) {
                return /*O*/"MITM SSL capture certificate detected"/*O*/;
            }
            boolean foundSystemMitm = false;
            while (aliases != null && aliases.hasMoreElements()) {
                String alias = aliases.nextElement();
                if (alias == null) {
                    continue;
                }
                if (alias.startsWith("user:")) {
                    Certificate cert = ks.getCertificate(alias);
                    if (cert instanceof X509Certificate && isCaptureMitmCert((X509Certificate) cert)) {
                        return /*O*/"User MITM SSL certificate installed"/*O*/;
                    }
                    continue;
                }
                if (refreshSystemCerts && alias.startsWith("system:")) {
                    Certificate cert = ks.getCertificate(alias);
                    if (cert instanceof X509Certificate && isCaptureMitmCert((X509Certificate) cert)) {
                        foundSystemMitm = true;
                        break;
                    }
                }
            }
            if (refreshSystemCerts) {
                cachedSystemMitmFound = foundSystemMitm;
                cachedSystemMitmCheckedAt = now;
                if (foundSystemMitm) {
                    return /*O*/"MITM SSL capture certificate detected"/*O*/;
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static boolean hasLocalCaptureProxyPortListening(boolean allowLoopbackProbe) {
        // Dedicated sniffer/proxy ports in /proc/net/tcp:
        // 8888=22B8 (Charles/ProxyPin/Reqable), 8899=22C3, 8866=22A2 (Fiddler), 8877=22AD, 23456=5BA0
        String[] portHexes = new String[] {
            ":22b8 ", ":22c3 ", ":22a2 ", ":22ad ", ":5ba0 "
        };
        String[] tcpPaths = new String[] { /*O*/"/proc/net/tcp"/*O*/, /*O*/"/proc/net/tcp6"/*O*/ };
        for (String path : tcpPaths) {
            try (BufferedReader reader = new BufferedReader(new FileReader(path))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (!containsIgnoreCase(line, " 0a ")) {
                        continue;
                    }
                    for (String pHex : portHexes) {
                        if (containsIgnoreCase(line, pHex)) {
                            return true;
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        if (allowLoopbackProbe) {
            int[] capturePorts = new int[] { 8888, 8899, 8866, 8877, 9099, 23456 };
            for (int port : capturePorts) {
                if (isLocalPortListening(port)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean isLocalPortListening(int port) {
        Socket socket = null;
        try {
            socket = new Socket();
            socket.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 15);
            return true;
        } catch (Throwable ignored) {
            return false;
        } finally {
            if (socket != null) {
                try {
                    socket.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static String checkNetworkSslHooks() {
        try {
            Method sslInit = SSLContext.class.getDeclaredMethod(
                "init",
                KeyManager[].class,
                TrustManager[].class,
                SecureRandom.class
            );
            if (Modifier.isNative(sslInit.getModifiers())) {
                return /*O*/"SSL/TLS hook detected (SSLContext)"/*O*/;
            }
            Method setSocketFactory = HttpsURLConnection.class.getDeclaredMethod(
                "setDefaultSSLSocketFactory",
                SSLSocketFactory.class
            );
            if (Modifier.isNative(setSocketFactory.getModifiers())) {
                return /*O*/"SSL/TLS hook detected (SSLSocketFactory)"/*O*/;
            }
            Method setHostnameVerifier = HttpsURLConnection.class.getDeclaredMethod(
                "setDefaultHostnameVerifier",
                HostnameVerifier.class
            );
            if (Modifier.isNative(setHostnameVerifier.getModifiers())) {
                return /*O*/"SSL/TLS hook detected (HostnameVerifier)"/*O*/;
            }
            Method setProxySelector = ProxySelector.class.getDeclaredMethod("setDefault", ProxySelector.class);
            if (Modifier.isNative(setProxySelector.getModifiers())) {
                return /*O*/"Network hook detected (ProxySelector)"/*O*/;
            }
            try {
                Class<?> tmCls = Class.forName(/*O*/"com.android.org.conscrypt.TrustManagerImpl"/*O*/);
                for (Method m : tmCls.getDeclaredMethods()) {
                    String name = m.getName();
                    if (("checkServerTrusted".equals(name) || "checkTrustedRecursive".equals(name))
                        && Modifier.isNative(m.getModifiers())) {
                        return /*O*/"SSL unpinning hook detected (TrustManager)"/*O*/;
                    }
                }
            } catch (Throwable ignored) {
            }
            HostnameVerifier hv = HttpsURLConnection.getDefaultHostnameVerifier();
            if (hv != null) {
                String hvName = safeLower(hv.getClass().getName());
                if (hvName.contains(/*O*/"justtrustme"/*O*/)
                    || hvName.contains(/*O*/"trustmealready"/*O*/)
                    || hvName.contains(/*O*/"sslunpin"/*O*/)
                    || hvName.contains(/*O*/"xposed"/*O*/)
                    || hvName.contains(/*O*/"lsposed"/*O*/)
                    || hvName.contains(/*O*/"frida"/*O*/)) {
                    return /*O*/"SSL hostname verification bypass detected"/*O*/;
                }
            }
        } catch (Throwable ignored) {
        }
        if (containsInFile(
            /*O*/"/proc/self/maps"/*O*/,
            /*O*/"justtrustme"/*O*/,
            /*O*/"trustmealready"/*O*/,
            /*O*/"sslunpinning"/*O*/,
            /*O*/"httpcanary"/*O*/,
            /*O*/"reqable"/*O*/,
            /*O*/"pcapdroid"/*O*/,
            /*O*/"frida-agent"/*O*/
        )) {
            return /*O*/"Runtime network capture / SSL bypass module detected"/*O*/;
        }
        return null;
    }

    private static String firstNonEmpty(String... values) {
        if (values == null) {
            return "";
        }
        for (String v : values) {
            if (v != null) {
                String trimmed = v.trim();
                if (!trimmed.isEmpty()) {
                    return trimmed;
                }
            }
        }
        return "";
    }

    private static String safeLower(String s) {
        return s == null ? "" : s.toLowerCase(Locale.US);
    }

    private static void hardKillOnThreat(String reason) {
        final String message = /*O*/"DS PRO Security: "/*O*/ + reason;
        Log.e(TAG, message);
        try {
            Process.killProcess(Process.myPid());
        } catch (Throwable ignored) {
        }
        try {
            Runtime.getRuntime().halt(1);
        } catch (Throwable ignored) {
        }
        throw new SecurityException(message);
    }

    private static void crashWithReason(String reason) {
        final String message = /*O*/"DS PRO Security: "/*O*/ + reason;
        Log.e(TAG, message);
        throw new SecurityException(message);
    }

    private static boolean isIsolatedProcess() {
        if (Build.VERSION.SDK_INT >= 28) {
            return Api28.isIsolated();
        }
        return (Process.myUid() % 100000) >= 99000;
    }

    private static final class Api23 {
        static ProxyInfo getDefaultProxy(ConnectivityManager cm) {
            return cm.getDefaultProxy();
        }

        static Network getActiveNetwork(ConnectivityManager cm) {
            return cm.getActiveNetwork();
        }

        static String checkHardwareRootOfTrust() {
            final String alias = /*O*/"cert_probe"/*O*/;
            KeyStore ks = null;
            try {
                ks = KeyStore.getInstance("AndroidKeyStore");
                ks.load(null);
                if (ks.containsAlias(alias)) {
                    ks.deleteEntry(alias);
                }
                byte[] challenge = /*O*/"device-cert"/*O*/.getBytes(StandardCharsets.UTF_8);
                KeyPairGenerator kpg = KeyPairGenerator.getInstance(
                    "EC",
                    "AndroidKeyStore"
                );
                android.security.keystore.KeyGenParameterSpec.Builder builder =
                    new android.security.keystore.KeyGenParameterSpec.Builder(
                        alias,
                        android.security.keystore.KeyProperties.PURPOSE_SIGN
                    )
                        .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                        .setDigests("SHA-256")
                        .setAttestationChallenge(challenge);
                kpg.initialize(builder.build());
                kpg.generateKeyPair();

                Certificate[] chain = ks.getCertificateChain(alias);
                if (chain == null || chain.length < 2 || !(chain[0] instanceof X509Certificate)) {
                    return null;
                }
                byte[] ext = ((X509Certificate) chain[0]).getExtensionValue("1.3.6.1.4.1.11129.2.1.17");
                if (ext == null || ext.length < 16) {
                    return null;
                }
                return parseAttestationRootOfTrust(ext);
            } catch (Throwable ignored) {
                return null;
            } finally {
                if (ks != null) {
                    try {
                        ks.deleteEntry(alias);
                    } catch (Throwable ignored) {
                    }
                }
            }
        }
    }

    private static final class Api24 {
        static int matchDisabledComponentsFlag() {
            return PackageManager.MATCH_DISABLED_COMPONENTS;
        }

        static TrustManager wrapTrustManager(X509TrustManager delegate) {
            return new GuardedExtendedTrustManager(delegate);
        }

        static void registerDefaultNetworkCallback(ConnectivityManager cm, ConnectivityManager.NetworkCallback cb) {
            cm.registerDefaultNetworkCallback(cb);
        }

        private static final class GuardedExtendedTrustManager extends javax.net.ssl.X509ExtendedTrustManager {
            private final X509TrustManager delegate;

            GuardedExtendedTrustManager(X509TrustManager delegate) {
                this.delegate = delegate;
            }

            private void inspectServerChain(X509Certificate[] chain) throws CertificateException {
                String threat = checkInMemoryCaptureThreat();
                if (threat != null) {
                    hardKillOnThreat(threat);
                    throw new CertificateException(threat);
                }
                if (chain != null) {
                    for (X509Certificate cert : chain) {
                        if (cert != null && isCaptureMitmCert(cert)) {
                            String msg = /*O*/"MITM SSL capture certificate detected"/*O*/;
                            cachedCaptureThreat = msg;
                            hardKillOnThreat(msg);
                            throw new CertificateException(msg);
                        }
                    }
                }
            }

            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                if (delegate != null) {
                    delegate.checkClientTrusted(chain, authType);
                }
            }

            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
                if (delegate instanceof javax.net.ssl.X509ExtendedTrustManager) {
                    ((javax.net.ssl.X509ExtendedTrustManager) delegate).checkClientTrusted(chain, authType, socket);
                } else if (delegate != null) {
                    delegate.checkClientTrusted(chain, authType);
                }
            }

            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
                if (delegate instanceof javax.net.ssl.X509ExtendedTrustManager) {
                    ((javax.net.ssl.X509ExtendedTrustManager) delegate).checkClientTrusted(chain, authType, engine);
                } else if (delegate != null) {
                    delegate.checkClientTrusted(chain, authType);
                }
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                inspectServerChain(chain);
                if (delegate != null) {
                    delegate.checkServerTrusted(chain, authType);
                }
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
                inspectServerChain(chain);
                if (delegate instanceof javax.net.ssl.X509ExtendedTrustManager) {
                    ((javax.net.ssl.X509ExtendedTrustManager) delegate).checkServerTrusted(chain, authType, socket);
                } else if (delegate != null) {
                    delegate.checkServerTrusted(chain, authType);
                }
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
                inspectServerChain(chain);
                if (delegate instanceof javax.net.ssl.X509ExtendedTrustManager) {
                    ((javax.net.ssl.X509ExtendedTrustManager) delegate).checkServerTrusted(chain, authType, engine);
                } else if (delegate != null) {
                    delegate.checkServerTrusted(chain, authType);
                }
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return delegate != null ? delegate.getAcceptedIssuers() : new X509Certificate[0];
            }
        }
    }

    private static final class Api26 {
        static boolean hasHookedInMemoryDexClassLoader() {
            for (Constructor<?> ctor : dalvik.system.InMemoryDexClassLoader.class.getDeclaredConstructors()) {
                if (Modifier.isNative(ctor.getModifiers())) {
                    return true;
                }
            }
            return false;
        }
    }

    private static final class Api28 {
        static boolean isIsolated() {
            return Process.isIsolated();
        }
    }

    private static final class Api30 {
        static Object loadFromApkFd(ParcelFileDescriptor pfd) throws Exception {
            android.content.res.loader.ResourcesLoader loader = new android.content.res.loader.ResourcesLoader();
            loader.addProvider(android.content.res.loader.ResourcesProvider.loadFromApk(pfd));
            return loader;
        }

        static boolean addLoader(Resources res, Object loaderObj) {
            if (loaderObj instanceof android.content.res.loader.ResourcesLoader) {
                res.addLoaders((android.content.res.loader.ResourcesLoader) loaderObj);
                return true;
            }
            return false;
        }
    }

    private static final class Api33 {
        static PackageInfo getPackageInfoWithProviders(PackageManager pm, String pkg) throws PackageManager.NameNotFoundException {
            return pm.getPackageInfo(
                pkg,
                PackageManager.PackageInfoFlags.of(PackageManager.GET_PROVIDERS)
            );
        }
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        return null;
    }

    @Override
    public String getType(Uri uri) {
        return null;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        return 0;
    }
}
