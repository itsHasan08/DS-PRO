package com.dspro.core;

import android.app.Activity;
import android.app.Application;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ProviderInfo;
import android.content.pm.ResolveInfo;
import android.content.res.AssetManager;
import android.content.res.Resources;
import android.content.res.loader.ResourcesLoader;
import android.content.res.loader.ResourcesProvider;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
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
import dalvik.system.BaseDexClassLoader;
import dalvik.system.DexFile;
import dalvik.system.InMemoryDexClassLoader;
import java.io.BufferedInputStream;
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.InputStream;
import java.lang.reflect.Array;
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
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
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
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;

/**
 * Decrypts V5 self-bound AES-256-GCM encrypted DEX container in direct memory,
 * unlocks per-DEX encrypted literal string tables and verifies DEX SHA-256 integrity
 * inside wiped DirectByteBuffers, dynamically mounts encrypted asset vaults (dspro_res.bin),
 * and runs burst-polling anti-dump / anti-virtualizer / anti-capture watchdogs.
 */
final class DsProCoreLoader {

    static final class CoreMetadata {
        final int dexCount;
        final String originalAppClass;
        final String originalFactoryClass;
        final boolean requireGuard;
        final boolean antiDumpEnabled;
        final boolean stringEncryptionEnabled;
        final String[] dexPayloadDigests;
        final boolean antiTamperingEnabled;
        final String guardProviderClass;
        final boolean nativeEnabled;
        final String nativeSoDigests;

        CoreMetadata(
            int dexCount,
            String originalAppClass,
            String originalFactoryClass,
            boolean requireGuard,
            boolean antiDumpEnabled,
            boolean stringEncryptionEnabled,
            String[] dexPayloadDigests,
            boolean antiTamperingEnabled,
            String guardProviderClass
        ) {
            this(
                dexCount,
                originalAppClass,
                originalFactoryClass,
                requireGuard,
                antiDumpEnabled,
                stringEncryptionEnabled,
                dexPayloadDigests,
                antiTamperingEnabled,
                guardProviderClass,
                false,
                ""
            );
        }

        CoreMetadata(
            int dexCount,
            String originalAppClass,
            String originalFactoryClass,
            boolean requireGuard,
            boolean antiDumpEnabled,
            boolean stringEncryptionEnabled,
            String[] dexPayloadDigests,
            boolean antiTamperingEnabled,
            String guardProviderClass,
            boolean nativeEnabled,
            String nativeSoDigests
        ) {
            this.dexCount = dexCount;
            this.originalAppClass = originalAppClass;
            this.originalFactoryClass = originalFactoryClass;
            this.requireGuard = requireGuard;
            this.antiDumpEnabled = antiDumpEnabled;
            this.stringEncryptionEnabled = stringEncryptionEnabled;
            this.dexPayloadDigests = dexPayloadDigests != null ? dexPayloadDigests : new String[0];
            this.antiTamperingEnabled = antiTamperingEnabled;
            this.guardProviderClass = (guardProviderClass != null && !guardProviderClass.isEmpty())
                ? guardProviderClass
                : DEFAULT_GUARD_PROVIDER_NAME;
            this.nativeEnabled = nativeEnabled;
            this.nativeSoDigests = nativeSoDigests != null ? nativeSoDigests : "";
        }
    }

    static final class DecryptedBundle {
        final ByteBuffer[] dexBuffers;
        final CoreMetadata metadata;

        DecryptedBundle(ByteBuffer[] dexBuffers, CoreMetadata metadata) {
            this.dexBuffers = dexBuffers;
            this.metadata = metadata;
        }
    }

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

    private static byte[] _k0a() {
        return new byte[] {
            (byte) 0x1A, (byte) 0x9C, (byte) 0x43, (byte) 0xE7, (byte) 0x85, (byte) 0x20, (byte) 0xF1, (byte) 0x6B,
            (byte) 0x39, (byte) 0xB4, (byte) 0x72, (byte) 0x0D, (byte) 0xC8, (byte) 0x56, (byte) 0xAE, (byte) 0x13,
            (byte) 0x8F, (byte) 0x44, (byte) 0xD2, (byte) 0x67, (byte) 0x9B, (byte) 0x05, (byte) 0xE0, (byte) 0x78,
            (byte) 0x2C, (byte) 0xB1, (byte) 0x5E, (byte) 0xA3, (byte) 0x19, (byte) 0x86, (byte) 0x4F, (byte) 0xD7
        };
    }

    private static byte[] _k1a() {
        return new byte[] {
            (byte) 0x55, (byte) 0xA9, (byte) 0x1E, (byte) 0x83, (byte) 0xCC, (byte) 0x37, (byte) 0x70, (byte) 0xE2,
            (byte) 0x24, (byte) 0x91, (byte) 0x6B, (byte) 0x0F, (byte) 0xD8, (byte) 0x46, (byte) 0xBA, (byte) 0x59,
            (byte) 0x02, (byte) 0xFD, (byte) 0x49, (byte) 0x84, (byte) 0x6E, (byte) 0x13, (byte) 0xC5, (byte) 0x3A,
            (byte) 0x97, (byte) 0x28, (byte) 0xE1, (byte) 0x5C, (byte) 0xB0, (byte) 0x76, (byte) 0x0D, (byte) 0xA4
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

    private static byte[] coreKeySlot() {
        byte[] a = _k0a();
        byte[] b = DsProHostClassLoader._k0b();
        try {
            return combineShards(a, b, 0x11);
        } finally {
            wipe(a);
            wipe(b);
        }
    }

    private static byte[] resKeySlot() {
        byte[] a = _k1a();
        byte[] b = DsProApplication._k1b();
        try {
            return combineShards(a, b, 0x33);
        } finally {
            wipe(a);
            wipe(b);
        }
    }

    private static byte[] mixKeySlot() {
        byte[] a = DsProHostClassLoader.ResourceBridgeClassLoader._k2a();
        byte[] b = DsProHostClassLoader._k2b();
        try {
            return combineShards(a, b, 0x44);
        } finally {
            wipe(a);
            wipe(b);
        }
    }

    private static final String CONTAINER_ASSET = /*O*/"assets/dspro_core.bin"/*O*/;
    private static final String GUARD_POLICY_ASSET = /*O*/"assets/dspro_guard.bin"/*O*/;
    private static final String RESOURCE_VAULT_ASSET = /*O*/"assets/dspro_res.bin"/*O*/;
    private static final String RESOURCE_VAULT_FILE = /*O*/"dspro_res.bin"/*O*/;
    private static final String DEFAULT_GUARD_PROVIDER_NAME = /*O*/"com.dspro.guard.DsProGuardProvider"/*O*/;

    private static volatile boolean initialized = false;
    private static volatile String initializedPackage = "";
    private static volatile CoreMetadata cachedMetadata = null;
    private static volatile ClassLoader activeClassLoader = null;
    private static volatile Object delegateFactory = null;
    private static volatile boolean guardProviderInstantiated = false;
    private static volatile boolean guardBindingVerified = false;
    private static volatile boolean coreWatchdogStarted = false;
    private static volatile boolean activityLifecycleRegistered = false;
    private static volatile boolean cachedSystemMitmFound = false;
    private static volatile long cachedSystemMitmCheckedAt = 0L;
    private static volatile byte[] cachedManifestSha256 = null;
    private static volatile Boolean cachedHasResourceVault = null;

    private static volatile boolean resourcesMounted = false;
    private static volatile Object cachedResourcesLoader = null;
    private static volatile String cachedLegacyAssetPath = null;
    private static final Map<Resources, Boolean> attachedResourcesMap =
        Collections.synchronizedMap(new WeakHashMap<Resources, Boolean>());
    private static final Map<AssetManager, Boolean> attachedAssetsMap =
        Collections.synchronizedMap(new WeakHashMap<AssetManager, Boolean>());

    static boolean isInitialized() {
        return initialized;
    }

    static boolean isCoreWatchdogStarted() {
        return coreWatchdogStarted;
    }

    static void eraseInMemoryDexHeadersIfArmed() {
        CoreMetadata meta = cachedMetadata;
        eraseInMemoryDexHeadersIfNativeEnabled(meta != null && meta.nativeEnabled);
    }

    static void eraseInMemoryDexHeadersIfNativeEnabled(boolean nativeEnabled) {
        if (nativeEnabled && DsProNative.isLoaded()) {
            DsProNative.eraseMemoryDexHeaders();
        }
    }

    static boolean isInitializedFor(String packageName) {
        return initialized && packageName != null && packageName.equals(initializedPackage);
    }

    static CoreMetadata getCachedMetadata() {
        return cachedMetadata;
    }

    static ClassLoader getActiveClassLoader() {
        return activeClassLoader;
    }

    static Object getDelegateFactory() {
        return delegateFactory;
    }

    static void markGuardProviderInstantiated() {
        guardProviderInstantiated = true;
    }

    static String getGuardProviderClassName() {
        CoreMetadata meta = cachedMetadata;
        if (meta != null && meta.guardProviderClass != null && !meta.guardProviderClass.isEmpty()) {
            return meta.guardProviderClass;
        }
        return DEFAULT_GUARD_PROVIDER_NAME;
    }

    static boolean matchesGuardClassName(String name) {
        if (name == null || name.isEmpty()) {
            return false;
        }
        String target = getGuardProviderClassName();
        return target.equals(name) || name.startsWith(target + "$");
    }

    static void assertGuardActiveIfRequired() {
        if (isIsolatedProcess()) {
            return;
        }
        CoreMetadata meta = cachedMetadata;
        if (meta == null || !meta.requireGuard || guardProviderInstantiated) {
            return;
        }
        throw new SecurityException(/*O*/"Security check: Guard integrity compromised"/*O*/);
    }

    static synchronized void markInitialized(
        String packageName,
        CoreMetadata metadata,
        ClassLoader loader,
        Object factory
    ) {
        initializedPackage = packageName == null ? "" : packageName;
        cachedMetadata = metadata;
        activeClassLoader = loader;
        delegateFactory = factory;
        initialized = true;
    }

    static synchronized void mountEncryptedResources(Context context) {
        if (context == null || isIsolatedProcess()) {
            return;
        }
        if (resourcesMounted) {
            attachResourcesIfMounted(context);
            return;
        }

        if (Boolean.FALSE.equals(cachedHasResourceVault)) {
            wipe(cachedManifestSha256);
            cachedManifestSha256 = null;
            return;
        }

        String apkPath;
        String packageName;
        try {
            apkPath = context.getPackageCodePath();
            packageName = context.getPackageName();
        } catch (Throwable ignored) {
            return;
        }
        if (apkPath == null || apkPath.isEmpty() || packageName == null || packageName.isEmpty()) {
            return;
        }

        byte[] blob = null;
        byte[] salt = null;
        byte[] key = null;
        byte[] plainZip = null;
        byte[] resSeed = null;
        byte[] mixSeed = null;
        byte[] headerMask = null;
        byte[] manifestSha256 = null;
        try {
            try (InputStream assetIn = context.getAssets().open(RESOURCE_VAULT_FILE)) {
                ByteArrayOutputStream out = new ByteArrayOutputStream(16384);
                byte[] buf = new byte[16384];
                int n;
                while ((n = assetIn.read(buf)) != -1) {
                    out.write(buf, 0, n);
                }
                blob = out.toByteArray();
            } catch (Throwable ignored) {
                return;
            }
            if (blob.length <= 28) {
                throw new SecurityException(/*O*/"Security check: Encrypted resource vault tampered"/*O*/);
            }
            byte[] cachedSha = cachedManifestSha256;
            if (cachedSha != null && cachedSha.length == 32) {
                manifestSha256 = cachedSha.clone();
                wipe(cachedSha);
                cachedManifestSha256 = null;
            } else {
                try (ZipFile zip = new ZipFile(apkPath)) {
                    manifestSha256 = sha256ZipEntry(zip, /*O*/"AndroidManifest.xml"/*O*/);
                }
            }

            resSeed = resKeySlot();
            mixSeed = mixKeySlot();
            byte[] pkgBytes = packageName.getBytes(StandardCharsets.UTF_8);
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
                        cachedResourcesLoader = Api30.loadFromPfd(pfd);
                        mountedApi30 = cachedResourcesLoader != null;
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
            throw new SecurityException(/*O*/"Security check: Encrypted resource mount failed"/*O*/, t);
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

    static void attachResourcesIfMounted(Context context) {
        if (!resourcesMounted || context == null) {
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

    static synchronized void ensureRuntimeBound(Context preferredCtx) {
        if (!initialized || isIsolatedProcess()) {
            return;
        }
        Context resolvedApp = tryResolveCurrentApplication();
        Application app = (resolvedApp instanceof Application)
            ? (Application) resolvedApp
            : (preferredCtx instanceof Application ? (Application) preferredCtx : null);
        Context ctx = preferredCtx != null ? preferredCtx : app;
        if (ctx == null) {
            return;
        }
        verifyGuardBindingIfRequired(ctx, cachedMetadata);
        mountEncryptedResources(ctx);
        eraseInMemoryDexHeadersIfArmed();
        if (app != null) {
            attachResourcesIfMounted(app);
            try {
                Context baseCtx = app.getBaseContext();
                if (baseCtx != null) {
                    attachResourcesIfMounted(baseCtx);
                }
            } catch (Throwable ignored) {
            }
            if (!activityLifecycleRegistered) {
                activityLifecycleRegistered = true;
                app.registerActivityLifecycleCallbacks(new Application.ActivityLifecycleCallbacks() {
                    @Override
                    public void onActivityPreCreated(Activity activity, Bundle savedInstanceState) {
                        attachResourcesIfMounted(activity);
                    }

                    @Override
                    public void onActivityCreated(Activity activity, Bundle savedInstanceState) {
                        attachResourcesIfMounted(activity);
                        try {
                            Context base = activity.getBaseContext();
                            if (base != null) {
                                attachResourcesIfMounted(base);
                            }
                        } catch (Throwable ignored) {
                        }
                    }

                    @Override
                    public void onActivityStarted(Activity activity) {
                    }

                    @Override
                    public void onActivityResumed(Activity activity) {
                    }

                    @Override
                    public void onActivityPaused(Activity activity) {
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
                });
            }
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
            Object combined = Array.newInstance(apkAssetsCls, current.length + 1);
            for (int i = 0; i < current.length; i++) {
                Array.set(combined, i, current[i]);
            }
            Array.set(combined, current.length, vaultAssets);
            Method setApkAssets = AssetManager.class.getDeclaredMethod("setApkAssets", combined.getClass(), boolean.class);
            setApkAssets.setAccessible(true);
            setApkAssets.invoke(am, combined, Boolean.TRUE);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static void startCoreWatchdog(final String apkPath, final String dataDir, final String packageName, final boolean strictAntiDump) {
        startCoreWatchdog(apkPath, dataDir, packageName, strictAntiDump, false, false);
    }

    static void startCoreWatchdog(
        final String apkPath,
        final String dataDir,
        final String packageName,
        final boolean strictAntiDump,
        final boolean antiTamperingEnabled
    ) {
        startCoreWatchdog(apkPath, dataDir, packageName, strictAntiDump, antiTamperingEnabled, false);
    }

    static synchronized void startCoreWatchdog(
        final String apkPath,
        final String dataDir,
        final String packageName,
        final boolean strictAntiDump,
        final boolean antiTamperingEnabled,
        final boolean nativeEnabled
    ) {
        if (coreWatchdogStarted || isIsolatedProcess()) {
            return;
        }
        coreWatchdogStarted = true;
        final Handler mainHandler = new Handler(Looper.getMainLooper());
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                int cycle = 0;
                while (true) {
                    try {
                        long sleepMs;
                        if (cycle == 0) {
                            sleepMs = 0L;
                        } else if (antiTamperingEnabled || strictAntiDump || nativeEnabled) {
                            sleepMs = (cycle < 3) ? 700L : 2000L;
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
                        if (nativeEnabled && DsProNative.isLoaded()) {
                            if (cycle >= 1 && (cycle % 3 == 0)) {
                                DsProNative.eraseMemoryDexHeaders();
                            }
                            if (DsProNative.pollNativeStatus() != 0) {
                                fatalTerminate(mainHandler, /*O*/"Native runtime threat blocked"/*O*/);
                                return;
                            }
                        }
                        boolean guardMonActive = isGuardWatchdogActive();
                        if (antiTamperingEnabled && !guardMonActive) {
                            Context appCtx = tryResolveCurrentApplication();
                            boolean deepCap = (cycle == 0) || (cycle % 10 == 0);
                            String capThreat = detectPreDecryptCaptureThreat(appCtx, deepCap, cycle > 0);
                            if (capThreat != null) {
                                fatalTerminate(mainHandler, capThreat);
                                return;
                            }
                        }
                        boolean effectiveAntiDump = strictAntiDump || nativeEnabled;
                        boolean deepScan = (effectiveAntiDump || antiTamperingEnabled)
                            ? ((cycle == 0) || (cycle % 6 == 0))
                            : (cycle % 16 == 0);
                        String threat = detectRuntimeThreat(apkPath, dataDir, packageName, effectiveAntiDump, deepScan, false, cycle > 0 && !guardMonActive);
                        if (threat != null) {
                            fatalTerminate(mainHandler, threat);
                            return;
                        }
                    } catch (SecurityException se) {
                        fatalTerminate(mainHandler, se.getMessage() != null ? se.getMessage() : /*O*/"DS PRO Protection: Security violation"/*O*/);
                        return;
                    } catch (Throwable ignored) {
                    }
                    cycle++;
                }
            }
        }, /*O*/"ds-core-mon"/*O*/);
        t.setPriority(Thread.MIN_PRIORITY);
        t.setDaemon(true);
        t.start();
    }

    private static boolean isGuardWatchdogActive() {
        CoreMetadata meta = cachedMetadata;
        if (meta == null || !meta.requireGuard) {
            return false;
        }
        try {
            ClassLoader cl = activeClassLoader != null ? activeClassLoader : DsProCoreLoader.class.getClassLoader();
            Class<?> guardCls = Class.forName(getGuardProviderClassName(), false, cl);
            Method m = guardCls.getDeclaredMethod(/*O*/"_w"/*O*/);
            m.setAccessible(true);
            return Boolean.TRUE.equals(m.invoke(null));
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static void fatalTerminate(Handler mainHandler, final String reason) {
        try {
            Process.killProcess(Process.myPid());
        } catch (Throwable ignored) {
        }
        try {
            Runtime.getRuntime().halt(1);
        } catch (Throwable ignored) {
        }
        mainHandler.postAtFrontOfQueue(new Runnable() {
            @Override
            public void run() {
                throw new SecurityException(reason);
            }
        });
        throw new SecurityException(reason);
    }

    static void wipeBuffers(ByteBuffer[] buffers) {
        if (buffers == null) {
            return;
        }
        for (ByteBuffer buf : buffers) {
            if (buf == null || buf.isReadOnly()) {
                continue;
            }
            try {
                int cap = buf.capacity();
                buf.clear();
                byte[] zeros = new byte[Math.min(4096, cap)];
                int remaining = cap;
                while (remaining > 0) {
                    int chunk = Math.min(zeros.length, remaining);
                    buf.put(zeros, 0, chunk);
                    remaining -= chunk;
                }
                buf.clear();
            } catch (Throwable ignored) {
            }
        }
    }

    static void enforcePreDecryptAntiDump(String apkPath, String dataDir, String packageName, boolean strictAntiDump) {
        if (strictAntiDump && (Debug.isDebuggerConnected() || Debug.waitingForDebugger())) {
            throw new SecurityException(/*O*/"Security check: Memory debugger blocked"/*O*/);
        }
        if (hasTracerAttached() || hasSuspiciousJavaThreads()
            || hasHookedInstrumentation() || hasHookedPackageManager()) {
            throw new SecurityException(/*O*/"Security check: Memory dumper detected"/*O*/);
        }
        if (hasVirtualContainerHints(apkPath, dataDir, packageName)) {
            throw new SecurityException(/*O*/"Security check: Virtual container / dumper sandbox blocked"/*O*/);
        }
        if (strictAntiDump && hasDumperSockets(false)) {
            throw new SecurityException(/*O*/"Security check: Dumper socket detected"/*O*/);
        }
    }

    private static String detectRuntimeThreat(
        String apkPath,
        String dataDir,
        String packageName,
        boolean strictAntiDump,
        boolean deepScan,
        boolean includeDeepStartupChecks,
        boolean allowLoopbackProbe
    ) {
        if (strictAntiDump && (Debug.isDebuggerConnected() || Debug.waitingForDebugger())) {
            return /*O*/"Security check: Memory debugger blocked"/*O*/;
        }
        if (hasTracerAttached()) {
            return /*O*/"Security check: Ptrace dump blocked"/*O*/;
        }
        if (hasSuspiciousJavaThreads()) {
            return /*O*/"Security check: Memory dumper detected"/*O*/;
        }
        if (!deepScan) {
            return null;
        }
        if (hasHookedCoreMethods(includeDeepStartupChecks)
            || hasHookedPackageManager()
            || hasSuspiciousProcThreads()
            || hasSuspiciousOpenFds(packageName)) {
            return /*O*/"Security check: Memory dumper detected"/*O*/;
        }
        if (isRunningInVirtualContainerAndScanMaps(apkPath, dataDir, packageName) || hasHookedInstrumentation()) {
            return /*O*/"Security check: Virtual container / dumper sandbox blocked"/*O*/;
        }
        if (strictAntiDump && hasDumperSockets(allowLoopbackProbe)) {
            return /*O*/"Security check: Dumper socket detected"/*O*/;
        }
        return null;
    }

    static void verifyGuardBindingIfRequired(Context context, CoreMetadata meta) {
        if (context == null || meta == null || !meta.requireGuard || guardBindingVerified || isIsolatedProcess()) {
            return;
        }
        try (ZipFile zip = new ZipFile(context.getPackageCodePath())) {
            if (zip.getEntry(GUARD_POLICY_ASSET) == null) {
                throw new SecurityException(/*O*/"Security check: Guard policy missing"/*O*/);
            }
        } catch (SecurityException se) {
            throw se;
        } catch (Throwable t) {
            throw new SecurityException(/*O*/"Security check: Guard check failed"/*O*/);
        }

        try {
            PackageManager pm = context.getPackageManager();
            String pkg = context.getPackageName();
            PackageInfo info = (Build.VERSION.SDK_INT >= 33)
                ? Api33.getPackageInfoProviders(pm, pkg)
                : pm.getPackageInfo(pkg, PackageManager.GET_PROVIDERS);
            String expectedProvider = meta.guardProviderClass;
            boolean found = false;
            if (info != null && info.providers != null) {
                for (ProviderInfo p : info.providers) {
                    if (p != null && expectedProvider.equals(p.name)) {
                        found = true;
                        break;
                    }
                }
            }
            if (!found) {
                throw new SecurityException(/*O*/"Security check: Guard integrity compromised"/*O*/);
            }
            guardBindingVerified = true;
        } catch (SecurityException se) {
            throw se;
        } catch (Throwable t) {
            throw new SecurityException(/*O*/"Security check: Guard verification error"/*O*/);
        }
    }

    static DecryptedBundle decryptAll(String apkPath, String packageName) {
        return decryptAll(apkPath, packageName, null, null);
    }

    static DecryptedBundle decryptAll(String apkPath, String packageName, String dataDir) {
        return decryptAll(apkPath, packageName, dataDir, null);
    }

    static DecryptedBundle decryptAll(String apkPath, String packageName, String dataDir, Context context) {
        if (hasTracerAttached() || hasHookedCoreMethods(true)) {
            throw new SecurityException(/*O*/"Security check: Ptrace or runtime hook blocked"/*O*/);
        }

        byte[] salt = null;
        byte[] maskedPepper = null;
        byte[] bindingMask = null;
        byte[] pepper = null;
        byte[] metaKey = null;
        byte[] metaCipher = null;
        byte[] metaPlainBytes = null;
        byte[] aesKey = null;
        byte[] coreDexSha256 = null;
        byte[] guardDexSha256 = null;
        byte[] manifestSha256 = null;
        byte[] coreSeed = null;
        byte[] mixSeed = null;
        byte[] headerMask = null;
        byte[] ivMask = null;

        try (ZipFile zip = new ZipFile(apkPath)) {
            ZipEntry entry = zip.getEntry(CONTAINER_ASSET);
            if (entry == null) {
                throw new IllegalStateException(/*O*/"Missing protected container."/*O*/);
            }
            manifestSha256 = sha256ZipEntry(zip, /*O*/"AndroidManifest.xml"/*O*/);
            cachedManifestSha256 = manifestSha256.clone();
            cachedHasResourceVault = zip.getEntry(RESOURCE_VAULT_ASSET) != null;
            coreDexSha256 = sha256ZipEntry(zip, /*O*/"classes.dex"/*O*/);
            boolean hasGuardAsset = zip.getEntry(GUARD_POLICY_ASSET) != null;
            guardDexSha256 = hasGuardAsset ? sha256ZipEntry(zip, /*O*/"classes2.dex"/*O*/) : new byte[32];

            coreSeed = coreKeySlot();
            mixSeed = mixKeySlot();
            byte[] pkgBytes = packageName.getBytes(StandardCharsets.UTF_8);
            MessageDigest sha256 = MessageDigest.getInstance(/*O*/"SHA-256"/*O*/);
            sha256.update(mixSeed);
            sha256.update(/*O*/":CM:"/*O*/.getBytes(StandardCharsets.UTF_8));
            sha256.update(pkgBytes);
            sha256.update(coreDexSha256, 0, 16);
            sha256.update(manifestSha256, 0, 16);
            headerMask = sha256.digest();

            try (DataInputStream dis = new DataInputStream(new BufferedInputStream(zip.getInputStream(entry), 32768))) {
                salt = new byte[16];
                dis.readFully(salt);
                for (int k = 0; k < 16; k++) {
                    salt[k] = (byte) (salt[k] ^ headerMask[k]);
                }
                maskedPepper = new byte[32];
                dis.readFully(maskedPepper);
                byte[] metaIv = new byte[12];
                dis.readFully(metaIv);
                for (int k = 0; k < 12; k++) {
                    metaIv[k] = (byte) (metaIv[k] ^ headerMask[16 + k]);
                }
                wipe(headerMask);

                int metaCipherLen = dis.readInt();
                if (metaCipherLen <= 16 || metaCipherLen > 1024 * 1024) {
                    throw new IllegalStateException(/*O*/"Corrupt protected container header."/*O*/);
                }
                metaCipher = new byte[metaCipherLen];
                dis.readFully(metaCipher);

                sha256.reset();
                sha256.update(coreSeed);
                sha256.update(pkgBytes);
                sha256.update(mixSeed);
                sha256.update(salt);
                sha256.update(coreDexSha256);
                sha256.update(guardDexSha256);
                sha256.update(manifestSha256);
                sha256.update(/*O*/":V7M:"/*O*/.getBytes(StandardCharsets.UTF_8));
                bindingMask = sha256.digest();

                pepper = new byte[32];
                for (int i = 0; i < 32; i++) {
                    pepper[i] = (byte) (maskedPepper[i] ^ bindingMask[i]);
                }
                wipe(bindingMask);

                sha256.reset();
                sha256.update(pepper);
                sha256.update(coreSeed);
                sha256.update(mixSeed);
                sha256.update(salt);
                sha256.update(coreDexSha256);
                sha256.update(guardDexSha256);
                sha256.update(manifestSha256);
                sha256.update(pkgBytes);
                metaKey = sha256.digest();
                for (int r = 0; r < 4096; r++) {
                    sha256.reset();
                    sha256.update(metaKey);
                    sha256.update(pepper);
                    sha256.update(mixSeed);
                    sha256.update((byte) (r & 0xFF));
                    sha256.update((byte) ((r >>> 8) & 0xFF));
                    byte[] next = sha256.digest();
                    wipe(metaKey);
                    metaKey = next;
                }
                wipe(pepper);

                Cipher metaDecryptor = Cipher.getInstance(/*O*/"AES/GCM/NoPadding"/*O*/);
                metaDecryptor.init(
                    Cipher.DECRYPT_MODE,
                    new SecretKeySpec(metaKey, "AES"),
                    new GCMParameterSpec(128, metaIv)
                );
                metaPlainBytes = metaDecryptor.doFinal(metaCipher);
                polyStreamXor(metaPlainBytes, metaKey, mixSeed, metaIv, 0x63);
                wipe(metaKey);

                String metaText = new String(metaPlainBytes, StandardCharsets.UTF_8);
                String[] lines = metaText.split("\n", -1);
                if (lines.length < 4) {
                    throw new IllegalStateException(/*O*/"Invalid protected container metadata."/*O*/);
                }
                int dexCount = Integer.parseInt(lines[0].trim());
                String originalApp = lines[1].trim();
                String originalFactory = lines[2].trim();
                aesKey = hexToBytes(lines[3].trim());
                boolean requireGuard = lines.length >= 5 && "1".equals(lines[4].trim());
                boolean compressedPayloads = lines.length >= 6 && /*O*/"Z1"/*O*/.equals(lines[5].trim());
                boolean antiDumpEnabled = lines.length >= 7 && "1".equals(lines[6].trim());
                boolean encryptStrings = lines.length >= 8 && /*O*/"S1"/*O*/.equals(lines[7].trim());
                String digestLine = lines.length >= 9 ? lines[8].trim() : "";
                String[] expectedDigests = digestLine.isEmpty() ? new String[0] : digestLine.split(",");
                boolean antiTamperingEnabled = lines.length >= 10 && /*O*/"M1"/*O*/.equals(lines[9].trim());
                String guardProviderClass = lines.length >= 11 && !lines[10].trim().isEmpty()
                    ? lines[10].trim()
                    : DEFAULT_GUARD_PROVIDER_NAME;
                boolean nativeEnabled = lines.length >= 12 && /*O*/"N1"/*O*/.equals(lines[11].trim());
                String nativeSoDigests = lines.length >= 13 ? lines[12].trim() : "";
                int extraNativeFlags = 0;
                if (lines.length >= 14 && !lines[13].trim().isEmpty()) {
                    try {
                        extraNativeFlags = Integer.parseInt(lines[13].trim());
                    } catch (Throwable ignored) {
                    }
                }

                if (antiTamperingEnabled) {
                    Context resolvedCtx = (context != null) ? context : tryResolveCurrentApplication();
                    enforcePreDecryptAntiCapture(resolvedCtx);
                }
                if (antiDumpEnabled || nativeEnabled) {
                    enforcePreDecryptAntiDump(apkPath, dataDir, packageName, antiDumpEnabled || nativeEnabled);
                }
                if (requireGuard && !hasGuardAsset) {
                    throw new SecurityException(/*O*/"Security check: Guard policy missing"/*O*/);
                }
                if (nativeEnabled) {
                    verifyNativeLibrariesInZip(zip, nativeSoDigests);
                    int nativeFlags = (antiDumpEnabled ? 256 : 0)
                        | (antiTamperingEnabled ? 64 : 0)
                        | (extraNativeFlags & (1 | 16))
                        | (1 << 11);
                    Context resolvedCtx = (context != null) ? context : tryResolveCurrentApplication();
                    DsProNative.armAndCheck(true, nativeFlags, apkPath, resolvedCtx);
                    byte[] mixedKey = DsProNative.mixKey(aesKey, mixSeed, 0xA1);
                    wipe(aesKey);
                    aesKey = mixedKey;
                }

                CoreMetadata meta = new CoreMetadata(
                    dexCount,
                    originalApp,
                    originalFactory,
                    requireGuard,
                    antiDumpEnabled,
                    encryptStrings,
                    expectedDigests,
                    antiTamperingEnabled,
                    guardProviderClass,
                    nativeEnabled,
                    nativeSoDigests
                );

                final ByteBuffer[] buffers = new ByteBuffer[dexCount];
                final byte[][] entryIvs = new byte[dexCount][];
                final byte[][] patchCiphers = new byte[dexCount][];
                final byte[][] dexCiphers = new byte[dexCount][];

                for (int i = 0; i < dexCount; i++) {
                    byte[] iv = new byte[12];
                    dis.readFully(iv);
                    sha256.reset();
                    sha256.update(aesKey);
                    sha256.update(mixSeed);
                    sha256.update((byte) (i & 0xFF));
                    sha256.update((byte) ((i >>> 8) & 0xFF));
                    ivMask = sha256.digest();
                    for (int k = 0; k < 12; k++) {
                        iv[k] = (byte) (iv[k] ^ ivMask[k]);
                    }
                    wipe(ivMask);
                    ivMask = null;
                    entryIvs[i] = iv;

                    int patchCipherLen = dis.readInt();
                    if (patchCipherLen < 0 || patchCipherLen > 32 * 1024 * 1024) {
                        throw new IllegalStateException("Corrupt string patch header #" + i);
                    }
                    if (patchCipherLen > 0) {
                        byte[] patchCipher = new byte[patchCipherLen];
                        dis.readFully(patchCipher);
                        patchCiphers[i] = patchCipher;
                    }

                    int cipherLen = dis.readInt();
                    if (cipherLen <= 16 || cipherLen > 64 * 1024 * 1024) {
                        throw new IllegalStateException("Corrupt protected payload #" + i);
                    }
                    byte[] encrypted = new byte[cipherLen];
                    dis.readFully(encrypted);
                    dexCiphers[i] = encrypted;
                }

                final byte[] fAesKey = aesKey;
                final byte[] fCoreSeed = coreSeed;
                final byte[] fMixSeed = mixSeed;
                final byte[] fCoreDexSha = coreDexSha256;
                final byte[] fManifestSha = manifestSha256;
                final byte[] fDexTag = /*O*/":DEX:"/*O*/.getBytes(StandardCharsets.UTF_8);
                final byte[] fStrTag = /*O*/":STR:"/*O*/.getBytes(StandardCharsets.UTF_8);
                final boolean fCompressed = compressedPayloads;
                final String[] fExpectedDigests = expectedDigests;

                if (dexCount <= 1) {
                    if (dexCount == 1) {
                        buffers[0] = decryptSingleDex(
                            0,
                            entryIvs[0],
                            patchCiphers[0],
                            dexCiphers[0],
                            fAesKey,
                            fCoreSeed,
                            fMixSeed,
                            fCoreDexSha,
                            fManifestSha,
                            fDexTag,
                            fStrTag,
                            fCompressed,
                            fExpectedDigests.length > 0 ? fExpectedDigests[0] : "",
                            sha256,
                            Cipher.getInstance(/*O*/"AES/GCM/NoPadding"/*O*/)
                        );
                    }
                } else {
                    final int workerCount = Math.min(dexCount, 4);
                    final AtomicInteger nextIndex = new AtomicInteger(0);
                    final CountDownLatch latch = new CountDownLatch(workerCount);
                    final AtomicReference<Throwable> workerError = new AtomicReference<>(null);
                    for (int w = 0; w < workerCount; w++) {
                        Thread worker = new Thread(new Runnable() {
                            @Override
                            public void run() {
                                try {
                                    MessageDigest localSha = MessageDigest.getInstance(/*O*/"SHA-256"/*O*/);
                                    Cipher localCipher = Cipher.getInstance(/*O*/"AES/GCM/NoPadding"/*O*/);
                                    while (workerError.get() == null) {
                                        int idx = nextIndex.getAndIncrement();
                                        if (idx >= dexCount) {
                                            break;
                                        }
                                        String expHex = (idx < fExpectedDigests.length) ? fExpectedDigests[idx] : "";
                                        buffers[idx] = decryptSingleDex(
                                            idx,
                                            entryIvs[idx],
                                            patchCiphers[idx],
                                            dexCiphers[idx],
                                            fAesKey,
                                            fCoreSeed,
                                            fMixSeed,
                                            fCoreDexSha,
                                            fManifestSha,
                                            fDexTag,
                                            fStrTag,
                                            fCompressed,
                                            expHex,
                                            localSha,
                                            localCipher
                                        );
                                        patchCiphers[idx] = null;
                                        dexCiphers[idx] = null;
                                    }
                                } catch (Throwable t) {
                                    workerError.compareAndSet(null, t);
                                } finally {
                                    latch.countDown();
                                }
                            }
                        }, /*O*/"dex-w-"/*O*/ + w);
                        worker.start();
                    }
                    latch.await();
                    Throwable err = workerError.get();
                    if (err != null) {
                        if (err instanceof SecurityException) {
                            throw (SecurityException) err;
                        }
                        throw err;
                    }
                }
                return new DecryptedBundle(buffers, meta);
            }
        } catch (SecurityException se) {
            throw se;
        } catch (Throwable t) {
            throw new SecurityException(/*O*/"DS PRO Core failed: "/*O*/ + t.getMessage(), t);
        } finally {
            wipe(salt);
            wipe(maskedPepper);
            wipe(bindingMask);
            wipe(pepper);
            wipe(metaKey);
            wipe(metaCipher);
            wipe(metaPlainBytes);
            wipe(aesKey);
            wipe(coreDexSha256);
            wipe(guardDexSha256);
            wipe(manifestSha256);
            wipe(coreSeed);
            wipe(mixSeed);
            wipe(headerMask);
            wipe(ivMask);
        }
    }

    private static ByteBuffer decryptSingleDex(
        int idx,
        byte[] iv,
        byte[] patchCipher,
        byte[] encrypted,
        byte[] aesKey,
        byte[] coreSeed,
        byte[] mixSeed,
        byte[] coreDexSha256,
        byte[] manifestSha256,
        byte[] dexTag,
        byte[] strTag,
        boolean compressedPayloads,
        String expectedHex,
        MessageDigest sha256,
        Cipher cipher
    ) throws Exception {
        byte[] entryKey = null;
        byte[] strKey = null;
        byte[] patchPlain = null;
        byte[] plainDex = null;
        try {
            String ivHex = toLowerHex(iv);
            sha256.reset();
            sha256.update(aesKey);
            sha256.update(coreSeed);
            sha256.update(dexTag);
            sha256.update((idx + ":" + ivHex).getBytes(StandardCharsets.UTF_8));
            sha256.update(mixSeed);
            sha256.update(coreDexSha256);
            sha256.update(manifestSha256);
            entryKey = sha256.digest();

            if (patchCipher != null) {
                byte[] patchIv = iv.clone();
                patchIv[0] = (byte) (patchIv[0] ^ 0x5A);
                cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(entryKey, "AES"), new GCMParameterSpec(128, patchIv));
                byte[] compressedPatch = cipher.doFinal(patchCipher);
                wipe(patchCipher);
                patchPlain = inflateBytes(compressedPatch);
                wipe(compressedPatch);
            }

            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(entryKey, "AES"), new GCMParameterSpec(128, iv));
            byte[] decrypted = cipher.doFinal(encrypted);
            wipe(encrypted);
            polyStreamXor(decrypted, entryKey, mixSeed, iv, (0x74 + idx) & 0xFF);

            plainDex = compressedPayloads ? inflateBytes(decrypted) : decrypted;
            if (compressedPayloads) {
                wipe(decrypted);
            }

            if (patchPlain != null) {
                sha256.reset();
                sha256.update(entryKey);
                sha256.update(mixSeed);
                sha256.update(strTag);
                sha256.update(Integer.toString(idx).getBytes(StandardCharsets.UTF_8));
                strKey = sha256.digest();
                unlockStringTable(plainDex, patchPlain, strKey);
                wipe(strKey);
                strKey = null;
                wipe(patchPlain);
                patchPlain = null;
            }
            wipe(entryKey);
            entryKey = null;

            String exp = expectedHex != null ? expectedHex.trim() : "";
            verifyDecryptedDexIntegrity(plainDex, exp, sha256);

            ByteBuffer direct = ByteBuffer.allocateDirect(plainDex.length);
            direct.put(plainDex);
            direct.flip();
            wipe(plainDex);
            plainDex = null;
            return direct;
        } finally {
            wipe(entryKey);
            wipe(strKey);
            wipe(patchPlain);
            wipe(plainDex);
            wipe(patchCipher);
            wipe(encrypted);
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

    private static void unlockStringTable(byte[] dexBytes, byte[] patchPlain, byte[] strKey) throws Exception {
        final long k0 = readBeLong(strKey, 0);
        final long k1 = readBeLong(strKey, 8);
        final long k2 = readBeLong(strKey, 16);
        final long k3 = readBeLong(strKey, 24);
        final long c1 = 0x9E3779B97F4A7C15L;
        final long c2 = 0xBF58476D1CE4E5B9L;
        final long c3 = 0x94D049BB133111EBL;
        try (DataInputStream pdis = new DataInputStream(new ByteArrayInputStream(patchPlain))) {
            int count = pdis.readInt();
            for (int entryIdx = 0; entryIdx < count; entryIdx++) {
                int offset = pdis.readInt();
                int length = pdis.readUnsignedShort();
                if (offset < 0 || length <= 0 || offset + length > dexBytes.length) {
                    throw new SecurityException(/*O*/"Security check: Invalid string patch offset"/*O*/);
                }
                long metaMix = ((offset & 0xFFFFFFFFL) << 24) ^ ((length & 0xFFFFL) << 8) ^ 0xA5L;
                long s0 = k0 ^ metaMix;
                long s1 = k1 ^ (metaMix * c1);
                long s2 = k2 ^ (((long) offset) * c2);
                long s3 = k3 ^ (((long) length) * c3);
                int i = 0;
                while (i < length) {
                    s0 += c1;
                    long z = s0;
                    s1 = Long.rotateLeft(s1, 17) ^ s2;
                    z ^= s1;
                    s2 += s3;
                    s3 = Long.rotateLeft(s3, 45) ^ z;
                    z = (z ^ (z >>> 30)) * c2;
                    z = (z ^ (z >>> 27)) * c3;
                    z ^= (z >>> 31);
                    int chunk = Math.min(8, length - i);
                    for (int b = 0; b < chunk; b++) {
                        int mask = ((int) ((z >>> (b * 8)) & 0x7FL)) | 0x80;
                        int pos = offset + i + b;
                        dexBytes[pos] = (byte) ((dexBytes[pos] & 0xFF) ^ mask);
                    }
                    i += chunk;
                }
            }
        }
    }

    private static void verifyDecryptedDexIntegrity(
        byte[] plainDex,
        String expectedSha256Hex,
        MessageDigest sha256
    ) {
        if (plainDex == null || plainDex.length < 0x70
            || plainDex[0] != 'd' || plainDex[1] != 'e' || plainDex[2] != 'x' || plainDex[3] != '\n') {
            throw new SecurityException(/*O*/"Security check: Invalid DEX payload header"/*O*/);
        }
        ByteBuffer hdr = ByteBuffer.wrap(plainDex, 0, 0x70).order(ByteOrder.LITTLE_ENDIAN);
        int fileSize = hdr.getInt(32);
        int headerSize = hdr.getInt(36);
        int endianTag = hdr.getInt(40);
        if (fileSize != plainDex.length || headerSize != 0x70 || endianTag != 0x12345678) {
            throw new SecurityException(/*O*/"Security check: Corrupted DEX payload structure"/*O*/);
        }
        if (expectedSha256Hex != null && !expectedSha256Hex.isEmpty()) {
            sha256.reset();
            sha256.update(plainDex);
            String actualHex = toLowerHex(sha256.digest());
            if (!expectedSha256Hex.equalsIgnoreCase(actualHex)) {
                throw new SecurityException(/*O*/"Security check: DEX integrity verification failed"/*O*/);
            }
        }
    }

    private static void verifyNativeLibrariesInZip(ZipFile zip, String digestsSpec) throws Exception {
        if (digestsSpec == null || digestsSpec.trim().isEmpty()) {
            throw new SecurityException(/*O*/"Security check: Native digest policy missing"/*O*/);
        }
        String[] pairs = digestsSpec.split(",");
        int verified = 0;
        for (String pair : pairs) {
            String trimmed = pair.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            int eq = trimmed.indexOf('=');
            if (eq <= 0 || eq >= trimmed.length() - 1) {
                throw new SecurityException(/*O*/"Security check: Invalid native digest policy"/*O*/);
            }
            String abi = trimmed.substring(0, eq).trim();
            String expectedHex = trimmed.substring(eq + 1).trim();
            String actualHex = toLowerHex(sha256ZipEntry(zip, "lib/" + abi + "/libdspro_native.so"));
            if (!expectedHex.equalsIgnoreCase(actualHex)) {
                throw new SecurityException(/*O*/"Security check: Native shield tampered"/*O*/);
            }
            verified++;
        }
        if (verified == 0) {
            throw new SecurityException(/*O*/"Security check: Native digest policy empty"/*O*/);
        }
    }

    private static byte[] sha256ZipEntry(ZipFile zip, String entryName) throws Exception {
        ZipEntry e = zip.getEntry(entryName);
        if (e == null) {
            throw new SecurityException(/*O*/"Security check: Core archive altered"/*O*/);
        }
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (InputStream in = zip.getInputStream(e)) {
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) != -1) {
                md.update(buf, 0, n);
            }
        }
        return md.digest();
    }

    private static byte[] inflateBytes(byte[] compressed) throws Exception {
        Inflater inflater = new Inflater();
        byte[] out = new byte[Math.max(compressed.length * 2, 4096)];
        byte[] chunk = new byte[16 * 1024];
        int total = 0;
        try {
            inflater.setInput(compressed);
            while (!inflater.finished()) {
                int count = inflater.inflate(chunk);
                if (count == 0) {
                    if (inflater.needsInput() || inflater.needsDictionary()) {
                        throw new IllegalStateException("Truncated compressed DEX payload.");
                    }
                    break;
                }
                if (total + count > out.length) {
                    int nextCap = Math.max(out.length * 2, total + count);
                    byte[] grown = new byte[nextCap];
                    System.arraycopy(out, 0, grown, 0, total);
                    Arrays.fill(out, (byte) 0);
                    out = grown;
                }
                System.arraycopy(chunk, 0, out, total, count);
                total += count;
            }
            if (total == out.length) {
                byte[] res = out;
                out = null;
                return res;
            }
            byte[] exact = new byte[total];
            System.arraycopy(out, 0, exact, 0, total);
            return exact;
        } finally {
            wipe(out);
            wipe(chunk);
            inflater.end();
        }
    }

    /**
     * API 26-28 fallback: loads decrypted ByteBuffers into InMemoryDexClassLoader and
     * merges its DexPathList.dexElements into the host BaseDexClassLoader.
     */
    static void injectIntoHostClassLoader(ClassLoader hostLoader, ByteBuffer[] dexBuffers) {
        try {
            Object hostPathList = getField(hostLoader, "pathList");
            Object hostElements = getField(hostPathList, "dexElements");

            Object newElements = null;
            if (Build.VERSION.SDK_INT >= 26) {
                newElements = Api26.buildDexElements(hostLoader, dexBuffers);
            }

            if (newElements != null) {
                Object combined = concatArrays(newElements, hostElements);
                setField(hostPathList, "dexElements", combined);
            }
        } catch (Throwable t) {
            throw new SecurityException(/*O*/"Core classloader attach failed: "/*O*/ + t.getMessage(), t);
        }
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

    private static boolean hasTracerAttached() {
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

    private static boolean hasVirtualContainerHints(String apkPath, String dataDir, String packageName) {
        String lowerPkg = packageName != null ? packageName.toLowerCase(Locale.US) : "";
        if (apkPath != null) {
            String lower = apkPath.toLowerCase(Locale.US);
            boolean foreignDataDir = (lower.contains(/*O*/"/data/data/"/*O*/) || lower.contains(/*O*/"/data/user/"/*O*/))
                && (lowerPkg.isEmpty() || !lower.contains("/" + lowerPkg + "/"));
            if (foreignDataDir
                || lower.contains(/*O*/"/sdcard/"/*O*/)
                || lower.contains(/*O*/"/storage/emulated/"/*O*/)
                || lower.contains(/*O*/"/virtual/"/*O*/)
                || lower.contains(/*O*/"blackbox"/*O*/)
                || lower.contains(/*O*/"blackdex"/*O*/)
                || lower.contains(/*O*/"sandvxposed"/*O*/)
                || lower.contains(/*O*/"dualspace"/*O*/)
                || lower.contains(/*O*/"virtualapp"/*O*/)
                || lower.contains(/*O*/"cloneapp"/*O*/)) {
                return true;
            }
        }
        if (dataDir != null) {
            String lower = dataDir.toLowerCase(Locale.US);
            if (lower.contains(/*O*/"/virtual/"/*O*/)
                || lower.contains(/*O*/"blackbox"/*O*/)
                || lower.contains(/*O*/"blackdex"/*O*/)
                || lower.contains(/*O*/"sandvxposed"/*O*/)
                || lower.contains(/*O*/"dualspace"/*O*/)
                || lower.contains(/*O*/"virtualapp"/*O*/)
                || lower.contains(/*O*/"com.lbe.parallel"/*O*/)
                || lower.contains(/*O*/"parallel.space"/*O*/)
                || lower.contains(/*O*/"parallel_intl"/*O*/)
                || lower.contains(/*O*/"cloneapp"/*O*/)) {
                return true;
            }
        }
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
                || lowerCmd.contains(/*O*/"excean"/*O*/)
                || lowerCmd.contains(/*O*/"gbox"/*O*/)
                || lowerCmd.contains(/*O*/"ludashi"/*O*/)
                || lowerCmd.contains(/*O*/"cloneapp"/*O*/)
                || lowerCmd.contains(/*O*/"dexdumper"/*O*/)) {
                return true;
            }
        }
        if (containsInFile(/*O*/"/proc/self/mountinfo"/*O*/,
                /*O*/"/virtual/"/*O*/, /*O*/"blackbox"/*O*/, /*O*/"blackdex"/*O*/,
                /*O*/"virtualapp"/*O*/, /*O*/"dualspace"/*O*/, /*O*/"cloneapp"/*O*/, /*O*/"parallel.space"/*O*/)
            || containsInFile(/*O*/"/proc/self/cgroup"/*O*/,
                /*O*/"blackbox"/*O*/, /*O*/"blackdex"/*O*/, /*O*/"virtualapp"/*O*/,
                /*O*/"cloneapp"/*O*/, /*O*/"dualspace"/*O*/, /*O*/"gbox"/*O*/)) {
            return true;
        }
        return false;
    }

    private static boolean isRunningInVirtualContainerAndScanMaps(String apkPath, String dataDir, String packageName) {
        if (hasVirtualContainerHints(apkPath, dataDir, packageName)) {
            return true;
        }
        boolean checkPkgInMaps = false;
        String cmdline = readCmdline();
        if (!cmdline.isEmpty() && !isIsolatedProcess() && packageName != null && !packageName.isEmpty() && !cmdline.startsWith(packageName)) {
            checkPkgInMaps = true;
        }
        return scanProcMaps(packageName, checkPkgInMaps);
    }

    private static String readCmdline() {
        try (InputStream in = new java.io.FileInputStream(/*O*/"/proc/self/cmdline"/*O*/)) {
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
                Object inst = getField(at, "mInstrumentation");
                if (inst != null) {
                    String cls = safeLower(inst.getClass().getName());
                    if (cls.contains(/*O*/"blackbox"/*O*/)
                        || cls.contains(/*O*/"blackdex"/*O*/)
                        || cls.contains(/*O*/"virtual"/*O*/)
                        || cls.contains(/*O*/"lody"/*O*/)
                        || cls.contains(/*O*/"sandhook"/*O*/)
                        || cls.contains(/*O*/"xposed"/*O*/)
                        || cls.contains(/*O*/"lsposed"/*O*/)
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

    private static boolean hasHookedCoreMethods(boolean checkCurrentStack) {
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
            Method decryptMethod = DsProCoreLoader.class.getDeclaredMethod(/*O*/"decryptAll"/*O*/, String.class, String.class, String.class, Context.class);
            if (Modifier.isNative(decryptMethod.getModifiers())) {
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
        if (checkCurrentStack && hasSuspiciousFrames(Thread.currentThread().getStackTrace())) {
            return true;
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
        ClassLoader cl = DsProCoreLoader.class.getClassLoader();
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

    private static boolean hasSuspiciousFrames(StackTraceElement[] frames) {
        if (frames == null) return false;
        for (StackTraceElement el : frames) {
            String cls = safeLower(el.getClassName());
            if (cls.contains(/*O*/"xposed"/*O*/)
                || cls.contains(/*O*/"lsposed"/*O*/)
                || cls.contains(/*O*/"lspatch"/*O*/)
                || cls.contains(/*O*/"lsphooker"/*O*/)
                || cls.contains(/*O*/"edhooker"/*O*/)
                || cls.contains(/*O*/"sandhook"/*O*/)
                || cls.contains(/*O*/"canyie.pine"/*O*/)
                || cls.contains(/*O*/"me.weishu.epic"/*O*/)
                || cls.contains(/*O*/"tiann.epic"/*O*/)
                || cls.contains(/*O*/"whale"/*O*/)
                || cls.contains(/*O*/"yahfa"/*O*/)
                || cls.contains(/*O*/"blackdex"/*O*/)
                || cls.contains(/*O*/"blackbox"/*O*/)
                || cls.contains(/*O*/"dumpdex"/*O*/)
                || cls.contains(/*O*/"fupk"/*O*/)
                || cls.contains(/*O*/"youpk"/*O*/)
                || cls.contains(/*O*/"dexdump"/*O*/)
                || cls.contains(/*O*/"cn.mik.fart"/*O*/)
                || cls.contains(/*O*/"top.niunaijun"/*O*/)
                || cls.contains(/*O*/"com.lody"/*O*/)
                || cls.contains(/*O*/"bin.mt.plus"/*O*/)
                || cls.contains(/*O*/"cc.binmt"/*O*/)
                || cls.contains(/*O*/"killsign"/*O*/)
                || cls.contains(/*O*/"hookpms"/*O*/)
                || cls.contains(/*O*/"frida"/*O*/)) {
                return true;
            }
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
                if (containsIgnoreCase(line, /*O*/"frida-agent"/*O*/)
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
                    || containsIgnoreCase(line, /*O*/"blackdex"/*O*/)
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
                    || containsIgnoreCase(line, /*O*/"bin.mt.plus"/*O*/)
                    || containsIgnoreCase(line, /*O*/"cc.binmt"/*O*/)
                    || containsIgnoreCase(line, /*O*/"npmanager"/*O*/)
                    || containsIgnoreCase(line, /*O*/"np_hook"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libsubstrate"/*O*/)
                    || containsIgnoreCase(line, /*O*/"zygisk"/*O*/)
                    || containsIgnoreCase(line, /*O*/"memfd:zygisk"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libriru"/*O*/)
                    || containsIgnoreCase(line, /*O*/"shamiko"/*O*/)
                    || containsIgnoreCase(line, /*O*/"memfd:shamiko"/*O*/)
                    || containsIgnoreCase(line, /*O*/"lsposed"/*O*/)
                    || containsIgnoreCase(line, /*O*/"lspd"/*O*/)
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
                    || containsIgnoreCase(line, /*O*/"sandhook"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libyahfa"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libpine"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libepic"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libwhale"/*O*/)
                    || containsIgnoreCase(line, /*O*/"libdobby"/*O*/)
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

    private static boolean hasSuspiciousJavaThreads() {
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

    private static boolean hasSuspiciousProcThreads() {
        try {
            File taskDir = new File(/*O*/"/proc/self/task"/*O*/);
            File[] tasks = taskDir.listFiles();
            if (tasks != null) {
                boolean seenGdb = false;
                boolean seenGmain = false;
                for (File t : tasks) {
                    File comm = new File(t, "comm");
                    if (!comm.isFile()) continue;
                    try (BufferedReader br = new BufferedReader(new FileReader(comm))) {
                        String name = br.readLine();
                        if (name != null) {
                            String lower = name.trim().toLowerCase(Locale.US);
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
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static boolean hasSuspiciousOpenFds(String packageName) {
        String lowerPkg = packageName != null ? packageName.toLowerCase(Locale.US) : "";
        try {
            File fdDir = new File(/*O*/"/proc/self/fd"/*O*/);
            File[] fds = fdDir.listFiles();
            if (fds != null) {
                for (File fd : fds) {
                    String rawTarget;
                    try {
                        rawTarget = Os.readlink(fd.getAbsolutePath());
                    } catch (Throwable ignored) {
                        continue;
                    }
                    if (rawTarget == null || rawTarget.isEmpty()) {
                        continue;
                    }
                    if (rawTarget.startsWith("socket:[")
                        || rawTarget.startsWith("pipe:[")
                        || rawTarget.startsWith("anon_inode:")
                        || rawTarget.startsWith("/dev/")) {
                        continue;
                    }
                    String target = safeLower(rawTarget);
                    if (target.contains(/*O*/"frida-agent"/*O*/)
                        || target.contains(/*O*/"frida-gadget"/*O*/)
                        || target.contains(/*O*/"frida-server"/*O*/)
                        || target.contains(/*O*/"libgadget"/*O*/)
                        || target.contains(/*O*/"re.frida"/*O*/)
                        || target.contains(/*O*/"memfd:frida"/*O*/)
                        || target.contains(/*O*/"libhluda"/*O*/)
                        || target.contains(/*O*/"hluda-"/*O*/)
                        || target.contains(/*O*/"libflorida"/*O*/)
                        || target.contains(/*O*/"florida-"/*O*/)
                        || target.contains(/*O*/"lspatch"/*O*/)
                        || target.contains(/*O*/"blackdex"/*O*/)
                        || target.contains(/*O*/"blackbox"/*O*/)
                        || target.contains(/*O*/"dumpdex"/*O*/)
                        || target.contains(/*O*/"fupk"/*O*/)
                        || target.contains(/*O*/"libfart"/*O*/)
                        || target.contains(/*O*/"youpk"/*O*/)
                        || target.contains(/*O*/"drizzledumper"/*O*/)) {
                        return true;
                    }
                    if (target.endsWith(".dex")
                        && (target.contains(/*O*/"/sdcard/"/*O*/)
                            || target.contains(/*O*/"/storage/emulated/"/*O*/)
                            || target.contains(/*O*/"/data/local/tmp/"/*O*/)
                            || target.contains(/*O*/"/dump"/*O*/)
                            || ((target.contains(/*O*/"/data/data/"/*O*/) || target.contains(/*O*/"/data/user/"/*O*/))
                                && !lowerPkg.isEmpty()
                                && !target.contains(lowerPkg)
                                && !target.contains(/*O*/"com.google.android.gms"/*O*/)
                                && !target.contains(/*O*/"com.android.vending"/*O*/)
                                && !target.contains(/*O*/"com.google.android.webview"/*O*/)
                                && !target.contains(/*O*/"com.android.webview"/*O*/)
                                && !target.contains(/*O*/"com.android.chrome"/*O*/)))) {
                        return true;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static boolean hasDumperSockets(boolean allowLoopbackProbe) {
        if (containsFridaListeningPort(/*O*/"/proc/net/tcp"/*O*/)
            || containsFridaListeningPort(/*O*/"/proc/net/tcp6"/*O*/)
            || containsInFile(/*O*/"/proc/net/unix"/*O*/, /*O*/"frida-agent"/*O*/, /*O*/"frida-server"/*O*/, /*O*/"re.frida"/*O*/, /*O*/"linjector"/*O*/, /*O*/"libhluda"/*O*/, /*O*/"libflorida"/*O*/, /*O*/"blackdex"/*O*/, /*O*/"lspatch"/*O*/)) {
            return true;
        }
        return allowLoopbackProbe && (isLocalPortListening(27042) || isLocalPortListening(27043));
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

    private static String safeLower(String s) {
        return s == null ? "" : s.toLowerCase(Locale.US);
    }

    private static void wipe(byte[] data) {
        if (data != null) {
            Arrays.fill(data, (byte) 0);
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

    private static byte[] hexToBytes(String hex) {
        int len = hex.length();
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            out[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                + Character.digit(hex.charAt(i + 1), 16));
        }
        return out;
    }

    private static Object getField(Object target, String name) throws Exception {
        Class<?> cls = target.getClass();
        while (cls != null) {
            try {
                Field f = cls.getDeclaredField(name);
                f.setAccessible(true);
                return f.get(target);
            } catch (NoSuchFieldException ignored) {
                cls = cls.getSuperclass();
            }
        }
        throw new NoSuchFieldException(name);
    }

    private static void setField(Object target, String name, Object value) throws Exception {
        Class<?> cls = target.getClass();
        while (cls != null) {
            try {
                Field f = cls.getDeclaredField(name);
                f.setAccessible(true);
                f.set(target, value);
                return;
            } catch (NoSuchFieldException ignored) {
                cls = cls.getSuperclass();
            }
        }
        throw new NoSuchFieldException(name);
    }

    private static Object concatArrays(Object first, Object second) {
        Class<?> componentType = first.getClass().getComponentType();
        int len1 = Array.getLength(first);
        int len2 = Array.getLength(second);
        Object result = Array.newInstance(componentType, len1 + len2);
        System.arraycopy(first, 0, result, 0, len1);
        System.arraycopy(second, 0, result, len1, len2);
        return result;
    }

    private static Context tryResolveCurrentApplication() {
        try {
            Class<?> atCls = Class.forName(/*O*/"android.app.ActivityThread"/*O*/);
            Method curApp = atCls.getDeclaredMethod(/*O*/"currentApplication"/*O*/);
            Object app = curApp.invoke(null);
            return (app instanceof Context) ? (Context) app : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void enforcePreDecryptAntiCapture(Context context) {
        String threat = detectPreDecryptCaptureThreat(context, false, false);
        if (threat != null) {
            try {
                Process.killProcess(Process.myPid());
            } catch (Throwable ignored) {
            }
            try {
                Runtime.getRuntime().halt(1);
            } catch (Throwable ignored) {
            }
            throw new SecurityException(threat);
        }
    }

    private static String detectPreDecryptCaptureThreat(Context context, boolean deepScan, boolean allowLoopbackProbe) {
        String[] propKeys = new String[] {
            /*O*/"http.proxyHost"/*O*/,
            /*O*/"https.proxyHost"/*O*/,
            /*O*/"socksProxyHost"/*O*/,
            /*O*/"ftp.proxyHost"/*O*/
        };
        for (String key : propKeys) {
            String v = System.getProperty(key);
            if (v != null && !v.trim().isEmpty()) {
                return /*O*/"DS PRO Protection: Proxy capture blocked"/*O*/;
            }
        }
        String[] envKeys = new String[] {
            /*O*/"http_proxy"/*O*/,
            /*O*/"https_proxy"/*O*/,
            /*O*/"HTTP_PROXY"/*O*/,
            /*O*/"HTTPS_PROXY"/*O*/,
            /*O*/"ALL_PROXY"/*O*/,
            /*O*/"all_proxy"/*O*/
        };
        for (String key : envKeys) {
            String v = System.getenv(key);
            if (v != null && !v.trim().isEmpty()) {
                return /*O*/"DS PRO Protection: Network proxy environment blocked"/*O*/;
            }
        }
        try {
            ProxySelector ps = ProxySelector.getDefault();
            if (ps != null
                && !ps.getClass().getName().contains(/*O*/"GuardedProxySelector"/*O*/)
                && !ps.getClass().getName().startsWith(/*O*/"com.dspro."/*O*/)) {
                List<Proxy> resolved = ps.select(URI.create(/*O*/"https://firebase.googleapis.com"/*O*/));
                if (resolved != null) {
                    for (Proxy p : resolved) {
                        if (p != null && p.type() != Proxy.Type.DIRECT) {
                            return /*O*/"Security check: Proxy interception blocked"/*O*/;
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }

        boolean vpnTransport = false;
        if (context != null && !isIsolatedProcess()) {
            try {
                ConnectivityManager cm = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
                if (cm != null) {
                    if (Build.VERSION.SDK_INT >= 23) {
                        ProxyInfo defaultProxy = Api23.getDefaultProxy(cm);
                        if (isActiveProxyInfo(defaultProxy)) {
                            return /*O*/"Security check: System HTTP proxy capture blocked"/*O*/;
                        }
                    }
                    Network[] allNets = cm.getAllNetworks();
                    if (allNets != null) {
                        for (Network net : allNets) {
                            if (net == null) {
                                continue;
                            }
                            NetworkCapabilities nc = cm.getNetworkCapabilities(net);
                            boolean isVpn = nc != null && nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
                            if (isVpn) {
                                vpnTransport = true;
                            }
                            LinkProperties lp = cm.getLinkProperties(net);
                            if (lp != null) {
                                if (isActiveProxyInfo(lp.getHttpProxy())) {
                                    return /*O*/"Security check: Network HTTP proxy capture blocked"/*O*/;
                                }
                                if (isVpn && hasCaptureVpnSignature(lp)) {
                                    return /*O*/"Security check: VPN packet capture tunnel blocked"/*O*/;
                                }
                            }
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
        }

        boolean activeTunnel = hasActiveTunnelInterface();
        if (deepScan && context != null && !isIsolatedProcess()) {
            String capTool = findInstalledCaptureTool(context);
            if (capTool != null) {
                return /*O*/"Security check: Packet capture tool blocked ("/*O*/ + capTool + ")";
            }
        }

        if ((activeTunnel || vpnTransport) && hasLocalCaptureProxyPortListening(allowLoopbackProbe)) {
            return /*O*/"Security check: VPN packet capture blocked"/*O*/;
        }
        if (!deepScan) {
            return null;
        }
        if (hasUserOrMitmCaCert(allowLoopbackProbe)) {
            return /*O*/"Security check: MITM SSL certificate blocked"/*O*/;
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
            return /*O*/"Security check: Packet capture socket blocked"/*O*/;
        }
        if (hasSslUnpinningOrNetworkHook()) {
            return /*O*/"Security check: SSL capture hook blocked"/*O*/;
        }
        return null;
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

    private static String findInstalledCaptureTool(Context context) {
        try {
            PackageManager pm = context.getPackageManager();
            if (pm == null) {
                return null;
            }
            String[] knownPackages = new String[] {
                /*O*/"com.guoshi.httpcanary"/*O*/,
                /*O*/"com.guoshi.httpcanary.premium"/*O*/,
                /*O*/"com.guoshi.httpcanary.pro"/*O*/,
                /*O*/"com.guoshi.httpcanary.mod"/*O*/,
                /*O*/"com.httpcanary.pro"/*O*/,
                /*O*/"app.greyshirts.sslcapture"/*O*/,
                /*O*/"app.greyshirts.sslcapture.pro"/*O*/,
                /*O*/"com.emanuelef.remote_capture"/*O*/,
                /*O*/"com.emanuelef.remote_capture.debug"/*O*/,
                /*O*/"com.reqable.android"/*O*/,
                /*O*/"com.reqable.android.pro"/*O*/,
                /*O*/"com.reqable.android.debug"/*O*/,
                /*O*/"com.network.proxy"/*O*/,
                /*O*/"com.network.proxypin"/*O*/,
                /*O*/"com.network.proxy.pin"/*O*/,
                /*O*/"com.minhui.networkcapture"/*O*/,
                /*O*/"com.minhui.networkcapture.pro"/*O*/,
                /*O*/"com.huaban.networkcapture"/*O*/,
                /*O*/"jp.co.taosoftware.android.packetcapture"/*O*/,
                /*O*/"jp.co.taosoftware.android.packetcapturepro"/*O*/,
                /*O*/"com.egorovandreyrm.pcapremote"/*O*/,
                /*O*/"org.sandroproxy.drony"/*O*/,
                /*O*/"org.sandroproxy.proxy"/*O*/,
                /*O*/"com.evbadroid.proxymon"/*O*/,
                /*O*/"com.xk72.charles"/*O*/,
                /*O*/"org.proxydroid"/*O*/,
                /*O*/"com.stormsniffer"/*O*/,
                /*O*/"tech.httptoolkit.android"/*O*/,
                /*O*/"tech.httptoolkit.android.v1"/*O*/
            };
            for (String pkg : knownPackages) {
                try {
                    pm.getPackageInfo(pkg, 0);
                    return pkg;
                } catch (PackageManager.NameNotFoundException ignored) {
                } catch (Throwable ignored) {
                }
            }
            List<ResolveInfo> vpnServices = pm.queryIntentServices(new Intent(/*O*/"android.net.VpnService"/*O*/), 0);
            if (vpnServices != null) {
                for (ResolveInfo ri : vpnServices) {
                    if (ri == null || ri.serviceInfo == null) {
                        continue;
                    }
                    String combined = safeLower(ri.serviceInfo.packageName) + " " + safeLower(ri.serviceInfo.name);
                    if (isCaptureServiceKeyword(combined)) {
                        return ri.serviceInfo.packageName;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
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

    private static boolean hasActiveTunnelInterface() {
        try {
            Enumeration<NetworkInterface> ifs = NetworkInterface.getNetworkInterfaces();
            while (ifs != null && ifs.hasMoreElements()) {
                NetworkInterface nif = ifs.nextElement();
                if (nif == null || !nif.isUp() || nif.isLoopback() || !nif.getInetAddresses().hasMoreElements()) {
                    continue;
                }
                if (isRealTunnelName(nif.getName())) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        try (BufferedReader br = new BufferedReader(new FileReader(/*O*/"/proc/net/route"/*O*/))) {
            String line;
            while ((line = br.readLine()) != null) {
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
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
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

    private static boolean hasLocalCaptureProxyPortListening(boolean allowLoopbackProbe) {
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

    private static boolean hasUserOrMitmCaCert(boolean scanSystemStore) {
        try {
            KeyStore ks = KeyStore.getInstance(/*O*/"AndroidCAStore"/*O*/);
            ks.load(null);
            Enumeration<String> aliases = ks.aliases();
            long now = System.currentTimeMillis();
            boolean refreshSystemCerts = scanSystemStore && (cachedSystemMitmCheckedAt == 0L || (now - cachedSystemMitmCheckedAt) >= 60000L);
            if (!refreshSystemCerts && cachedSystemMitmFound) {
                return true;
            }
            boolean foundSystemMitm = false;
            while (aliases != null && aliases.hasMoreElements()) {
                String alias = aliases.nextElement();
                if (alias == null) continue;
                if (alias.startsWith("user:")) {
                    Certificate cert = ks.getCertificate(alias);
                    if (cert instanceof X509Certificate && isCaptureMitmCert((X509Certificate) cert)) {
                        return true;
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
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static boolean hasSslUnpinningOrNetworkHook() {
        try {
            Method sslInit = SSLContext.class.getDeclaredMethod("init", KeyManager[].class, TrustManager[].class, SecureRandom.class);
            if (Modifier.isNative(sslInit.getModifiers())) {
                return true;
            }
            Method setSocketFactory = HttpsURLConnection.class.getDeclaredMethod("setDefaultSSLSocketFactory", SSLSocketFactory.class);
            if (Modifier.isNative(setSocketFactory.getModifiers())) {
                return true;
            }
            Method setHostnameVerifier = HttpsURLConnection.class.getDeclaredMethod("setDefaultHostnameVerifier", HostnameVerifier.class);
            if (Modifier.isNative(setHostnameVerifier.getModifiers())) {
                return true;
            }
            Method setProxySelector = ProxySelector.class.getDeclaredMethod("setDefault", ProxySelector.class);
            if (Modifier.isNative(setProxySelector.getModifiers())) {
                return true;
            }
            try {
                Class<?> tmCls = Class.forName(/*O*/"com.android.org.conscrypt.TrustManagerImpl"/*O*/);
                for (Method m : tmCls.getDeclaredMethods()) {
                    String name = m.getName();
                    if (("checkServerTrusted".equals(name) || "checkTrustedRecursive".equals(name))
                        && Modifier.isNative(m.getModifiers())) {
                        return true;
                    }
                }
            } catch (Throwable ignored) {
            }
        } catch (Throwable ignored) {
        }
        return containsInFile(
            /*O*/"/proc/self/maps"/*O*/,
            /*O*/"justtrustme"/*O*/,
            /*O*/"trustmealready"/*O*/,
            /*O*/"sslunpinning"/*O*/,
            /*O*/"httpcanary"/*O*/,
            /*O*/"reqable"/*O*/,
            /*O*/"pcapdroid"/*O*/
        );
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
    }

    private static final class Api28 {
        static boolean isIsolated() {
            return Process.isIsolated();
        }
    }

    private static final class Api26 {
        static Object buildDexElements(ClassLoader hostLoader, ByteBuffer[] dexBuffers) throws Exception {
            if (Build.VERSION.SDK_INT >= 27) {
                ClassLoader memLoader = new InMemoryDexClassLoader(dexBuffers, hostLoader);
                Object memPathList = getField(memLoader, "pathList");
                return getField(memPathList, "dexElements");
            }
            Object accumulated = null;
            for (ByteBuffer buf : dexBuffers) {
                ClassLoader memLoader = new InMemoryDexClassLoader(buf, hostLoader);
                Object memPathList = getField(memLoader, "pathList");
                Object singleElements = getField(memPathList, "dexElements");
                accumulated = (accumulated == null)
                    ? singleElements
                    : concatArrays(accumulated, singleElements);
            }
            return accumulated;
        }

        static boolean hasHookedInMemoryDexClassLoader() {
            for (Constructor<?> ctor : InMemoryDexClassLoader.class.getDeclaredConstructors()) {
                if (Modifier.isNative(ctor.getModifiers())) {
                    return true;
                }
            }
            return false;
        }
    }

    private static final class Api30 {
        static Object loadFromPfd(ParcelFileDescriptor pfd) throws Exception {
            ResourcesLoader loader = new ResourcesLoader();
            loader.addProvider(ResourcesProvider.loadFromApk(pfd));
            return loader;
        }

        static boolean addLoader(Resources res, Object loaderObj) {
            if (loaderObj instanceof ResourcesLoader) {
                res.addLoaders((ResourcesLoader) loaderObj);
                return true;
            }
            return false;
        }
    }

    private static final class Api33 {
        static PackageInfo getPackageInfoProviders(PackageManager pm, String pkg) throws Exception {
            return pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(PackageManager.GET_PROVIDERS));
        }
    }

    private DsProCoreLoader() {
    }
}
