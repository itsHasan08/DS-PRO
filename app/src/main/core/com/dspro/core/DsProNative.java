package com.dspro.core;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.os.Build;
import android.os.Process;
import java.io.File;

public final class DsProNative {

    private static volatile boolean loaded = false;
    private static volatile String fallbackNativeLibDir = null;

    public static native int _na(int flags, String apkPath, int op);

    public static native byte[] _nb(byte[] challenge, byte[] mixSeed, int domain);

    public static native int _nc(int op);

    static boolean isLoaded() {
        return loaded;
    }

    static void setFallbackNativeLibDir(String dir) {
        if (dir != null && !dir.isEmpty()) {
            fallbackNativeLibDir = dir;
        }
    }

    private static boolean tryProbeBound() {
        try {
            if (_nc(3) > 0) {
                loaded = true;
                return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    static synchronized boolean tryLoad(String apkPath, Context context) {
        if (loaded) {
            return true;
        }
        if (tryProbeBound()) {
            return true;
        }
        try {
            System.loadLibrary("dspro_native");
            loaded = true;
            return true;
        } catch (Throwable ignored) {
            if (tryProbeBound()) {
                return true;
            }
        }
        String nativeDir = fallbackNativeLibDir;
        if (context != null) {
            try {
                ApplicationInfo ai = context.getApplicationInfo();
                if (ai != null && ai.nativeLibraryDir != null && !ai.nativeLibraryDir.isEmpty()) {
                    nativeDir = ai.nativeLibraryDir;
                }
            } catch (Throwable ignored) {
            }
        }
        if (nativeDir != null && !nativeDir.isEmpty()) {
            try {
                File f = new File(nativeDir, "libdspro_native.so");
                if (f.isFile()) {
                    System.load(f.getAbsolutePath());
                    loaded = true;
                    return true;
                }
            } catch (Throwable ignored) {
                if (tryProbeBound()) {
                    return true;
                }
            }
        }
        if (apkPath != null && !apkPath.isEmpty()) {
            try {
                final String[] abis = (Build.VERSION.SDK_INT >= 23)
                    ? (Process.is64Bit() ? Build.SUPPORTED_64_BIT_ABIS : Build.SUPPORTED_32_BIT_ABIS)
                    : Build.SUPPORTED_ABIS;
                if (abis != null) {
                    for (String abi : abis) {
                        if (abi == null || abi.isEmpty()) continue;
                        try {
                            System.load(apkPath + "!/lib/" + abi + "/libdspro_native.so");
                            loaded = true;
                            return true;
                        } catch (Throwable ignored) {
                            if (tryProbeBound()) {
                                return true;
                            }
                        }
                    }
                }
                File apkFile = new File(apkPath);
                File parent = apkFile.getParentFile();
                if (parent != null) {
                    File libDir = new File(parent, "lib");
                    if (libDir.isDirectory()) {
                        File[] children = libDir.listFiles();
                        if (children != null) {
                            for (File sub : children) {
                                File candidate = new File(sub, "libdspro_native.so");
                                if (candidate.isFile()) {
                                    System.load(candidate.getAbsolutePath());
                                    loaded = true;
                                    return true;
                                }
                            }
                        }
                    }
                }
            } catch (Throwable ignored) {
                if (tryProbeBound()) {
                    return true;
                }
            }
        }
        return false;
    }

    static void armAndCheck(boolean requireNative, int flags, String apkPath, Context context) {
        boolean ok = tryLoad(apkPath, context);
        if (!ok) {
            if (requireNative) {
                throw new SecurityException("Security check: Native shield missing");
            }
            return;
        }
        int status = _na(flags, apkPath != null ? apkPath : "", 1);
        if (status != 0) {
            throw new SecurityException("Security check: Native guard blocked (#" + status + ")");
        }
    }

    static byte[] mixKey(byte[] challenge, byte[] mixSeed, int domain) {
        if (!loaded) {
            throw new SecurityException("Security check: Native engine not loaded");
        }
        byte[] derived = _nb(challenge, mixSeed, domain);
        if (derived == null || derived.length != 32) {
            throw new SecurityException("Security check: Native key derivation failed");
        }
        return derived;
    }

    static int pollNativeStatus() {
        if (!loaded) {
            return 0;
        }
        try {
            return _nc(2);
        } catch (Throwable ignored) {
            return 0;
        }
    }

    static void eraseMemoryDexHeaders() {
        if (!loaded) {
            return;
        }
        try {
            _nc(1);
        } catch (Throwable ignored) {
        }
    }
}
