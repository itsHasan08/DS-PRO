package com.dspro.core;

import android.app.Application;
import android.content.Context;
import android.content.res.Configuration;
import android.os.Build;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.List;

/**
 * DS PRO Core Application wrapper.
 * Handles API 26-28 host classloader attachment, verifies anti-removal guard binding,
 * and delegates seamlessly to the target Application class.
 */
public class DsProApplication extends Application {

    private Application realApplication;
    private Context attachedBase;

    static byte[] _k1b() {
        return new byte[] {
            (byte) 0xC4, (byte) 0x63, (byte) 0x9A, (byte) 0x08, (byte) 0x4D, (byte) 0xF1, (byte) 0x25, (byte) 0xB6,
            (byte) 0x7C, (byte) 0x30, (byte) 0xE9, (byte) 0x52, (byte) 0x1B, (byte) 0x8E, (byte) 0x67, (byte) 0xD0,
            (byte) 0x39, (byte) 0xA1, (byte) 0x44, (byte) 0xF7, (byte) 0x12, (byte) 0x8B, (byte) 0x5E, (byte) 0x06,
            (byte) 0xD9, (byte) 0x73, (byte) 0x2A, (byte) 0xB4, (byte) 0x61, (byte) 0xE5, (byte) 0x18, (byte) 0x9F
        };
    }

    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);
        this.attachedBase = base;

        if (!DsProCoreLoader.isInitialized()) {
            String dataDir = null;
            try {
                dataDir = base.getFilesDir().getAbsolutePath();
            } catch (Throwable ignored) {
            }
            DsProCoreLoader.DecryptedBundle bundle = DsProCoreLoader.decryptAll(
                base.getPackageCodePath(),
                base.getPackageName(),
                dataDir,
                base
            );
            DsProCoreLoader.injectIntoHostClassLoader(base.getClassLoader(), bundle.dexBuffers);
            if (Build.VERSION.SDK_INT >= 27) {
                DsProCoreLoader.wipeBuffers(bundle.dexBuffers);
            }
            if (bundle.metadata.nativeEnabled || DsProNative.isLoaded()) {
                DsProCoreLoader.eraseInMemoryDexHeadersIfArmed();
            }

            Object factory = null;
            if (Build.VERSION.SDK_INT >= 28 && !bundle.metadata.originalFactoryClass.isEmpty()
                && !DsProComponentFactory.class.getName().equals(bundle.metadata.originalFactoryClass)) {
                try {
                    factory = base.getClassLoader()
                        .loadClass(bundle.metadata.originalFactoryClass)
                        .getDeclaredConstructor()
                        .newInstance();
                } catch (Throwable ignored) {
                }
            }
            DsProCoreLoader.markInitialized(base.getPackageName(), bundle.metadata, base.getClassLoader(), factory);
            DsProCoreLoader.startCoreWatchdog(
                base.getPackageCodePath(),
                dataDir,
                base.getPackageName(),
                bundle.metadata.antiDumpEnabled,
                bundle.metadata.antiTamperingEnabled
            );
        }

        ClassLoader active = DsProCoreLoader.getActiveClassLoader();
        if (active != null) {
            Thread.currentThread().setContextClassLoader(active);
        }

        DsProCoreLoader.CoreMetadata meta = DsProCoreLoader.getCachedMetadata();
        DsProCoreLoader.verifyGuardBindingIfRequired(base, meta);
        DsProCoreLoader.mountEncryptedResources(base);

        if (meta != null && !meta.originalAppClass.isEmpty()
            && !DsProApplication.class.getName().equals(meta.originalAppClass)) {
            try {
                ClassLoader cl = active != null ? active : base.getClassLoader();
                realApplication = (Application) cl.loadClass(meta.originalAppClass)
                    .getDeclaredConstructor()
                    .newInstance();
                Method attach = Application.class.getDeclaredMethod("attach", Context.class);
                attach.setAccessible(true);
                attach.invoke(realApplication, base);
                bindRealApplicationToSystem(realApplication);
            } catch (Throwable t) {
                throw new IllegalStateException("Failed to attach original Application: " + meta.originalAppClass, t);
            }
        }
    }

    @Override
    public Context getApplicationContext() {
        return realApplication != null ? realApplication : super.getApplicationContext();
    }

    @Override
    public ClassLoader getClassLoader() {
        ClassLoader active = DsProCoreLoader.getActiveClassLoader();
        return active != null ? active : super.getClassLoader();
    }

    @Override
    public void onCreate() {
        super.onCreate();
        DsProCoreLoader.ensureRuntimeBound(realApplication != null ? realApplication : this);
        DsProCoreLoader.eraseInMemoryDexHeadersIfArmed();
        if (realApplication != null) {
            DsProCoreLoader.attachResourcesIfMounted(realApplication);
            bindRealApplicationToSystem(realApplication);
            realApplication.onCreate();
        }
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        if (realApplication != null) {
            realApplication.onConfigurationChanged(newConfig);
        }
    }

    @Override
    public void onLowMemory() {
        super.onLowMemory();
        if (realApplication != null) {
            realApplication.onLowMemory();
        }
    }

    @Override
    public void onTrimMemory(int level) {
        super.onTrimMemory(level);
        if (realApplication != null) {
            realApplication.onTrimMemory(level);
        }
    }

    @Override
    public void onTerminate() {
        super.onTerminate();
        if (realApplication != null) {
            realApplication.onTerminate();
        }
    }

    public static Object _x(int op, Object arg) {
        switch (op) {
            case 1:
                if (arg instanceof Context) {
                    DsProCoreLoader.mountEncryptedResources((Context) arg);
                }
                return null;
            case 2:
                if (arg instanceof Context) {
                    DsProCoreLoader.attachResourcesIfMounted((Context) arg);
                }
                return null;
            case 3:
                return Boolean.valueOf(DsProCoreLoader.isInitialized());
            case 4:
                return Boolean.valueOf(DsProCoreLoader.isCoreWatchdogStarted());
            default:
                return null;
        }
    }

    @SuppressWarnings("unchecked")
    private void bindRealApplicationToSystem(Application targetApp) {
        try {
            if (attachedBase != null) {
                try {
                    Method setOuter = attachedBase.getClass().getDeclaredMethod("setOuterContext", Context.class);
                    setOuter.setAccessible(true);
                    setOuter.invoke(attachedBase, targetApp);
                } catch (Throwable ignored) {
                }

                Field pkgInfoField = findField(attachedBase.getClass(), "mPackageInfo");
                if (pkgInfoField != null) {
                    Object loadedApk = pkgInfoField.get(attachedBase);
                    if (loadedApk != null) {
                        Field mAppField = findField(loadedApk.getClass(), "mApplication");
                        if (mAppField != null) {
                            mAppField.set(loadedApk, targetApp);
                        }
                        Field threadField = findField(loadedApk.getClass(), "mActivityThread");
                        if (threadField != null) {
                            Object activityThread = threadField.get(loadedApk);
                            if (activityThread != null) {
                                Field initAppField = findField(activityThread.getClass(), "mInitialApplication");
                                if (initAppField != null) {
                                    initAppField.set(activityThread, targetApp);
                                }
                                Field allAppsField = findField(activityThread.getClass(), "mAllApplications");
                                if (allAppsField != null) {
                                    List<Application> allApps = (List<Application>) allAppsField.get(activityThread);
                                    if (allApps != null) {
                                        for (int i = 0; i < allApps.size(); i++) {
                                            if (allApps.get(i) == this) {
                                                allApps.set(i, targetApp);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static Field findField(Class<?> cls, String name) {
        Class<?> cur = cls;
        while (cur != null) {
            try {
                Field f = cur.getDeclaredField(name);
                f.setAccessible(true);
                return f;
            } catch (NoSuchFieldException ignored) {
                cur = cur.getSuperclass();
            }
        }
        return null;
    }
}
