package com.dspro.core;

import android.app.Activity;
import android.app.AppComponentFactory;
import android.app.Application;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.ContentProvider;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.os.Build;
import android.os.Process;
import dalvik.system.InMemoryDexClassLoader;
import java.io.File;

/**
 * DS PRO AppComponentFactory loaded on API 28+.
 * On API 29+, instantiateClassLoader() decrypts protected payloads in memory
 * before any Application, ContentProvider, or Activity is loaded.
 */
public final class DsProComponentFactory extends AppComponentFactory {

    @Override
    public ClassLoader instantiateClassLoader(ClassLoader cl, ApplicationInfo aInfo) {
        if (aInfo == null || aInfo.sourceDir == null || aInfo.packageName == null) {
            return super.instantiateClassLoader(cl, aInfo);
        }
        if (!DsProCoreLoader.isInitialized()) {
            DsProNative.setFallbackNativeLibDir(aInfo.nativeLibraryDir);
            DsProCoreLoader.DecryptedBundle bundle = DsProCoreLoader.decryptAll(
                aInfo.sourceDir,
                aInfo.packageName,
                aInfo.dataDir,
                null
            );
            String librarySearchPath = buildLibrarySearchPath(aInfo);
            ClassLoader bootParent = (cl != null && cl.getParent() != null) ? cl.getParent() : cl;
            ClassLoader resourceBridge = (cl != null && bootParent != cl)
                ? new DsProHostClassLoader.ResourceBridgeClassLoader(bootParent, cl)
                : bootParent;
            ClassLoader memLoader = new InMemoryDexClassLoader(
                bundle.dexBuffers,
                librarySearchPath,
                resourceBridge
            );
            DsProCoreLoader.wipeBuffers(bundle.dexBuffers);
            DsProCoreLoader.eraseInMemoryDexHeadersIfNativeEnabled(bundle.metadata.nativeEnabled);
            ClassLoader hostShell = new DsProHostClassLoader(librarySearchPath, cl, memLoader);

            AppComponentFactory origFactory = null;
            if (!bundle.metadata.originalFactoryClass.isEmpty()
                && !DsProComponentFactory.class.getName().equals(bundle.metadata.originalFactoryClass)) {
                try {
                    origFactory = (AppComponentFactory) hostShell
                        .loadClass(bundle.metadata.originalFactoryClass)
                        .getDeclaredConstructor()
                        .newInstance();
                } catch (Throwable ignored) {
                }
            }
            ClassLoader finalLoader = hostShell;
            if (origFactory != null && Build.VERSION.SDK_INT >= 29) {
                try {
                    ClassLoader delegated = origFactory.instantiateClassLoader(hostShell, aInfo);
                    if (delegated != null) {
                        finalLoader = delegated;
                    }
                } catch (Throwable ignored) {
                }
            }
            DsProCoreLoader.markInitialized(aInfo.packageName, bundle.metadata, finalLoader, origFactory);
            DsProCoreLoader.eraseInMemoryDexHeadersIfArmed();
            DsProCoreLoader.startCoreWatchdog(
                aInfo.sourceDir,
                aInfo.dataDir,
                aInfo.packageName,
                bundle.metadata.antiDumpEnabled,
                bundle.metadata.antiTamperingEnabled,
                bundle.metadata.nativeEnabled
            );
            Thread.currentThread().setContextClassLoader(finalLoader);
            return finalLoader;
        }
        if (DsProCoreLoader.isInitializedFor(aInfo.packageName)) {
            ClassLoader cached = DsProCoreLoader.getActiveClassLoader();
            if (cached != null) {
                Thread.currentThread().setContextClassLoader(cached);
                return cached;
            }
        }
        return super.instantiateClassLoader(cl, aInfo);
    }

    private static String buildLibrarySearchPath(ApplicationInfo aInfo) {
        StringBuilder sb = new StringBuilder();
        if (aInfo.nativeLibraryDir != null && !aInfo.nativeLibraryDir.isEmpty()) {
            sb.append(aInfo.nativeLibraryDir);
        }
        final String[] abis = Process.is64Bit()
            ? Build.SUPPORTED_64_BIT_ABIS
            : Build.SUPPORTED_32_BIT_ABIS;
        if (aInfo.sourceDir != null && !aInfo.sourceDir.isEmpty()) {
            for (String abi : abis) {
                if (sb.length() > 0) sb.append(File.pathSeparatorChar);
                sb.append(aInfo.sourceDir).append("!/lib/").append(abi);
            }
        }
        if (aInfo.splitSourceDirs != null) {
            for (String splitDir : aInfo.splitSourceDirs) {
                if (splitDir != null && !splitDir.isEmpty()) {
                    for (String abi : abis) {
                        if (sb.length() > 0) sb.append(File.pathSeparatorChar);
                        sb.append(splitDir).append("!/lib/").append(abi);
                    }
                }
            }
        }
        if (aInfo.sharedLibraryFiles != null) {
            for (String sharedLib : aInfo.sharedLibraryFiles) {
                if (sharedLib != null && !sharedLib.isEmpty()) {
                    for (String abi : abis) {
                        if (sb.length() > 0) sb.append(File.pathSeparatorChar);
                        sb.append(sharedLib).append("!/lib/").append(abi);
                    }
                }
            }
        }
        return sb.toString();
    }

    @Override
    public Application instantiateApplication(ClassLoader cl, String className)
        throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        ClassLoader loader = activeLoader(cl);
        String targetClass = className;
        DsProCoreLoader.CoreMetadata meta = DsProCoreLoader.getCachedMetadata();
        if (meta != null && DsProApplication.class.getName().equals(className)) {
            targetClass = meta.originalAppClass.isEmpty()
                ? DsProApplication.class.getName()
                : meta.originalAppClass;
        }
        if (DsProApplication.class.getName().equals(targetClass)) {
            return new DsProApplication();
        }
        AppComponentFactory delegate = delegateFactory();
        if (delegate != null) {
            return delegate.instantiateApplication(loader, targetClass);
        }
        return super.instantiateApplication(loader, targetClass);
    }

    @Override
    public Activity instantiateActivity(ClassLoader cl, String className, Intent intent)
        throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        DsProCoreLoader.assertGuardActiveIfRequired();
        DsProCoreLoader.ensureRuntimeBound(null);
        ClassLoader loader = activeLoader(cl);
        AppComponentFactory delegate = delegateFactory();
        if (delegate != null) {
            return delegate.instantiateActivity(loader, className, intent);
        }
        return super.instantiateActivity(loader, className, intent);
    }

    @Override
    public BroadcastReceiver instantiateReceiver(ClassLoader cl, String className, Intent intent)
        throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        DsProCoreLoader.assertGuardActiveIfRequired();
        DsProCoreLoader.ensureRuntimeBound(null);
        ClassLoader loader = activeLoader(cl);
        AppComponentFactory delegate = delegateFactory();
        if (delegate != null) {
            return delegate.instantiateReceiver(loader, className, intent);
        }
        return super.instantiateReceiver(loader, className, intent);
    }

    @Override
    public Service instantiateService(ClassLoader cl, String className, Intent intent)
        throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        DsProCoreLoader.assertGuardActiveIfRequired();
        DsProCoreLoader.ensureRuntimeBound(null);
        ClassLoader loader = activeLoader(cl);
        AppComponentFactory delegate = delegateFactory();
        if (delegate != null) {
            return delegate.instantiateService(loader, className, intent);
        }
        return super.instantiateService(loader, className, intent);
    }

    @Override
    public ContentProvider instantiateProvider(ClassLoader cl, String className)
        throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        if (DsProCoreLoader.matchesGuardClassName(className)) {
            DsProCoreLoader.markGuardProviderInstantiated();
        }
        DsProCoreLoader.ensureRuntimeBound(null);
        ClassLoader loader = activeLoader(cl);
        AppComponentFactory delegate = delegateFactory();
        if (delegate != null) {
            return delegate.instantiateProvider(loader, className);
        }
        return super.instantiateProvider(loader, className);
    }

    private static AppComponentFactory delegateFactory() {
        Object raw = DsProCoreLoader.getDelegateFactory();
        return (raw instanceof AppComponentFactory) ? (AppComponentFactory) raw : null;
    }

    private static ClassLoader activeLoader(ClassLoader fallback) {
        ClassLoader active = DsProCoreLoader.getActiveClassLoader();
        return active != null ? active : fallback;
    }
}
