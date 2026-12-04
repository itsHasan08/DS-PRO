package com.dspro.core;

import dalvik.system.BaseDexClassLoader;
import dalvik.system.PathClassLoader;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Decoupled BaseDexClassLoader host shell.
 * Preserves BaseDexClassLoader / PathClassLoader compatibility for native libraries and
 * ServiceLoader resources via parent, while isolating InMemoryDexClassLoader out of
 * pathList.dexElements and parent chains, and caching resolved classes for instant lookup.
 */
final class DsProHostClassLoader extends PathClassLoader {

    private final Object[] _v0;
    private final int _vSalt;
    private final ConcurrentHashMap<String, Class<?>> classCache = new ConcurrentHashMap<>(512);

    DsProHostClassLoader(String librarySearchPath, ClassLoader parent, ClassLoader memLoader) {
        super("", librarySearchPath, parent);
        int salt = System.identityHashCode(this) & 1;
        this._vSalt = salt;
        Object[] slot = new Object[2];
        slot[salt ^ 1] = memLoader;
        slot[salt] = parent;
        this._v0 = slot;
    }

    static byte[] _k0b() {
        return new byte[] {
            (byte) 0x71, (byte) 0x2E, (byte) 0xC9, (byte) 0x54, (byte) 0xB8, (byte) 0x03, (byte) 0x96, (byte) 0xDA,
            (byte) 0x4F, (byte) 0x82, (byte) 0x15, (byte) 0xEC, (byte) 0x63, (byte) 0xA7, (byte) 0x38, (byte) 0xF0,
            (byte) 0x29, (byte) 0x9D, (byte) 0x6A, (byte) 0x0B, (byte) 0xD4, (byte) 0x51, (byte) 0x88, (byte) 0x3E,
            (byte) 0xC2, (byte) 0x47, (byte) 0xF5, (byte) 0x1E, (byte) 0x90, (byte) 0x6C, (byte) 0xB3, (byte) 0x25
        };
    }

    static byte[] _k2b() {
        return new byte[] {
            (byte) 0x92, (byte) 0x3F, (byte) 0x76, (byte) 0xE1, (byte) 0x58, (byte) 0x14, (byte) 0xAD, (byte) 0x69,
            (byte) 0x0B, (byte) 0xC2, (byte) 0x4E, (byte) 0x87, (byte) 0x31, (byte) 0xF5, (byte) 0x6A, (byte) 0x1D,
            (byte) 0xB8, (byte) 0x23, (byte) 0xDF, (byte) 0x4C, (byte) 0x80, (byte) 0x57, (byte) 0x09, (byte) 0xE6,
            (byte) 0x64, (byte) 0x1F, (byte) 0x95, (byte) 0x3A, (byte) 0xC7, (byte) 0x72, (byte) 0xA0, (byte) 0x2B
        };
    }

    private ClassLoader mem() {
        return (ClassLoader) _v0[_vSalt ^ 1];
    }

    private static volatile String cachedSelfPrefix = null;
    private static volatile String cachedCoreAppPrefix = null;

    private static String selfPackagePrefix() {
        String p = cachedSelfPrefix;
        if (p == null) {
            String full = DsProHostClassLoader.class.getName();
            int dot = full.lastIndexOf('.');
            p = (dot > 0) ? full.substring(0, dot + 1) : "";
            cachedSelfPrefix = p;
        }
        return p;
    }

    private static String coreAppPackagePrefix() {
        String p = cachedCoreAppPrefix;
        if (p == null) {
            String full = DsProApplication.class.getName();
            int dot = full.lastIndexOf('.');
            p = (dot > 0) ? full.substring(0, dot + 1) : "";
            cachedCoreAppPrefix = p;
        }
        return p;
    }

    private static boolean isSystemOrCorePrefix(String name) {
        if (name == null) {
            return false;
        }
        String selfPkg = selfPackagePrefix();
        String coreAppPkg = coreAppPackagePrefix();
        return name.startsWith("java.")
            || name.startsWith("javax.")
            || name.startsWith("dalvik.")
            || name.startsWith("sun.")
            || name.startsWith("libcore.")
            || name.startsWith("org.w3c.")
            || name.startsWith("org.xml.")
            || name.startsWith("org.json.")
            || (!selfPkg.isEmpty() && name.startsWith(selfPkg))
            || (!coreAppPkg.isEmpty() && name.startsWith(coreAppPkg))
            || DsProCoreLoader.matchesGuardClassName(name)
            || (name.startsWith("android.")
                && !name.startsWith("android.support.")
                && !name.startsWith("android.arch.")
                && !name.startsWith("android.databinding."));
    }

    @Override
    protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
        if (name != null) {
            Class<?> cached = classCache.get(name);
            if (cached != null) {
                return cached;
            }
        }
        Class<?> loaded = findLoadedClass(name);
        if (loaded != null) {
            if (name != null) {
                classCache.putIfAbsent(name, loaded);
            }
            return loaded;
        }
        ClassLoader parent = getParent();
        if (isSystemOrCorePrefix(name) && parent != null) {
            try {
                Class<?> c = parent.loadClass(name);
                if (c != null && name != null) {
                    classCache.putIfAbsent(name, c);
                }
                return c;
            } catch (ClassNotFoundException ignored) {
            }
        }
        ClassLoader m = mem();
        if (m != null) {
            try {
                Class<?> c = m.loadClass(name);
                if (c != null && name != null) {
                    classCache.putIfAbsent(name, c);
                }
                return c;
            } catch (ClassNotFoundException ignored) {
            }
        }
        if (parent != null) {
            Class<?> c = parent.loadClass(name);
            if (c != null && name != null) {
                classCache.putIfAbsent(name, c);
            }
            return c;
        }
        throw new ClassNotFoundException(name);
    }

    @Override
    protected Class<?> findClass(String name) throws ClassNotFoundException {
        if (name != null) {
            Class<?> cached = classCache.get(name);
            if (cached != null) {
                return cached;
            }
        }
        ClassLoader m = mem();
        if (m != null) {
            try {
                Class<?> c = m.loadClass(name);
                if (c != null && name != null) {
                    classCache.putIfAbsent(name, c);
                }
                return c;
            } catch (ClassNotFoundException ignored) {
            }
        }
        Class<?> fallback = super.findClass(name);
        if (fallback != null && name != null) {
            classCache.putIfAbsent(name, fallback);
        }
        return fallback;
    }

    @Override
    public String findLibrary(String name) {
        String lib = super.findLibrary(name);
        if (lib != null) {
            return lib;
        }
        ClassLoader parent = getParent();
        if (parent instanceof BaseDexClassLoader) {
            lib = ((BaseDexClassLoader) parent).findLibrary(name);
            if (lib != null) {
                return lib;
            }
        }
        ClassLoader m = mem();
        if (m instanceof BaseDexClassLoader) {
            return ((BaseDexClassLoader) m).findLibrary(name);
        }
        return null;
    }

    static final class ResourceBridgeClassLoader extends ClassLoader {
        private final ClassLoader resourceDelegate;

        ResourceBridgeClassLoader(ClassLoader bootParent, ClassLoader resourceDelegate) {
            super(bootParent);
            this.resourceDelegate = resourceDelegate;
        }

        static byte[] _k2a() {
            return new byte[] {
                (byte) 0x4A, (byte) 0xD5, (byte) 0x21, (byte) 0x97, (byte) 0x0C, (byte) 0x68, (byte) 0xF3, (byte) 0x3E,
                (byte) 0x85, (byte) 0xB0, (byte) 0x19, (byte) 0x74, (byte) 0xCE, (byte) 0x42, (byte) 0xA6, (byte) 0x5B,
                (byte) 0x17, (byte) 0xE8, (byte) 0x61, (byte) 0x33, (byte) 0x9D, (byte) 0x05, (byte) 0xBC, (byte) 0x4F,
                (byte) 0x7A, (byte) 0xD2, (byte) 0x26, (byte) 0x89, (byte) 0xEF, (byte) 0x10, (byte) 0x54, (byte) 0xC3
            };
        }

        @Override
        protected java.net.URL findResource(String name) {
            return resourceDelegate != null ? resourceDelegate.getResource(name) : null;
        }

        @Override
        protected java.util.Enumeration<java.net.URL> findResources(String name) throws java.io.IOException {
            return resourceDelegate != null
                ? resourceDelegate.getResources(name)
                : java.util.Collections.emptyEnumeration();
        }
    }
}
