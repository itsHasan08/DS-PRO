import com.google.gms.googleservices.GoogleServicesPlugin.MissingGoogleServicesStrategy

plugins {
  alias(libs.plugins.android.application)
  alias(libs.plugins.kotlin.compose)
  // alias(libs.plugins.kotlin.serialization)
  // alias(libs.plugins.google.devtools.ksp)
  alias(libs.plugins.secrets)
  alias(libs.plugins.google.services)
}

android {
  namespace = "com.example"
  val sdkRootPath =
    System.getenv("ANDROID_HOME")
      ?: System.getenv("ANDROID_SDK_ROOT")
      ?: "/opt/android/sdk"
  if (File(sdkRootPath, "platforms/android-36.1/android.jar").exists()) {
    compileSdk { version = release(36) { minorApiLevel = 1 } }
  } else {
    compileSdk = 36
  }

  defaultConfig {
    applicationId = "com.dspro.protection"
    minSdk = 26
    targetSdk = 36
    versionCode = 1
    versionName = "1.0"

    testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
  }

  // Do not remove or modify these signingConfigs. They are necessary for building, installing,
  // and updating Android apps in AI Studio.
  signingConfigs {
    create("release") {
      val keystorePath = System.getenv("KEYSTORE_PATH") ?: "${rootDir}/my-upload-key.jks"
      storeFile = file(keystorePath)
      storePassword = System.getenv("STORE_PASSWORD")
      keyAlias = "upload"
      keyPassword = System.getenv("KEY_PASSWORD")
    }
    create("debugConfig") {
      storeFile = file("${rootDir}/debug.keystore")
      storePassword = "android"
      keyAlias = "androiddebugkey"
      keyPassword = "android"
    }
  }

  buildTypes {
    release {
      isCrunchPngs = false
      isMinifyEnabled = false
      proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
      // Do not remove or modify this signingConfig assignment. It is necessary for Android apps in
      // AI Studio.
      signingConfig = signingConfigs.getByName("release")
    }
    debug {
      // Do not remove or modify this signingConfig assignment. It is necessary for Android apps in
      // AI Studio.
      signingConfig = signingConfigs.getByName("debugConfig")
    }
  }
  compileOptions {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
  }
  buildFeatures {
    compose = true
    buildConfig = true
  }
  testOptions { unitTests { isIncludeAndroidResources = true } }
  dependenciesInfo {
    includeInApk = false
    includeInBundle = true
  }
}

abstract class BuildGuardDexTask : DefaultTask() {
  @get:InputFile
  abstract val javaSource: RegularFileProperty

  @get:InputFiles
  abstract val guardSources: ConfigurableFileCollection

  @get:InputFiles
  abstract val coreSources: ConfigurableFileCollection

  @get:Internal
  abstract val sdkDirectory: DirectoryProperty

  @get:OutputDirectory
  abstract val outputAssetsDir: DirectoryProperty

  @get:Inject
  abstract val execOperations: ExecOperations

  @TaskAction
  fun buildGuardDex() {
    val candidateSdk = sdkDirectory.orNull?.asFile?.takeIf { it.exists() && File(it, "platforms").exists() }
    val envSdk = System.getenv("ANDROID_HOME")?.let { File(it) }?.takeIf { it.exists() }
      ?: System.getenv("ANDROID_SDK_ROOT")?.let { File(it) }?.takeIf { it.exists() }
      ?: File("/opt/android/sdk").takeIf { it.exists() }
    val sdkDir = candidateSdk ?: envSdk ?: error("Android SDK root directory could not be resolved.")
    
    val platformJar = File(sdkDir, "platforms/android-36/android.jar").takeIf { it.exists() }
      ?: File(sdkDir, "platforms").listFiles()
        ?.sortedByDescending { it.name }
        ?.map { File(it, "android.jar") }
        ?.firstOrNull { it.exists() }
      ?: error("android.jar not found in ${sdkDir.absolutePath}")
    val d8Bin = File(sdkDir, "build-tools").listFiles()
      ?.sortedByDescending { it.name }
      ?.map { File(it, "d8") }
      ?.firstOrNull { it.exists() }
      ?: error("d8 executable not found in ${sdkDir.absolutePath}")

    val outDir = outputAssetsDir.get().asFile
    outDir.mkdirs()

    val guardList = guardSources.files
      .filter { it.isFile && it.extension == "java" }
      .map { it.absolutePath }
      .sorted()
      .ifEmpty { listOf(javaSource.get().asFile.absolutePath) }
    compileDexFromSources(
      name = "guard",
      sourceFiles = guardList,
      outputDex = outDir.resolve("ds_pro_guard.dex"),
      platformJar = platformJar,
      d8Bin = d8Bin,
    )

    val coreList = coreSources.files
      .filter { it.isFile && it.extension == "java" }
      .map { it.absolutePath }
      .sorted()
    require(coreList.isNotEmpty()) { "No DS PRO core Java sources found." }
    compileDexFromSources(
      name = "core",
      sourceFiles = coreList,
      outputDex = outDir.resolve("ds_pro_core.dex"),
      platformJar = platformJar,
      d8Bin = d8Bin,
    )
  }

  private fun compileDexFromSources(
    name: String,
    sourceFiles: List<String>,
    outputDex: File,
    platformJar: File,
    d8Bin: File,
  ) {
    val classesDir = temporaryDir.resolve("${name}_classes").apply {
      deleteRecursively()
      mkdirs()
    }
    val stagedSrcDir = temporaryDir.resolve("${name}_src").apply {
      deleteRecursively()
      mkdirs()
    }
    val stagedSources = sourceFiles.mapIndexed { idx, rawPath ->
      val srcFile = File(rawPath)
      val rawText = srcFile.readText(Charsets.UTF_8)
      val helperTarget = if (name == "guard") "DsProGuardProvider._xs" else "DsProCoreLoader._xs"
      val transformed = obfuscateAllStringLiterals(rawText, helperTarget, seedBase = (name.hashCode() xor (idx * 997)))
      val destFile = stagedSrcDir.resolve("$idx/${srcFile.name}").apply {
        parentFile?.mkdirs()
      }
      destFile.writeText(transformed, Charsets.UTF_8)
      destFile.absolutePath
    }
    val javacBin = File(System.getProperty("java.home"), "bin/javac").absolutePath
    execOperations.exec {
      commandLine(
        listOf(
          javacBin,
          "-g:none",
          "-source", "1.8",
          "-target", "1.8",
          "-Xlint:-options",
          "-classpath", platformJar.absolutePath,
          "-d", classesDir.absolutePath,
        ) + stagedSources,
      )
    }
    val classFiles = classesDir.walkTopDown()
      .filter { it.isFile && it.extension == "class" }
      .map { it.absolutePath }
      .sorted()
      .toList()
    val dexTempDir = temporaryDir.resolve("${name}_dex").apply {
      deleteRecursively()
      mkdirs()
    }
    val r8Jar = d8Bin.parentFile?.resolve("lib/d8.jar")?.takeIf { it.exists() }
    if (r8Jar != null) {
      val rulesFile = temporaryDir.resolve("${name}_rules.pro")
      rulesFile.writeText(buildR8Rules(name), Charsets.UTF_8)
      val javaBin = File(System.getProperty("java.home"), "bin/java").absolutePath
      execOperations.exec {
        commandLine(
          listOf(
            javaBin,
            "-cp", r8Jar.absolutePath,
            "com.android.tools.r8.R8",
            "--release",
            "--dex",
            "--min-api", "21",
            "--lib", platformJar.absolutePath,
            "--pg-conf", rulesFile.absolutePath,
            "--output", dexTempDir.absolutePath,
          ) + classFiles,
        )
      }
    } else {
      execOperations.exec {
        commandLine(
          listOf(
            d8Bin.absolutePath,
            "--release",
            "--min-api", "21",
            "--lib", platformJar.absolutePath,
            "--output", dexTempDir.absolutePath,
          ) + classFiles,
        )
      }
    }
    val builtDex = dexTempDir.resolve("classes.dex")
    require(builtDex.exists() && builtDex.length() > 64) { "Failed to generate ${outputDex.name}" }
    builtDex.copyTo(outputDex, overwrite = true)
  }

  private fun buildR8Rules(name: String): String {
    return if (name == "guard") {
      """
      -optimizationpasses 3
      -allowaccessmodification
      -repackageclasses 'p'
      -dontnote
      -dontwarn
      -keep public class com.dspro.guard.DsProGuardProvider {
        public <init>();
        public boolean onCreate();
        public static void _b();
        public static boolean _w();
        public android.database.Cursor query(android.net.Uri, java.lang.String[], java.lang.String, java.lang.String[], java.lang.String);
        public java.lang.String getType(android.net.Uri);
        public android.net.Uri insert(android.net.Uri, android.content.ContentValues);
        public int delete(android.net.Uri, java.lang.String, java.lang.String[]);
        public int update(android.net.Uri, android.content.ContentValues, java.lang.String, java.lang.String[]);
      }
      -keep class com.dspro.guard.DsProGuardNative {
        public static native int _na(int, java.lang.String, int);
        public static native byte[] _nb(byte[], byte[], int);
        public static native int _nc(int);
      }
      -keepclassmembers class * {
        static byte[] _g*();
        static byte[] _r*();
        static byte[] _m*();
      }
      """.trimIndent()
    } else {
      """
      -optimizationpasses 3
      -allowaccessmodification
      -repackageclasses 'o'
      -dontnote
      -dontwarn
      -keep public class com.dspro.core.DsProApplication {
        public <init>();
        protected void attachBaseContext(android.content.Context);
        public android.content.Context getApplicationContext();
        public java.lang.ClassLoader getClassLoader();
        public void onCreate();
        public void onConfigurationChanged(android.content.res.Configuration);
        public void onLowMemory();
        public void onTrimMemory(int);
        public void onTerminate();
        public static java.lang.Object _x(int, java.lang.Object);
      }
      -keep public class com.dspro.core.DsProComponentFactory {
        public <init>();
        public java.lang.ClassLoader instantiateClassLoader(java.lang.ClassLoader, android.content.pm.ApplicationInfo);
        public android.app.Application instantiateApplication(java.lang.ClassLoader, java.lang.String);
        public android.app.Activity instantiateActivity(java.lang.ClassLoader, java.lang.String, android.content.Intent);
        public android.content.BroadcastReceiver instantiateReceiver(java.lang.ClassLoader, java.lang.String, android.content.Intent);
        public android.app.Service instantiateService(java.lang.ClassLoader, java.lang.String, android.content.Intent);
        public android.content.ContentProvider instantiateProvider(java.lang.ClassLoader, java.lang.String);
      }
      -keep class com.dspro.core.DsProNative {
        public static native int _na(int, java.lang.String, int);
        public static native byte[] _nb(byte[], byte[], int);
        public static native int _nc(int);
      }
      -keepclassmembers class * {
        static byte[] _k*();
      }
      """.trimIndent()
    }
  }

  private fun obfuscateAllStringLiterals(source: String, helperCall: String, seedBase: Int): String {
    val sb = StringBuilder(source.length + 4096)
    val n = source.length
    var i = 0
    var counter = 1
    var annotationArgDepth = 0
    var expectingAnnotationParens = false
    var lastIdentifier = ""

    while (i < n) {
      val c = source[i]

      // Line comment
      if (c == '/' && i + 1 < n && source[i + 1] == '/') {
        val end = source.indexOf('\n', i + 2).let { if (it < 0) n else it + 1 }
        sb.append(source, i, end)
        i = end
        continue
      }

      // Block comment (strip legacy /*O*/ markers cleanly)
      if (c == '/' && i + 1 < n && source[i + 1] == '*') {
        val endIdx = source.indexOf("*/", i + 2)
        val end = if (endIdx < 0) n else endIdx + 2
        if (source.regionMatches(i, "/*O*/", 0, 5)) {
          i = end
        } else {
          sb.append(source, i, end)
          i = end
        }
        continue
      }

      // Char literal
      if (c == '\'') {
        val start = i
        i++
        while (i < n) {
          val ch = source[i++]
          if (ch == '\\' && i < n) {
            i++
          } else if (ch == '\'') {
            break
          }
        }
        sb.append(source, start, i)
        expectingAnnotationParens = false
        lastIdentifier = ""
        continue
      }

      // Annotations (@Foo or @Foo(...))
      if (c == '@') {
        sb.append(c)
        i++
        while (i < n && (source[i].isJavaIdentifierPart() || source[i] == '.')) {
          sb.append(source[i])
          i++
        }
        expectingAnnotationParens = true
        lastIdentifier = ""
        continue
      }

      if (expectingAnnotationParens) {
        if (c.isWhitespace()) {
          sb.append(c)
          i++
          continue
        } else if (c == '(') {
          annotationArgDepth = 1
          expectingAnnotationParens = false
          sb.append(c)
          i++
          continue
        } else {
          expectingAnnotationParens = false
        }
      }

      if (annotationArgDepth > 0) {
        if (c == '"') {
          val start = i
          i++
          while (i < n) {
            val ch = source[i++]
            if (ch == '\\' && i < n) {
              i++
            } else if (ch == '"') {
              break
            }
          }
          sb.append(source, start, i)
          continue
        }
        if (c == '(') annotationArgDepth++
        else if (c == ')') annotationArgDepth--
        sb.append(c)
        i++
        continue
      }

      // String literal
      if (c == '"') {
        val start = i
        i++
        val decoded = StringBuilder()
        var valid = true
        while (i < n) {
          val ch = source[i++]
          if (ch == '"') {
            break
          }
          if (ch == '\n' || ch == '\r') {
            valid = false
            break
          }
          if (ch == '\\') {
            if (i >= n) {
              valid = false
              break
            }
            when (val esc = source[i++]) {
              'n' -> decoded.append('\n')
              'r' -> decoded.append('\r')
              't' -> decoded.append('\t')
              'b' -> decoded.append('\b')
              'f' -> decoded.append('\u000C')
              '"' -> decoded.append('"')
              '\'' -> decoded.append('\'')
              '\\' -> decoded.append('\\')
              'u' -> {
                while (i < n && source[i] == 'u') i++
                if (i + 4 <= n) {
                  val hex = source.substring(i, i + 4)
                  val code = hex.toIntOrNull(16)
                  if (code != null) {
                    decoded.append(code.toChar())
                    i += 4
                  } else {
                    valid = false
                    break
                  }
                } else {
                  valid = false
                  break
                }
              }
              in '0'..'7' -> {
                var oct = esc - '0'
                if (i < n && source[i] in '0'..'7') {
                  oct = (oct shl 3) + (source[i++] - '0')
                  if (esc <= '3' && i < n && source[i] in '0'..'7') {
                    oct = (oct shl 3) + (source[i++] - '0')
                  }
                }
                decoded.append(oct.toChar())
              }
              else -> {
                valid = false
                break
              }
            }
          } else {
            decoded.append(ch)
          }
        }
        val rawLiteral = source.substring(start, i)
        val decodedStr = decoded.toString()
        val rawBytes = decodedStr.toByteArray(Charsets.UTF_8)
        if (!valid || lastIdentifier == "case" || rawBytes.size < 2) {
          sb.append(rawLiteral)
        } else {
          val seed = ((seedBase xor (counter * 0x45D9F3B)) or 1)
          counter++
          var s = seed xor 0x5A3C96E1
          val encoded = rawBytes.mapIndexed { idx, b ->
            s = s xor (s shl 13)
            s = s xor (s ushr 17)
            s = s xor (s shl 5)
            val rot = ((s ushr 16) + idx * 19) and 0xFF
            val enc = (b.toInt() and 0xFF) xor (s and 0xFF) xor rot
            "(byte)0x%02X".format(enc)
          }.joinToString(",")
          sb.append("$helperCall($seed,new byte[]{$encoded})")
        }
        lastIdentifier = ""
        continue
      }

      if (c.isJavaIdentifierStart()) {
        val idStart = i
        i++
        while (i < n && source[i].isJavaIdentifierPart()) {
          i++
        }
        lastIdentifier = source.substring(idStart, i)
        sb.append(lastIdentifier)
        continue
      }

      if (!c.isWhitespace()) {
        lastIdentifier = ""
      }
      sb.append(c)
      i++
    }
    return sb.toString()
  }
}

androidComponents {
  onVariants { variant ->
    val capName = variant.name.replaceFirstChar { it.uppercase() }
    val buildGuardTask = tasks.register<BuildGuardDexTask>("build${capName}GuardDex") {
      javaSource.set(layout.projectDirectory.file("src/main/guard/com/dspro/guard/DsProGuardProvider.java"))
      guardSources.from(fileTree("src/main/guard") { include("**/*.java") })
      coreSources.from(fileTree("src/main/core") { include("**/*.java") })
      sdkDirectory.set(androidComponents.sdkComponents.sdkDirectory)
      outputAssetsDir.set(layout.buildDirectory.dir("generated/dspro_guard_assets/${variant.name}"))
    }
    variant.sources.assets?.addGeneratedSourceDirectory(buildGuardTask, BuildGuardDexTask::outputAssetsDir)
  }
}

// Configure the Secrets Gradle Plugin to use .env and .env.example files
// to match the convention used in Web projects.
secrets {
  propertiesFileName = ".env"
  defaultPropertiesFileName = ".env.example"
  ignoreList.add("FIREBASE_APPCHECK_DEBUG_TOKEN")
}

googleServices { missingGoogleServicesStrategy = MissingGoogleServicesStrategy.WARN }

// Some unused dependencies are commented out below instead of being removed.
// This makes it easy to add them back in the future if needed.
dependencies {
  implementation(platform(libs.androidx.compose.bom))
  // implementation(platform(libs.firebase.bom))
  // implementation(libs.accompanist.permissions)
  implementation(libs.androidx.activity.compose)
  // implementation(libs.androidx.camera.camera2)
  // implementation(libs.androidx.camera.core)
  // implementation(libs.androidx.camera.lifecycle)
  // implementation(libs.androidx.camera.view)
  implementation(libs.androidx.compose.material.icons.core)
  implementation(libs.androidx.compose.material.icons.extended)
  implementation(libs.androidx.compose.material3)
  implementation(libs.androidx.compose.ui)
  implementation(libs.androidx.compose.ui.graphics)
  implementation(libs.androidx.compose.ui.tooling.preview)
  implementation(libs.androidx.core.ktx)
  // implementation(libs.androidx.datastore.preferences)
  implementation(libs.androidx.lifecycle.runtime.compose)
  implementation(libs.androidx.lifecycle.runtime.ktx)
  implementation(libs.androidx.lifecycle.viewmodel.compose)
  // implementation(libs.androidx.navigation.compose)
  // implementation(libs.androidx.room.ktx)
  // implementation(libs.androidx.room.runtime)
  // implementation(libs.coil.compose)
  // implementation(libs.converter.moshi)
  // implementation(libs.firebase.ai)
  // Uncomment to use Firestore:
  // implementation(libs.firebase.firestore)

  // Uncomment ALL FOUR of the following dependencies together to use Firebase Auth and Google
  // Sign-In via Credential Manager:
  // implementation(libs.firebase.auth)
  // implementation(libs.androidx.credentials)
  // implementation(libs.androidx.credentials.play.services)
  // implementation(libs.googleid)
  // implementation(libs.firebase.appcheck.recaptcha)
  // implementation(libs.firebase.appcheck.debug)
  implementation(libs.kotlinx.coroutines.android)
  implementation(libs.kotlinx.coroutines.core)
  // implementation(libs.kotlinx.serialization.json)
  // implementation(libs.logging.interceptor)
  // implementation(libs.moshi.kotlin)
  // implementation(libs.okhttp)
  // implementation(libs.play.services.location)
  // implementation(libs.retrofit)
  testImplementation(libs.androidx.compose.ui.test.junit4)
  testImplementation(libs.androidx.core)
  testImplementation(libs.androidx.junit)
  testImplementation(libs.junit)
  testImplementation(libs.kotlinx.coroutines.test)
  testImplementation(libs.robolectric)
  androidTestImplementation(platform(libs.androidx.compose.bom))
  androidTestImplementation(libs.androidx.compose.ui.test.junit4)
  androidTestImplementation(libs.androidx.espresso.core)
  androidTestImplementation(libs.androidx.junit)
  androidTestImplementation(libs.androidx.runner)
  debugImplementation(libs.androidx.compose.ui.test.manifest)
  debugImplementation(libs.androidx.compose.ui.tooling)
  // "ksp"(libs.androidx.room.compiler)
  // "ksp"(libs.moshi.kotlin.codegen)
}
