# Add project specific ProGuard rules here.
# You can control the set of applied configuration files using the
# proguardFiles setting in build.gradle.
#
# For more details, see
#   http://developer.android.com/guide/developing/tools/proguard.html

# If your project uses WebView with JS, uncomment the following
# and specify the fully qualified class name to the JavaScript interface
# class:
#-keepclassmembers class fqcn.of.javascript.interface.for.webview {
#   public *;
#}

# Uncomment this to preserve the line number information for
# debugging stack traces.
#-keepattributes SourceFile,LineNumberTable

# If you keep the line number information, uncomment this to
# hide the original source file name.
#-renamesourcefileattribute SourceFile

# === GTA DE hardening (R8) ===
# JNI bridge: semua `external fun` di NativeLib HARUS dipertahankan
# (dipanggil native lewat nama). onNativeLog dipanggil dari native.
-keep class com.hozinking.pakunpacker.NativeLib {
    native <methods>;
    public static void onNativeLog(int, java.lang.String);
    <fields>;
}
# Application + Activity: dipakai lewat manifest / Intent.
-keep class com.hozinking.pakunpacker.PakUnpackerApp { *; }
-keep class com.hozinking.pakunpacker.MainActivity { *; }
-keep class com.hozinking.pakunpacker.gtade.GtaDeModActivity { *; }
# ViewBinding: konstruktor / field binding dipakai refleksi build.
-keep class com.hozinking.pakunpacker.databinding.** { *; }
# Model yang dibaca lewat refleksi JSON / adapter — pertahankan field.
-keepclassmembers class com.hozinking.pakunpacker.PakEntry { *; }
