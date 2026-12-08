// Thin JNI wrapper over engine.h. All unpacking logic lives in the
// engine; this file only converts between Java and C++ and forwards
// native log lines back to Kotlin (for the progress + log view).
//
// The native library is loaded once by NativeLib (Kotlin). Extraction
// runs on a Kotlin IO coroutine thread, so the log callback attaches
// the calling native thread to the JVM when needed.

#include <jni.h>
#include <string>
#include <vector>
#include <android/log.h>

#include "engine.h"

#define LOG_TAG "PakUnpacker"

static JavaVM* g_vm = nullptr;
static jclass g_nativeLibClass = nullptr;   // global ref
static jmethodID g_onLogMethod = nullptr;   // NativeLib.onNativeLog(I;Ljava/lang/String;)V

static void JniLogCallback(int /*type*/, const char* msg) {
    __android_log_print(ANDROID_LOG_INFO, LOG_TAG, "%s", msg);
    if (!g_vm || !g_nativeLibClass || !g_onLogMethod) return;
    JNIEnv* env = nullptr;
    bool attached = false;
    if (g_vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        if (g_vm->AttachCurrentThread(&env, nullptr) != JNI_OK) return;
        attached = true;
    }
    jstring jmsg = env->NewStringUTF(msg ? msg : "");
    if (jmsg) {
        env->CallStaticVoidMethod(g_nativeLibClass, g_onLogMethod, 0, jmsg);
        env->DeleteLocalRef(jmsg);
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
    if (attached) g_vm->DetachCurrentThread();
}

JNIEXPORT jint JNI_OnLoad(JavaVM* vm, void* /*reserved*/) {
    g_vm = vm;
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK)
        return JNI_VERSION_1_6;
    jclass local = env->FindClass("com/hozinking/pakunpacker/NativeLib");
    if (local) {
        g_nativeLibClass = (jclass)env->NewGlobalRef(local);
        env->DeleteLocalRef(local);
        g_onLogMethod = env->GetStaticMethodID(
            g_nativeLibClass, "onNativeLog", "(ILjava/lang/String;)V");
    }
    PakSetLogCallback(JniLogCallback);
    return JNI_VERSION_1_6;
}

static std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    // Nama entri di dalam .pak adalah byte mentah: bisa mengandung byte
    // yang bukan UTF-8 valid. NewStringUTF gagal (return NULL) untuk byte
    // seperti itu, dan seluruh JSON list/extract jadi null di Kotlin.
    // Jadi byte yang tidak membentuk UTF-8 valid diganti U+FFFD.
    for (size_t i = 0; i < s.size();) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x80) {
            switch (c) {
                case '"':  out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\n': out += "\\n";  break;
                case '\r': out += "\\r";  break;
                case '\t': out += "\\t";  break;
                default:
                    if (c < 0x20) {
                        char buf[8];
                        snprintf(buf, sizeof(buf), "\\u%04x", c);
                        out += buf;
                    } else {
                        out += (char)c;
                    }
            }
            i++;
            continue;
        }
        // Urutan multi-byte UTF-8: validasi panjang + continuation byte.
        size_t len = (c >= 0xF0) ? 4 : (c >= 0xE0) ? 3 : (c >= 0xC2) ? 2 : 0;
        bool valid = len > 0 && i + len <= s.size();
        for (size_t k = 1; valid && k < len; k++)
            valid = ((unsigned char)s[i + k] & 0xC0) == 0x80;
        if (valid) {
            out.append(s, i, len);
            i += len;
        } else {
            out += "\xEF\xBF\xBD";  // U+FFFD
            i++;
        }
    }
    return out;
}

// NewStringUTF bisa return NULL (OOM / string terlalu besar). Kalau itu
// terjadi, kembalikan JSON error kecil supaya Kotlin dapat pesan error
// yang bisa ditampilkan, bukan null yang jadi NPE.
static jstring NewJsonString(JNIEnv* env, const std::string& json) {
    jstring j = env->NewStringUTF(json.c_str());
    if (j) return j;
    env->ExceptionClear();
    jstring fallback = env->NewStringUTF(
        "{\"ok\":false,\"code\":-10,\"error\":\"out of memory\","
        "\"detail\":\"hasil terlalu besar untuk dikembalikan\"}");
    return fallback;  // bisa tetap NULL kalau OOM parah; Kotlin menangkapnya
}

static std::string EntriesToJson(const PakHeaderInfo& info,
                                 const std::vector<PakEntryInfo>& entries) {
    std::string j;
    j.reserve(1024 + entries.size() * 220);
    j += "{\"ok\":true,\"version\":";
    j += std::to_string(info.version);
    j += ",\"mountPoint\":\"";
    j += JsonEscape(info.mountPoint);
    j += "\",\"numEntries\":";
    j += std::to_string(info.numEntries);
    j += ",\"fileSize\":";
    j += std::to_string(info.fileSize);
    j += ",\"gameId\":\"";
    j += JsonEscape(info.gameId);
    j += "\",\"entries\":[";
    bool first = true;
    for (const auto& e : entries) {
        if (!first) j += ",";
        first = false;
        j += "{\"name\":\"";
        j += JsonEscape(e.name);
        j += "\",\"offset\":";
        j += std::to_string(e.offset);
        j += ",\"size\":";
        j += std::to_string(e.size);
        j += ",\"compressedSize\":";
        j += std::to_string(e.compressedSize);
        j += ",\"hash\":\"";
        j += e.hashHex;
        j += "\",\"compression\":";
        j += std::to_string(e.compressionMethod);
        j += ",\"encrypted\":";
        j += std::to_string(e.encrypted);
        j += ",\"flag\":";
        j += std::to_string(e.encryptionFlag);
        j += ",\"keyId\":";
        j += std::to_string(e.encryptionKeyId);
        j += "}";
    }
    j += "]}";
    return j;
}

static std::string ErrorJson(int code, const std::string& detail) {
    std::string j = "{\"ok\":false,\"code\":";
    j += std::to_string(code);
    j += ",\"error\":\"";
    j += JsonEscape(PakErrorString(code));
    j += "\",\"detail\":\"";
    j += JsonEscape(detail);
    j += "\"}";
    return j;
}

static std::string JStringToStd(JNIEnv* env, jstring s) {
    if (!s) return std::string();
    const char* c = env->GetStringUTFChars(s, nullptr);
    std::string out = c ? c : "";
    if (c) env->ReleaseStringUTFChars(s, c);
    return out;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_listEntries(
        JNIEnv* env, jclass /*clazz*/, jstring pakPath) {
    std::string path = JStringToStd(env, pakPath);
    PakHeaderInfo info;
    std::vector<PakEntryInfo> entries;
    std::string error;
    int st = PakListEntries(path.c_str(), &info, &entries, &error);
    std::string json = (st == PAK_OK)
        ? EntriesToJson(info, entries)
        : ErrorJson(st, error);
    return NewJsonString(env, json);
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_extractAll(
        JNIEnv* env, jclass /*clazz*/, jstring pakPath, jstring outDir) {
    std::string path = JStringToStd(env, pakPath);
    std::string dir = JStringToStd(env, outDir);
    std::string root, error;
    int st = PakExtractAll(path.c_str(), dir.c_str(), &root, &error);
    std::string json;
    if (st == PAK_OK) {
        json = "{\"ok\":true,\"extractRoot\":\"";
        json += JsonEscape(root);
        json += "\"}";
    } else {
        json = ErrorJson(st, error);
    }
    return NewJsonString(env, json);
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_engineVersion(
        JNIEnv* env, jclass /*clazz*/) {
    return env->NewStringUTF("PR-Pak-Tool 1.20 (unpack-only)");
}

// Per-entry stored-bytes SHA-1 results of the last extractAll call:
// {"results":[{"name":"...","ok":1}, ...]} — ok: 1 cocok, 0 tidak cocok,
// -1 gagal baca. Empty array if no extraction has run yet.
extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_verifyResults(
        JNIEnv* env, jclass /*clazz*/) {
    const std::vector<PakVerifyResult>& results = PakGetVerifyResults();
    std::string j = "{\"results\":[";
    bool first = true;
    for (const auto& r : results) {
        if (!first) j += ",";
        first = false;
        j += "{\"name\":\"";
        j += JsonEscape(r.name);
        j += "\",\"ok\":";
        j += std::to_string(r.status);
        j += "}";
    }
    j += "]}";
    return NewJsonString(env, j);
}
