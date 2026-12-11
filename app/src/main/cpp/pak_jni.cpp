#include <jni.h>
#include <string>
#include <vector>
#include <android/log.h>
#include "engine.h"
#include "gtade/gtade_guard.h"

#define LOG_TAG "PakUnpacker"

static JavaVM* g_vm = nullptr;
static jclass g_nativeLibClass = nullptr;
static jmethodID g_onLogMethod = nullptr;

static void JniLogCallback(int, const char* msg) {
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

JNIEXPORT jint JNI_OnLoad(JavaVM* vm, void*) {
    g_vm = vm;
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) return JNI_VERSION_1_6;
    jclass local = env->FindClass("com/hozinking/pakunpacker/NativeLib");
    if (local) {
        g_nativeLibClass = (jclass)env->NewGlobalRef(local);
        env->DeleteLocalRef(local);
        g_onLogMethod = env->GetStaticMethodID(g_nativeLibClass, "onNativeLog", "(ILjava/lang/String;)V");
    }
    PakSetLogCallback(JniLogCallback);
    return JNI_VERSION_1_6;
}

static std::string JsonEscape(const std::string& s) {
    std::string out; out.reserve(s.size() + 8);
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
                    if (c < 0x20) { char buf[8]; snprintf(buf, sizeof(buf), "\\u%04x", c); out += buf; }
                    else { out += (char)c; }
            }
            i++; continue;
        }
        size_t len = (c >= 0xF0) ? 4 : (c >= 0xE0) ? 3 : (c >= 0xC2) ? 2 : 0;
        bool valid = len > 0 && i + len <= s.size();
        for (size_t k = 1; valid && k < len; k++) valid = ((unsigned char)s[i + k] & 0xC0) == 0x80;
        if (valid) { out.append(s, i, len); i += len; }
        else { out += "\xEF\xBF\xBD"; i++; }
    }
    return out;
}

static jstring NewJsonString(JNIEnv* env, const std::string& json) {
    jstring j = env->NewStringUTF(json.c_str());
    if (j) return j;
    env->ExceptionClear();
    return env->NewStringUTF("{\"ok\":false,\"code\":-10,\"error\":\"out of memory\"}");
}

static std::string JStringToStd(JNIEnv* env, jstring s) {
    if (!s) return std::string();
    const char* c = env->GetStringUTFChars(s, nullptr);
    std::string out = c ? c : "";
    if (c) env->ReleaseStringUTFChars(s, c);
    return out;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_engineVersion(JNIEnv* env, jclass) {
    return env->NewStringUTF("PR-Pak-Tool 1.20");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_listEntries(JNIEnv* env, jclass, jstring pakPath) {
    // Fail-fast gate di C++ (Android 15+ / ARMv8+ / anti-emulator):
    // diulang di setiap operasi, bukan sekali di startup.
    gtade::GuardEnforce();
    const std::string path = JStringToStd(env, pakPath);
    PakHeaderInfo header;
    std::vector<PakEntryInfo> entries;
    std::string error;
    const int status = PakListEntries(path.c_str(), &header, &entries, &error);
    if (status != PAK_OK) {
        return NewJsonString(env, "{\"ok\":false,\"code\":" + std::to_string(status) +
            ",\"error\":\"" + JsonEscape(PakErrorString(status)) +
            "\",\"detail\":\"" + JsonEscape(error) + "\"}");
    }
    std::string json = "{\"ok\":true,\"version\":" + std::to_string(header.version) +
        ",\"mountPoint\":\"" + JsonEscape(header.mountPoint) + "\",\"numEntries\":" +
        std::to_string(header.numEntries) + ",\"fileSize\":" + std::to_string(header.fileSize) +
        ",\"gameId\":\"" + JsonEscape(header.gameId) + "\",\"entries\":[";
    for (size_t i = 0; i < entries.size(); ++i) {
        const auto& e = entries[i];
        if (i) json += ',';
        json += "{\"name\":\"" + JsonEscape(e.name) + "\",\"size\":" + std::to_string(e.size) +
            ",\"compressedSize\":" + std::to_string(e.compressedSize) + ",\"hash\":\"" +
            JsonEscape(e.hashHex) + "\",\"compression\":" + std::to_string(e.compressionMethod) +
            ",\"encrypted\":" + std::to_string(e.encrypted) + ",\"flag\":" +
            std::to_string(e.encryptionFlag) + ",\"keyId\":" + std::to_string(e.encryptionKeyId) + "}";
    }
    json += "]}";
    return NewJsonString(env, json);
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_extractAll(JNIEnv* env, jclass, jstring pakPath, jstring outDir) {
    gtade::GuardEnforce();
    const std::string path = JStringToStd(env, pakPath);
    const std::string output = JStringToStd(env, outDir);
    std::string extractRoot;
    std::string error;
    const int status = PakExtractAll(path.c_str(), output.c_str(), &extractRoot, &error);
    if (status != PAK_OK) {
        return NewJsonString(env, "{\"ok\":false,\"code\":" + std::to_string(status) +
            ",\"error\":\"" + JsonEscape(PakErrorString(status)) +
            "\",\"detail\":\"" + JsonEscape(error) + "\"}");
    }
    return NewJsonString(env, "{\"ok\":true,\"extractRoot\":\"" + JsonEscape(extractRoot) + "\"}");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_verifyResults(JNIEnv* env, jclass) {
    gtade::GuardEnforce();
    const auto& results = PakGetVerifyResults();
    std::string json = "{\"results\":[";
    for (size_t i = 0; i < results.size(); ++i) {
        if (i) json += ',';
        json += "{\"name\":\"" + JsonEscape(results[i].name) + "\",\"ok\":" +
            std::to_string(results[i].status == 1 ? 1 : 0) + "}";
    }
    json += "]}";
    return NewJsonString(env, json);
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_repackAll(JNIEnv* env, jclass, jstring refPakPath, jstring injectDir, jstring outPakPath) {
    gtade::GuardEnforce();
    std::string refPath = JStringToStd(env, refPakPath);
    std::string injDir = JStringToStd(env, injectDir);
    std::string outPath = JStringToStd(env, outPakPath);
    
    PakRepackConfig config;
    config.compressionMethod = 1; // ZLIB
    config.compressionLevel = 9;
    config.encryptionFlag = 1;
    config.encryptionKeyId = 52;
    config.encryptionMode = 17;
    
    std::string error;
    int st = PakRepackAll(refPath.c_str(), injDir.c_str(), outPath.c_str(), &config, &error);
    
    std::string json;
    if (st == PAK_OK) json = "{\"ok\":true,\"message\":\"Repack berhasil\"}";
    else json = "{\"ok\":false,\"code\":" + std::to_string(st) + ",\"error\":\"" + JsonEscape(error) + "\"}";
    
    return NewJsonString(env, json);
}
