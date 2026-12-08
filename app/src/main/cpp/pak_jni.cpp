// Thin JNI wrapper over engine.h.
#include <jni.h>
#include <string>
#include <vector>
#include <android/log.h>
#include "engine.h"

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
    for (size_t i = 0; i < s.size();) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x80) {
            switch (c) {
                case '"':  out += "\""; break;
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
        size_t len = (c >= 0xF0) ? 4 : (c >= 0xE0) ? 3 : (c >= 0xC2) ? 2 : 0;
        bool valid = len > 0 && i + len <= s.size();
        for (size_t k = 1; valid && k < len; k++)
            valid = ((unsigned char)s[i + k] & 0xC0) == 0x80;
        if (valid) { out.append(s, i, len); i += len; }
        else { out += "\xEF\xBF\xBD"; i++; }
    }
    return out;
}

static jstring NewJsonString(JNIEnv* env, const std::string& json) {
    jstring j = env->NewStringUTF(json.c_str());
    if (j) return j;
    env->ExceptionClear();
    return env->NewStringUTF(
        "{\"ok\":false,\"code\":-10,\"error\":\"out of memory\","
        "\"detail\":\"hasil terlalu besar untuk dikembalikan\"}");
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
        j += "{\"name\":\""; j += JsonEscape(e.name);
        j += "\",\"offset\":"; j += std::to_string(e.offset);
        j += ",\"size\":"; j += std::to_string(e.size);
        j += ",\"compressedSize\":"; j += std::to_string(e.compressedSize);
        j += ",\"hash\":\""; j += e.hashHex;
        j += "\",\"compression\":"; j += std::to_string(e.compressionMethod);
        j += ",\"encrypted\":"; j += std::to_string(e.encrypted);
        j += ",\"flag\":"; j += std::to_string(e.encryptionFlag);
        j += ",\"keyId\":"; j += std::to_string(e.encryptionKeyId);
        j += "}";
    }
    j += "]}";
    return j;
}

static std::string ErrorJson(int code, const std::string& detail) {
    std::string j = "{\"ok\":false,\"code\":";
    j += std::to_string(code);
    j += ",\"error\":\""; j += JsonEscape(PakErrorString(code));
    j += "\",\"detail\":\""; j += JsonEscape(detail);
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
        JNIEnv* env, jclass, jstring pakPath) {
    std::string path = JStringToStd(env, pakPath);
    PakHeaderInfo info;
    std::vector<PakEntryInfo> entries;
    std::string error;
    int st = PakListEntries(path.c_str(), &info, &entries, &error);
    std::string json = (st == PAK_OK) ? EntriesToJson(info, entries) : ErrorJson(st, error);
    return NewJsonString(env, json);
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_extractAll(
        JNIEnv* env, jclass, jstring pakPath, jstring outDir) {
    std::string path = JStringToStd(env, pakPath);
    std::string dir = JStringToStd(env, outDir);
    std::string root, error;
    int st = PakExtractAll(path.c_str(), dir.c_str(), &root, &error);
    std::string json;
    if (st == PAK_OK) {
        json = "{\"ok\":true,\"extractRoot\":\""; json += JsonEscape(root); json += "\"}";
    } else {
        json = ErrorJson(st, error);
    }
    return NewJsonString(env, json);
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_engineVersion(JNIEnv* env, jclass) {
    return env->NewStringUTF("PR-Pak-Tool 1.20 (unpack + repack)");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_verifyResults(JNIEnv* env, jclass) {
    const std::vector<PakVerifyResult>& results = PakGetVerifyResults();
    std::string j = "{\"results\":[";
    bool first = true;
    for (const auto& r : results) {
        if (!first) j += ",";
        first = false;
        j += "{\"name\":\""; j += JsonEscape(r.name);
        j += "\",\"ok\":"; j += std::to_string(r.status);
        j += "}";
    }
    j += "]}";
    return NewJsonString(env, j);
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_repackAll(
        JNIEnv* env, jclass, jstring refPakPath, jstring injectDir, jstring outPakPath) {
    std::string refPath = JStringToStd(env, refPakPath);
    std::string injDir = JStringToStd(env, injectDir);
    std::string outPath = JStringToStd(env, outPakPath);
    PakRepackConfig config;
    config.compressionMethod = 1;
    config.compressionLevel = 9;
    config.encryptionFlag = 1;
    config.encryptionKeyId = 52;
    config.encryptionMode = 17;
    config.mode = "catcryp";
    std::string error;
    int st = PakRepackAll(refPath.c_str(), injDir.c_str(), outPath.c_str(), &config, &error);
    std::string json;
    if (st == PAK_OK) {
        json = "{\"ok\":true,\"message\":\"Repack berhasil\"}";
    } else {
        json = ErrorJson(st, error);
    }
    return NewJsonString(env, json);
}
