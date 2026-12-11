// single_engine_jni.cpp — SATU JEMBATAN JNI untuk Single Engine (v1.3.0).
//
// Ini satu-satunya JNI .pak yang dipakai UI (Kotlin memanggil
// NativeLib.engine*). TIDAK ADA logika di sini selain meneruskan
// parameter Java -> C++ (single_engine.cpp) dan hasil -> JSON.
// Setiap fungsi memanggil guard SATU engine dulu (kecuali
// engineGuardCheck yang hanya mengembalikan kode).
//
// JNI lama (pak_jni.cpp: listEntries/extractAll/repackAll,
// gtade_jni.cpp: gtaDe*) TETAP ADA di repo sebagai BACKUP dan tidak
// dihapus — hanya tidak dipakai jalur Single Engine. Nama fungsi
// JNI HARUS persis: Java_com_hozinking_pakunpacker_NativeLib_engine*
// — cocok dengan `external fun` di NativeLib.kt.
#include <jni.h>

#include <cstdio>
#include <string>

#include "single_engine.h"

namespace {

std::string JStringToStd(JNIEnv* env, jstring s) {
    if (!s) return std::string();
    const char* c = env->GetStringUTFChars(s, nullptr);
    std::string out = c ? c : "";
    if (c) env->ReleaseStringUTFChars(s, c);
    return out;
}

jstring NewJsonString(JNIEnv* env, const std::string& json) {
    jstring j = env->NewStringUTF(json.c_str());
    if (j) return j;
    env->ExceptionClear();
    return env->NewStringUTF("{\"ok\":false,\"error\":\"out of memory\"}");
}

std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += (char)c;
                }
        }
    }
    return out;
}

} // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_engineSingleVersion(JNIEnv* env, jclass) {
    return env->NewStringUTF("SingleEngine 1.4.0 (Epic/UE4.26, pak v8-v11)");
}

extern "C" JNIEXPORT void JNICALL
Java_com_hozinking_pakunpacker_NativeLib_engineGuardEnforce(JNIEnv*, jclass) {
    engine::GuardForOp(engine::kOpStartup);
}

extern "C" JNIEXPORT void JNICALL
Java_com_hozinking_pakunpacker_NativeLib_engineGuardEnforceForOp(JNIEnv*, jclass, jint op) {
    engine::GuardForOp((int)op);
}

extern "C" JNIEXPORT jint JNICALL
Java_com_hozinking_pakunpacker_NativeLib_engineGuardCheck(JNIEnv*, jclass) {
    return (jint)engine::GuardCheck();
}

extern "C" JNIEXPORT jint JNICALL
Java_com_hozinking_pakunpacker_NativeLib_engineVerifySoDir(JNIEnv* env, jclass, jstring dir) {
    return (jint)engine::VerifySoDir(JStringToStd(env, dir).c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_engineGameProfile(JNIEnv* env, jclass, jint id) {
    char out[4096];
    out[0] = '\0';
    if (engine::GameProfile((int)id, out, sizeof(out)) != 0) {
        return NewJsonString(env, "{\"ok\":false,\"error\":\"game id tidak dikenal\"}");
    }
    return NewJsonString(env, std::string(out));
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_engineCheckTargetPackage(JNIEnv* env, jclass, jstring pkg) {
    char out[4096];
    out[0] = '\0';
    if (engine::CheckTargetPackage(JStringToStd(env, pkg).c_str(), out, sizeof(out)) != 0) {
        return NewJsonString(env, "{\"ok\":false,\"error\":\"Package tidak valid.\"}");
    }
    return NewJsonString(env, std::string(out));
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_engineValidatePakFd(JNIEnv* env, jclass, jint fd, jlong size, jstring fileName, jstring keyHex) {
    char out[8192];
    out[0] = '\0';
    if (engine::ValidatePakFd((int)fd, (int64_t)size, JStringToStd(env, fileName).c_str(), JStringToStd(env, keyHex).c_str(), out, sizeof(out)) != 0) {
        return NewJsonString(env, "{\"ok\":false,\"status\":\"INVALID\",\"message\":\"Validasi gagal (kesalahan internal).\"}");
    }
    return NewJsonString(env, std::string(out));
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_engineListPakFd(JNIEnv* env, jclass, jint fd, jlong size, jstring fileName, jstring keyHex) {
    // Buffer heap 16 MB: daftar isi bisa ribuan entri — sama seperti
    // gtaDeRepackList. Index sendiri dibatasi 64 MB di parser.
    const size_t kBufSize = 16 * 1024 * 1024;
    char* out = new char[kBufSize];
    out[0] = '\0';
    const int rc = engine::ListPakFd((int)fd, (int64_t)size, JStringToStd(env, fileName).c_str(), JStringToStd(env, keyHex).c_str(), out, kBufSize);
    jstring result;
    if (rc != 0) {
        result = NewJsonString(env, "{\"ok\":false,\"error\":\"List isi .pak gagal (kesalahan internal).\"}");
    } else {
        result = NewJsonString(env, std::string(out));
    }
    delete[] out;
    return result;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_engineExtractPakFd(JNIEnv* env, jclass, jint fd, jlong size, jstring fileName, jstring outDir, jstring keyHex) {
    char out[8192];
    out[0] = '\0';
    if (engine::ExtractPakFd((int)fd, (int64_t)size, JStringToStd(env, fileName).c_str(),
                             JStringToStd(env, outDir).c_str(), JStringToStd(env, keyHex).c_str(), out, sizeof(out)) != 0) {
        return NewJsonString(env, "{\"ok\":false,\"error\":\"Extract .pak gagal (kesalahan internal).\"}");
    }
    return NewJsonString(env, std::string(out));
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_engineSha1Fd(JNIEnv* env, jclass, jint fd, jlong size) {
    char hex[41];
    hex[0] = '\0';
    if (engine::Sha1PakFd((int)fd, (int64_t)size, hex) != 0) {
        return NewJsonString(env, "{\"ok\":false,\"error\":\"Gagal hitung SHA-1.\"}");
    }
    return NewJsonString(env, std::string("{\"ok\":true,\"sha1\":\"") + hex + "\"}");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_engineCopyFd(JNIEnv* env, jclass, jint srcFd, jint dstFd, jlong size) {
    char out[4096];
    out[0] = '\0';
    if (engine::CopyPakFd((int)srcFd, (int)dstFd, (int64_t)size, out, sizeof(out)) != 0) {
        return NewJsonString(env, "{\"ok\":false,\"error\":\"Copy gagal (kesalahan internal).\"}");
    }
    return NewJsonString(env, std::string(out));
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_engineSafeTargetName(JNIEnv* env, jclass, jstring raw) {
    char out[512];
    out[0] = '\0';
    if (engine::SafeTargetName(JStringToStd(env, raw).c_str(), out, sizeof(out)) != 0) {
        return NewJsonString(env, "{\"ok\":false,\"error\":\"Nama file tidak aman / bukan .pak.\"}");
    }
    return NewJsonString(env, std::string("{\"ok\":true,\"name\":\"") + JsonEscape(out) + "\"}");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_engineToggleName(JNIEnv* env, jclass, jstring name, jboolean enable) {
    char out[512];
    out[0] = '\0';
    if (engine::TogglePakName(JStringToStd(env, name).c_str(), enable == JNI_TRUE, out, sizeof(out)) != 0) {
        return NewJsonString(env, "{\"ok\":false,\"error\":\"Nama mod tidak sesuai untuk toggle ini.\"}");
    }
    return NewJsonString(env, std::string("{\"ok\":true,\"name\":\"") + JsonEscape(out) + "\"}");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_engineRepackReplace(JNIEnv* env, jclass, jint srcFd, jlong srcSize, jstring srcName, jstring entryPath, jint replFd, jlong replSize, jint outFd, jstring keyHex) {
    char out[8192];
    out[0] = '\0';
    if (engine::RepackReplaceFd((int)srcFd, (int64_t)srcSize, JStringToStd(env, srcName).c_str(),
                                JStringToStd(env, entryPath).c_str(), (int)replFd, (int64_t)replSize,
                                (int)outFd, JStringToStd(env, keyHex).c_str(), out, sizeof(out)) != 0) {
        return NewJsonString(env, "{\"ok\":false,\"error\":\"Repack ganti file gagal (kesalahan internal).\"}");
    }
    return NewJsonString(env, std::string(out));
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_engineRepackAdd(JNIEnv* env, jclass, jint srcFd, jlong srcSize, jstring srcName, jstring entryPath, jint replFd, jlong replSize, jint outFd, jstring keyHex) {
    char out[8192];
    out[0] = '\0';
    if (engine::RepackAddFd((int)srcFd, (int64_t)srcSize, JStringToStd(env, srcName).c_str(),
                            JStringToStd(env, entryPath).c_str(), (int)replFd, (int64_t)replSize,
                            (int)outFd, JStringToStd(env, keyHex).c_str(), out, sizeof(out)) != 0) {
        return NewJsonString(env, "{\"ok\":false,\"error\":\"Repack tambah file gagal (kesalahan internal).\"}");
    }
    return NewJsonString(env, std::string(out));
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_engineRepackRemove(JNIEnv* env, jclass, jint srcFd, jlong srcSize, jstring srcName, jstring entryPath, jint outFd, jstring keyHex) {
    char out[8192];
    out[0] = '\0';
    if (engine::RepackRemoveFd((int)srcFd, (int64_t)srcSize, JStringToStd(env, srcName).c_str(),
                               JStringToStd(env, entryPath).c_str(), (int)outFd, JStringToStd(env, keyHex).c_str(), out, sizeof(out)) != 0) {
        return NewJsonString(env, "{\"ok\":false,\"error\":\"Repack hapus file gagal (kesalahan internal).\"}");
    }
    return NewJsonString(env, std::string(out));
}
