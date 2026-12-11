// gtade_jni.cpp — JEMBATAN TIPIS JNI untuk modul GTA DE.
//
// Aturan file ini: TIDAK ADA logika di sini selain meneruskan
// parameter Java -> C++ dan hasil C++ -> JSON string Java.
// Semua keputusan (guard, validasi, profil game, nama file, copy)
// ada di gtade_guard.cpp / gtade_games.cpp / gtade_pak.cpp.
//
// Setiap fungsi di bawah memanggil GtaDeGuardEnforce() DULU —
// kecuali gtaDeGuardCheck (mengembalikan kode, bukan crash) dan
// gtaDeGuardEnforce itu sendiri. Jadi check Android 15+ / ARMv8+ /
// anti-emulator diulang di setiap operasi, bukan sekali di startup.
//
// Nama fungsi JNI HARUS persis: Java_com_hozinking_pakunpacker_
// NativeLib_<nama> — cocok dengan `external fun` di NativeLib.kt.
// Simbol internal gtade_* disembunyikan (-fvisibility=hidden);
// hanya fungsi JNI ini yang diekspor (wajib, supaya JVM menemukannya).
#include <jni.h>
#include <cstdio>
#include <string>
#include "gtade_guard.h"
#include "gtade_games.h"
#include "gtade_pak.h"
#include "gtade_repack.h"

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

extern "C" JNIEXPORT void JNICALL
Java_com_hozinking_pakunpacker_NativeLib_gtaDeGuardEnforce(JNIEnv*, jclass) {
    gtade::GuardEnforce();
}

extern "C" JNIEXPORT void JNICALL
Java_com_hozinking_pakunpacker_NativeLib_gtaDeGuardEnforceForOp(JNIEnv*, jclass, jint op) {
    gtade::GuardEnforceForOp((int)op);
}

extern "C" JNIEXPORT jint JNICALL
Java_com_hozinking_pakunpacker_NativeLib_gtaDeGuardCheck(JNIEnv*, jclass) {
    return (jint)gtade::GuardCheck();
}

extern "C" JNIEXPORT jint JNICALL
Java_com_hozinking_pakunpacker_NativeLib_gtaDeVerifySoDir(JNIEnv* env, jclass, jstring dir) {
    gtade::GuardEnforce();
    return (jint)gtade::GuardVerifySoDir(JStringToStd(env, dir).c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_gtaDeGameProfile(JNIEnv* env, jclass, jint id) {
    gtade::GuardEnforce();
    const gtade::GameProfile* g = gtade::GameById((int)id);
    if (!g) return NewJsonString(env, "{\"ok\":false,\"error\":\"game id tidak dikenal\"}");
    std::string json = "{\"ok\":true,\"id\":" + std::to_string(g->id);
    json += ",\"displayName\":\"" + JsonEscape(g->displayName) + "\"";
    json += ",\"shortName\":\"" + JsonEscape(g->shortName) + "\"";
    json += ",\"packageName\":\"" + JsonEscape(g->packageName) + "\"";
    json += ",\"supportedVersion\":\"" + JsonEscape(g->supportedVersion) + "\"";
    json += ",\"updatedOn\":\"" + JsonEscape(g->updatedOn) + "\"";
    json += ",\"playStoreUrl\":\"" + JsonEscape(g->playStoreUrl) + "\"}";
    return NewJsonString(env, json);
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_gtaDeCheckTargetPackage(JNIEnv* env, jclass, jstring pkg) {
    gtade::GuardEnforce();
    const std::string packageName = JStringToStd(env, pkg);
    const gtade::GameProfile* g = gtade::GameByPackage(packageName.c_str());
    if (g) {
        std::string json = "{\"ok\":true,\"gameId\":" + std::to_string(g->id);
        json += ",\"packageName\":\"" + JsonEscape(g->packageName) + "\"}";
        return NewJsonString(env, json);
    }
    if (gtade::IsClassicPackage(packageName.c_str())) {
        return NewJsonString(env, "{\"ok\":false,\"classic\":true,\"error\":\"Itu paket game Classic (bukan DE). Mod .pak DE tidak jalan di game Classic.\"}");
    }
    return NewJsonString(env, "{\"ok\":false,\"classic\":false,\"error\":\"Package bukan GTA DE resmi.\"}");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_gtaDeValidatePakFd(JNIEnv* env, jclass, jint fd, jlong size, jstring fileName) {
    gtade::GuardEnforce();
    const std::string name = JStringToStd(env, fileName);
    char out[8192];
    out[0] = '\0';
    if (gtade::ValidatePakFd((int)fd, (int64_t)size, name.c_str(), out, sizeof(out)) != 0) {
        return NewJsonString(env, "{\"ok\":false,\"status\":\"INVALID\",\"message\":\"Validasi gagal (kesalahan internal).\"}");
    }
    return NewJsonString(env, std::string(out));
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_gtaDeSha1Fd(JNIEnv* env, jclass, jint fd, jlong size) {
    gtade::GuardEnforce();
    char hex[41];
    hex[0] = '\0';
    if (gtade::Sha1Fd((int)fd, (int64_t)size, hex) != 0) {
        return NewJsonString(env, "{\"ok\":false,\"error\":\"Gagal hitung SHA-1.\"}");
    }
    return NewJsonString(env, std::string("{\"ok\":true,\"sha1\":\"") + hex + "\"}");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_gtaDeCopyFd(JNIEnv* env, jclass, jint srcFd, jint dstFd, jlong size) {
    gtade::GuardEnforce();
    char out[4096];
    out[0] = '\0';
    if (gtade::CopyFd((int)srcFd, (int)dstFd, (int64_t)size, out, sizeof(out)) != 0) {
        return NewJsonString(env, "{\"ok\":false,\"error\":\"Copy gagal (kesalahan internal).\"}");
    }
    return NewJsonString(env, std::string(out));
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_gtaDeSafeTargetName(JNIEnv* env, jclass, jstring raw) {
    gtade::GuardEnforce();
    const std::string name = JStringToStd(env, raw);
    char out[512];
    out[0] = '\0';
    if (gtade::SafeTargetName(name.c_str(), out, sizeof(out)) != 0) {
        return NewJsonString(env, "{\"ok\":false,\"error\":\"Nama file tidak aman / bukan .pak.\"}");
    }
    return NewJsonString(env, std::string("{\"ok\":true,\"name\":\"") + JsonEscape(out) + "\"}");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_gtaDeToggleName(JNIEnv* env, jclass, jstring name, jboolean enable) {
    gtade::GuardEnforce();
    const std::string in = JStringToStd(env, name);
    char out[512];
    out[0] = '\0';
    if (gtade::ToggleName(in.c_str(), enable == JNI_TRUE, out, sizeof(out)) != 0) {
        return NewJsonString(env, "{\"ok\":false,\"error\":\"Nama mod tidak sesuai untuk toggle ini.\"}");
    }
    return NewJsonString(env, std::string("{\"ok\":true,\"name\":\"") + JsonEscape(out) + "\"}");
}

// === REPACK / EDIT-SAVE .pak GTA DE (gtade_repack.cpp) ===
// Semua logika (parse index Epic, ganti/tambah/hapus, tulis .pak
// baru, verifikasi) ada di C++. JNI di sini hanya meneruskan fd
// dan JSON — sama seperti fungsi GTA DE lain di file ini.
// Setiap fungsi memanggil GuardEnforce() dulu (Android 15+ /
// ARMv8+ / anti-emulator); gagal = abort() di C++.
// CATATAN: JNI `repackAll` lama di pak_jni.cpp (PUBGM, footer
// 0x506E0406 + SM4) TIDAK dipakai untuk GTA DE dan TIDAK di-wire
// ke Kotlin — repack GTA DE hanya lewat 4 fungsi di bawah ini.
extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_gtaDeRepackList(JNIEnv* env, jclass, jint fd, jlong size, jstring fileName) {
    gtade::GuardEnforce();
    const std::string name = JStringToStd(env, fileName);
    // Buffer heap 16 MB: daftar isi bisa ribuan entri (JSON ~200 byte
    // per entri) — buffer stack 256 KB akan terpotong. Batas ini
    // cukup untuk ~80 ribu entri; index sendiri dibatasi 64 MB.
    const size_t kBufSize = 16 * 1024 * 1024;
    char* out = new char[kBufSize];
    out[0] = '\0';
    const int rc = gtade::RepackListEpicFd((int)fd, (int64_t)size, name.c_str(), nullptr, out, kBufSize);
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
Java_com_hozinking_pakunpacker_NativeLib_gtaDeRepackReplace(JNIEnv* env, jclass, jint srcFd, jlong srcSize, jstring srcName, jstring entryPath, jint replFd, jlong replSize, jint outFd) {
    gtade::GuardEnforce();
    const std::string src = JStringToStd(env, srcName);
    const std::string path = JStringToStd(env, entryPath);
    char out[8192];
    out[0] = '\0';
    if (gtade::RepackReplaceFd((int)srcFd, (int64_t)srcSize, src.c_str(), path.c_str(),
                               (int)replFd, (int64_t)replSize, (int)outFd, nullptr, out, sizeof(out)) != 0) {
        return NewJsonString(env, "{\"ok\":false,\"error\":\"Repack ganti file gagal (kesalahan internal).\"}");
    }
    return NewJsonString(env, std::string(out));
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_gtaDeRepackAdd(JNIEnv* env, jclass, jint srcFd, jlong srcSize, jstring srcName, jstring entryPath, jint replFd, jlong replSize, jint outFd) {
    gtade::GuardEnforce();
    const std::string src = JStringToStd(env, srcName);
    const std::string path = JStringToStd(env, entryPath);
    char out[8192];
    out[0] = '\0';
    if (gtade::RepackAddFd((int)srcFd, (int64_t)srcSize, src.c_str(), path.c_str(),
                           (int)replFd, (int64_t)replSize, (int)outFd, nullptr, out, sizeof(out)) != 0) {
        return NewJsonString(env, "{\"ok\":false,\"error\":\"Repack tambah file gagal (kesalahan internal).\"}");
    }
    return NewJsonString(env, std::string(out));
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_gtaDeRepackRemove(JNIEnv* env, jclass, jint srcFd, jlong srcSize, jstring srcName, jstring entryPath, jint outFd) {
    gtade::GuardEnforce();
    const std::string src = JStringToStd(env, srcName);
    const std::string path = JStringToStd(env, entryPath);
    char out[8192];
    out[0] = '\0';
    if (gtade::RepackRemoveFd((int)srcFd, (int64_t)srcSize, src.c_str(), path.c_str(),
                              (int)outFd, nullptr, out, sizeof(out)) != 0) {
        return NewJsonString(env, "{\"ok\":false,\"error\":\"Repack hapus file gagal (kesalahan internal).\"}");
    }
    return NewJsonString(env, std::string(out));
}
