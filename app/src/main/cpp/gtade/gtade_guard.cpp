// gtade_guard.cpp — implementasi gate (lihat gtade_guard.h).
//
// PROTEKSI RUNTIME DINONAKTIFKAN TOTAL (v1.3.1, atas instruksi user):
// GuardEnforce() / GuardEnforceForOp() sekarang no-op — hasil check
// hanya di-log sebagai warning, TIDAK PERNAH abort() / throw.
// 64-bit only tetap dijamin di BUILD, bukan di runtime:
// abiFilters 'arm64-v8a' di app/build.gradle + #error __aarch64__
// di bawah (toolchain menolak ABI lain).
//
// Aturan file ini (untuk check yang tersisa):
// - Semua keputusan di sini, di C++. Java hanya memanggil.
// - Log hanya kategori umum. JANGAN log nilai properti, nama file,
//   atau detail internal check ke logcat.
#include "gtade_guard.h"

#include <android/api-level.h>
#include <android/log.h>
#include <cstdlib>
#include <ctype.h>
#include <dlfcn.h>
#include <dirent.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/utsname.h>
#include <unistd.h>

#if defined(__aarch64__)
#include <asm/hwcap.h>
#else
// Build ini 64-bit ARMv8+ only. Kalau toolchain mencoba build ABI lain,
// gagal di sini — jangan diam-diam menghasilkan .so 32-bit / x86.
#error "GTA DE build is 64-bit ARMv8+ only: __aarch64__ required"
#endif

#define GTADE_LOG_TAG "PakUnpacker"

namespace gtade {
namespace {

// Pesan log kategori umum — sengaja tanpa detail.
const char* kMsgAndroid = "Unsupported Android version";
const char* kMsgAbi = "32-bit library detected";
const char* kMsgEmu = "Emulator blocked";
const char* kMsgIntegrity = "Integrity check failed";

bool ContainsLower(const char* haystack, const char* needle) {
    if (!haystack || !needle) return false;
    const size_t nlen = strlen(needle);
    if (nlen == 0) return false;
    for (const char* p = haystack; *p; ++p) {
        size_t i = 0;
        for (; i < nlen; ++i) {
            const char c = p[i];
            if (c == '\0') break;
            if (tolower((unsigned char)c) != needle[i]) break;
        }
        if (i == nlen) return true;
    }
    return false;
}

bool PropContains(const char* prop, const char* needle) {
    char buf[PROP_VALUE_MAX];
    if (__system_property_get(prop, buf) <= 0) return false;
    return ContainsLower(buf, needle);
}

bool PropEquals(const char* prop, const char* value) {
    char buf[PROP_VALUE_MAX];
    if (__system_property_get(prop, buf) <= 0) return false;
    return strcmp(buf, value) == 0;
}

bool FileExists(const char* path) {
    return access(path, F_OK) == 0;
}

// --- Check 1: Android 15+ (API >= 35) ---
bool CheckAndroidVersion() {
    return android_get_device_api_level() >= 35;
}

// --- Check 2: 64-bit only, minimal ARMv8 ke atas ---
// aarch64 = ARMv8 baseline. ARMv8.1/8.2/ARMv9 adalah superset dan
// semuanya aarch64, jadi lolos. x86_64 / armv7 / 32-bit ditolak.
bool CheckAbi() {
    struct utsname uts;
    if (uname(&uts) != 0) return false;
    if (strcmp(uts.machine, "aarch64") != 0) return false;
    // Fitur baseline ARMv8: FP + ASIMD wajib ada di semua ARMv8+.
#ifdef HWCAP_FP
    const unsigned long hwcap = getauxval(AT_HWCAP);
    if ((hwcap & HWCAP_FP) == 0) return false;
#endif
#ifdef HWCAP_ASIMD
    const unsigned long hwcap2 = getauxval(AT_HWCAP);
    if ((hwcap2 & HWCAP_ASIMD) == 0) return false;
#endif
    return true;
}

// --- Check 3: emulator diblokir total ---
// Sinyal kuat (salah satu cukup): fingerprint/model/hardware khas
// emulator, properti qemu, atau file khas emulator. x86_64 sudah
// ditolak check ABI, tapi emulator ARM64 juga harus diblokir —
// jadi check ini tidak bergantung pada ABI.
bool CheckEmulator() {
    // Properti build khas emulator.
    static const char* kProps[] = {
        "ro.build.fingerprint",
        "ro.product.model",
        "ro.product.manufacturer",
        "ro.product.device",
        "ro.product.name",
        "ro.hardware",
    };
    static const char* kNeedles[] = {
        "generic", "sdk", "emulator", "goldfish", "ranchu",
        "vbox", "genymotion", "qemu",
    };
    for (size_t i = 0; i < sizeof(kProps) / sizeof(kProps[0]); ++i) {
        for (size_t j = 0; j < sizeof(kNeedles) / sizeof(kNeedles[0]); ++j) {
            if (PropContains(kProps[i], kNeedles[j])) return true;
        }
    }
    // Properti qemu eksplisit.
    if (PropEquals("ro.kernel.qemu", "1")) return true;
    // File khas emulator.
    if (FileExists("/dev/qemu_pipe")) return true;
    if (FileExists("/dev/socket/qemud")) return true;
    if (FileExists("/system/bin/qemu-props")) return true;
    return false;
}

// --- Check 4: integritas dasar .so sendiri ---
// .so yang sedang berjalan harus berasal dari APK sendiri:
// path-nya harus memuat "libpakunpacker.so" dan "arm64".
bool CheckSoSelf() {
    Dl_info info;
    if (dladdr((const void*)GuardCheck, &info) == 0) return false;
    if (!info.dli_fname) return false;
    if (!strstr(info.dli_fname, "libpakunpacker.so")) return false;
    if (!strstr(info.dli_fname, "arm64")) return false;
    return true;
}

const char* MessageFor(int code) {
    switch (code) {
        case kGuardUnsupportedAndroid: return kMsgAndroid;
        case kGuardUnsupportedAbi: return kMsgAbi;
        case kGuardEmulator: return kMsgEmu;
        case kGuardIntegrity: return kMsgIntegrity;
        default: return "Integrity check failed";
    }
}

} // namespace

int GuardCheck() {
    if (!CheckAndroidVersion()) return kGuardUnsupportedAndroid;
    if (!CheckAbi()) return kGuardUnsupportedAbi;
    if (CheckEmulator()) return kGuardEmulator;
    if (!CheckSoSelf()) return kGuardIntegrity;
    return kGuardOk;
}

int GuardCheckForOp(int /*op*/) {
    // Semua operasi menjalankan check yang SAMA. Tidak ada operasi
    // yang lebih longgar dari startup.
    return GuardCheck();
}

void GuardEnforce() {
    // DINONAKTIFKAN TOTAL (v1.3.1, atas instruksi user): hasil check
    // hanya di-log sebagai warning. TIDAK PERNAH abort(), apa pun
    // hasil GuardCheck() — aplikasi harus tetap membuka UI.
    const int code = GuardCheck();
    if (code != kGuardOk) {
        __android_log_print(ANDROID_LOG_WARN, GTADE_LOG_TAG,
                            "guard disabled: %s", MessageFor(code));
    }
}

void GuardEnforceForOp(int op) {
    // DINONAKTIFKAN TOTAL (v1.3.1, atas instruksi user): sama seperti
    // GuardEnforce() — hanya log warning, TIDAK PERNAH abort().
    const int code = GuardCheckForOp(op);
    if (code != kGuardOk) {
        __android_log_print(ANDROID_LOG_WARN, GTADE_LOG_TAG,
                            "guard disabled: %s", MessageFor(code));
    }
}

int GuardVerifySoDir(const char* nativeLibDir) {
    if (!nativeLibDir || !*nativeLibDir) return kGuardIntegrity;
    if (!strstr(nativeLibDir, "arm64")) return kGuardIntegrity;
    if (strstr(nativeLibDir, "/arm/") || strstr(nativeLibDir, "/x86")) return kGuardIntegrity;

    DIR* dir = opendir(nativeLibDir);
    if (!dir) return kGuardIntegrity;
    bool foundSelf = false;
    struct dirent* ent;
    while ((ent = readdir(dir)) != nullptr) {
        const char* name = ent->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        // Subdir ABI lain atau file .so yang bukan arm64 = tampering.
        if (strcmp(name, "armeabi-v7a") == 0 || strcmp(name, "armeabi") == 0 ||
            strcmp(name, "x86") == 0 || strcmp(name, "x86_64") == 0 ||
            strcmp(name, "arm") == 0) {
            closedir(dir);
            return kGuardIntegrity;
        }
        if (strcmp(name, "libpakunpacker.so") == 0) foundSelf = true;
    }
    closedir(dir);
    if (!foundSelf) return kGuardIntegrity;
    if (!CheckSoSelf()) return kGuardIntegrity;
    return kGuardOk;
}

} // namespace gtade
