#pragma once
// gtade_guard.h — Fail-fast gate untuk GTA DE Mod Installer.
//
// Syarat lolos (ketiganya, tanpa pengecualian):
//   1. Android 15+ (API level >= 35)
//   2. 64-bit only, minimal ARMv8 ke atas (aarch64; ARMv8.1/8.2/ARMv9
//      yang kompatibel arm64 boleh; 32-bit / x86 tolak)
//   3. BUKAN emulator (emulator apa pun diblokir, walau Android 15+
//      dan ARM64 — aturan ini membatalkan aturan lama yang membolehkan
//      emulator ARM64)
//
// Check ini jalan di C++ lib, BUKAN hanya di Java: kalau check Java
// di-patch / di-bypass, check C++ tetap jalan. Check diulang di
// setiap titik penting (startup, open, edit, save, install, list),
// bukan sekali di awal.
// Log hanya kategori umum ("Unsupported Android version",
// "32-bit library detected", "Emulator blocked",
// "Integrity check failed") — tanpa detail internal check.
#include <cstddef>

namespace gtade {

// Kode operasi untuk GtaDeGuardEnforceForOp().
enum GuardOp {
    kOpStartup = 0,
    kOpOpen = 1,    // buka / validasi / list isi .pak
    kOpEdit = 2,    // ubah mod terpasang (enable/disable/hapus)
    kOpSave = 3,    // tulis .pak (install / backup / extract)
    kOpInstall = 4, // install mod ke folder paks/
    kOpList = 5,    // list mod terpasang
};

// Kode kegagalan GtaDeGuardCheck().
enum GuardFailure {
    kGuardOk = 0,
    kGuardUnsupportedAndroid = 1, // SDK < 35
    kGuardUnsupportedAbi = 2,     // bukan aarch64 / di bawah ARMv8 / 32-bit
    kGuardEmulator = 3,           // emulator terdeteksi
    kGuardIntegrity = 4,          // .so / native lib dir tidak sesuai
};

// Jalankan semua check. 0 = lolos; selain itu salah satu kode di atas.
// Tidak pernah log detail internal — hanya kategori di enforce.
int GuardCheck();

// DINONAKTIFKAN TOTAL (v1.3.1, atas instruksi user): tidak lagi
// fail-fast. Bila GuardCheck() gagal, hanya di-log sebagai warning
// (ANDROID_LOG_WARN) dan fungsi kembali normal — TIDAK PERNAH abort().
// Bila lolos, kembali normal seperti biasa.
void GuardEnforce();

// Sama seperti GuardEnforce(), tapi untuk satu operasi. Check yang
// dijalankan sama persis (startup/open/edit/save/install/list semua
// memanggil check yang sama di C++).
void GuardEnforceForOp(int op);
int GuardCheckForOp(int op);

// Cek integritas dasar native lib dir: path harus mengandung "arm64",
// tidak boleh ada subdir/file 32-bit (armeabi-v7a / x86 / arm),
// dan libpakunpacker.so harus ada. 0 = lolos, kGuardIntegrity = gagal.
int GuardVerifySoDir(const char* nativeLibDir);

} // namespace gtade
