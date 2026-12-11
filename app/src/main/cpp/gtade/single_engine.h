#pragma once
// single_engine.h — SATU ENGINE .pak untuk seluruh aplikasi (v1.3.0).
//
// INI satu-satunya jalur .pak yang dipakai UI (Kotlin memanggil
// fungsi-fungsi di sini lewat single_engine_jni.cpp). Semua operasi
// memakai SATU parser Epic/UE4.26 (LoadEpicPak di gtade_repack.cpp,
// dipakai bersama oleh validasi, list, extract, dan repack) dan
// SATU guard fail-fast (gtade_guard.cpp).
//
// Prinsip:
// - Satu chunk streaming: 64 KB (kSingleChunkBytes) untuk SEMUA
//   operasi — buka, validasi, list, extract, copy, repack. Tidak
//   ada fungsi yang me-load seluruh .pak ke RAM.
// - Satu guard: EngineGuardForOp(op) — check yang SAMA (Android 15+,
//   ARMv8+ 64-bit only, emulator diblokir) di awal SETIAP operasi.
//   Gagal = abort() di C++, tidak bisa ditangkap Java.
// - Satu buffer: tiap operasi memakai SATU scratch buffer 64 KB
//   (dialokasikan sekali per panggilan); tidak ada thread pool /
//   alokasi besar per fungsi.
// - Filename-agnostic: satu-satunya cek nama adalah ekstensi ".pak".
//
// TIDAK ADA FILE YANG DIHAPUS untuk penyatuan ini:
// - engine.cpp / prpak/* (PUBGM), gtade_pak.cpp (parser footer
//   kedua), gtade_jni.cpp, pak_jni.cpp, UePak.kt / PubgPak.kt /
//   NativeKeyScanner.kt (Kotlin warisan) TETAP ADA di repo sebagai
//   BACKUP dan TIDAK dipakai jalur Single Engine. JNI `repackAll`
//   PUBGM di pak_jni.cpp sudah dinonaktifkan (mengembalikan error,
//   tidak memanggil PakRepackAll) — fungsinya tetap ada, tidak dihapus.
// - Kalau Single Engine menolak sebuah .pak (mis. pak PUBGM /
//   terenkripsi), UI boleh jatuh kembali ke jalur backup lama —
//   fallback itu dicatat di tempat pemakaian, bukan di sini.
#include <cstddef>
#include <cstdint>

namespace engine {

// Satu chunk streaming untuk semua operasi (byte).
const size_t kSingleChunkBytes = 64 * 1024;

// Batas index .pak (sama seperti parser Epic).
const int64_t kSingleMaxIndexBytes = 64LL * 1024 * 1024;

// Kode operasi — SAMA dengan GuardOp di gtade_guard.h.
const int kOpStartup = 0;
const int kOpOpen = 1;
const int kOpEdit = 2;
const int kOpSave = 3;
const int kOpInstall = 4;
const int kOpList = 5;

// Guard fail-fast untuk satu operasi (abort bila gagal).
// Semua fungsi di bawah memanggil ini dulu secara internal.
void GuardForOp(int op);

// Validasi .pak (parser Epic tunggal). JSON seperti EpicValidateFd.
// aesKeyHex: kunci AES-256 hex (64 karakter) untuk index terenkripsi,
// atau null/kosong bila tidak ada.
int ValidatePakFd(int fd, int64_t fileSize, const char* fileName,
                  const char* aesKeyHex, char* outJson, size_t outJsonSize);

// Daftar isi .pak Epic (parser Epic tunggal). JSON seperti RepackListEpicFd.
int ListPakFd(int fd, int64_t fileSize, const char* fileName,
              const char* aesKeyHex, char* outJson, size_t outJsonSize);

// Extract semua isi .pak Epic ke outDir (streaming). JSON seperti EpicExtractAllFd.
int ExtractPakFd(int fd, int64_t fileSize, const char* fileName,
                 const char* outDir, const char* aesKeyHex,
                 char* outJson, size_t outJsonSize);

// Repack / edit-save (parser + writer Epic tunggal).
int RepackReplaceFd(int srcFd, int64_t srcSize, const char* srcName,
                    const char* entryPath, int replFd, int64_t replSize,
                    int outFd, const char* aesKeyHex,
                    char* outJson, size_t outJsonSize);
int RepackAddFd(int srcFd, int64_t srcSize, const char* srcName,
                const char* entryPath, int replFd, int64_t replSize,
                int outFd, const char* aesKeyHex,
                char* outJson, size_t outJsonSize);
int RepackRemoveFd(int srcFd, int64_t srcSize, const char* srcName,
                   const char* entryPath, int outFd, const char* aesKeyHex,
                   char* outJson, size_t outJsonSize);

// Utilitas .pak / install (delegasi ke gtade_pak / gtade_games).
int CopyPakFd(int srcFd, int dstFd, int64_t size,
              char* outJson, size_t outJsonSize);
int Sha1PakFd(int fd, int64_t fileSize, char* outHex41);
int SafeTargetName(const char* raw, char* out, size_t outSize);
int TogglePakName(const char* name, bool enable, char* out, size_t outSize);

// Profil game (data, bukan logika terpisah) — JSON seperti gtaDeGameProfile.
int GameProfile(int id, char* outJson, size_t outJsonSize);
// Cek package target — JSON seperti gtaDeCheckTargetPackage.
int CheckTargetPackage(const char* packageName, char* outJson, size_t outJsonSize);

// Cek integritas native lib dir (delegasi ke guard).
int VerifySoDir(const char* nativeLibDir);

// Hasil GuardCheck tanpa abort (0 = lolos).
int GuardCheck();

} // namespace engine
