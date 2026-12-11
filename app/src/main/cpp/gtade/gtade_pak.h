#pragma once
// gtade_pak.h — Logika .pak GTA DE di C++ (streaming, anti-lag).
//
// Semua keputusan di sini: validasi struktur, SHA-1, copy, nama file.
// Kotlin hanya: buka fd dari SAF, teruskan ke sini, tampilkan hasil.
// - TIDAK ADA load seluruh file ke RAM: footer dari ekor (8 KB),
//   index dibaca streaming (SHA-1 per chunk 64 KB), mount + jumlah
//   entri dari 4 KB pertama index. Payload tidak pernah dibaca.
// - FILENAME-AGNOSTIC: satu-satunya cek nama adalah ekstensi ".pak".
//   "mod lambo.pak", "500-porcheboxster.pak", "my-mod.pak" diterima
//   sama seperti nama resmi. Tidak ada whitelist nama file.
// - Copy .pak dilakukan di sini (fd -> fd, chunk 64 KB) + verifikasi
//   SHA-1 kedua sisi di sini juga.
#include <cstddef>
#include <cstdint>

namespace gtade {

// Batas praktis (bukan whitelist nama).
const int64_t kMaxIndexBytes = 64LL * 1024 * 1024;
const int64_t kAbsoluteLimitBytes = 4LL * 1024 * 1024 * 1024;
const int64_t kLargeModWarningBytes = 512LL * 1024 * 1024;
const int kTailBytes = 8192;

// True bila nama berakhiran ".pak" (case-insensitive). Ini satu-satunya
// cek berbasis nama — bukan whitelist isi.
bool HasPakExtension(const char* fileName);

// Validasi .pak dari fd (seekable, dari SAF ParcelFileDescriptor).
// Mengisi outJson dengan hasil ("VALID" / "VALID_WITH_WARNINGS" /
// "NEEDS_KEY" / "NATIVE_REQUIRED" / "INVALID") + detail + pesan.
// 0 = JSON berhasil ditulis (status bisa INVALID — itu hasil, bukan
// error fungsi); < 0 = gagal tulis JSON / argumen buruk.
int ValidatePakFd(int fd, int64_t fileSize, const char* fileName,
                  char* outJson, size_t outJsonSize);

// SHA-1 streaming seluruh file dari fd. outHex minimal 41 byte.
// 0 = ok.
int Sha1Fd(int fd, int64_t fileSize, char* outHex41);

// Copy streaming srcFd -> dstFd (chunk 64 KB) + SHA-1 kedua sisi.
// dstFd harus seekable (untuk baca-balik verifikasi). Mengisi outJson
// {"ok":true,"copied":N,"sha1":"..."} atau {"ok":false,...}.
// 0 = JSON berhasil ditulis.
int CopyFd(int srcFd, int dstFd, int64_t size,
           char* outJson, size_t outJsonSize);

// Nama file tujuan yang aman (tolak '/', '\\', "..", kosong, non-.pak).
// 0 = ok (out terisi nama bersih); < 0 = tidak aman.
int SafeTargetName(const char* raw, char* out, size_t outSize);

// Nama setelah toggle enable/disable:
// enable=true:  "x.pak.disabled" -> "x.pak"
// enable=false: "x.pak" -> "x.pak.disabled"
// 0 = ok; < 0 = nama tidak sesuai kondisi.
int ToggleName(const char* name, bool enable, char* out, size_t outSize);

} // namespace gtade
