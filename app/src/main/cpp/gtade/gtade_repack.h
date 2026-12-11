#pragma once
// gtade_repack.h — Repack / edit-save .pak GTA DE di C++ (Epic/UE4.26).
//
// SEMUA logika repack ada di sini (C++). Kotlin hanya UI tipis + JNI.
// JANGAN pakai engine lama `PakRepackAll` untuk GTA DE: fungsi itu
// menulis footer PUBGM (magic 0x506E0406) + enkripsi SM4 — format
// yang SALAH untuk GTA DE. Repack GTA DE harus format Epic standar
// (magic 0x5A6F12E1, UE4.26, pak versi 8), dan itulah yang
// diimplementasikan file ini.
//
// Format yang diimplementasikan (UE4.26, pak versi 3..8):
// - Footer (dari ekor file): GUID 16 byte + bEncryptedIndex 1 byte +
//   magic 0x5A6F12E1 + versi u32 + indexOffset i64 + indexSize i64 +
//   indexHash (SHA-1, 20 byte) + [versi>=8: 5 x 32 byte nama metode
//   kompresi]. Footer ditulis ulang dengan versi + GUID + daftar
//   metode yang SAMA seperti pak sumber (disalin verbatim).
// - Index: FString mount point + u32 jumlah entri + [u64 pathHashSeed
//   hanya versi>=10 — TIDAK didukung, ditolak] + record entri +
//   directory tree (file dulu, lalu subdirektori; count i32;
//   nama FString; nilai file = i32 index entri).
// - Record entri (versi 8): Offset i64, Size i64 (terkompresi),
//   UncompressedSize i64, CompressionMethod FName (u32 index metode
//   + u32 number, selalu 0), Hash SHA-1 20 byte, EncryptionKeyGuid
//   16 byte (versi>=7), CompressionBlocks i32 count + count x
//   (i64 start relatif, i64 end relatif) (versi>=3), Flags u8
//   (bit 0 = terenkripsi, bit 1 = delete record) (versi>=3),
//   CompressionBlockSize u32 (versi>=5).
//   Versi < 8: metode kompresi = u32 legacy (4 byte, bukan FName).
//   Versi < 3: tidak ada blocks/flags/guid — DITOLAK (terlalu tua).
//
// Operasi (satu panggilan = satu .pak output lengkap + verifikasi):
// - Replace: ganti isi SATU file di dalam .pak, entri lain disalin
//   byte-per-byte (payload + record + hash tidak berubah).
// - Add: tambah SATU file baru (di-append di akhir, masuk ke
//   directory tree di direktori yang benar).
// - Remove: entri diubah jadi delete record UE4 (flags bit 1,
//   ukuran 0, payload dihilangkan) — index entri lain TIDAK bergeser,
//   jadi directory tree tetap valid.
// - List: baca index Epic dan kembalikan daftar entri (dipakai tab
//   Edit; lister prpak lama TIDAK bisa membaca pak Epic).
//
// Kompresi file pengganti:
// - Metode asli "None" -> disimpan mentah (tanpa kompresi).
// - Metode asli "Zlib" -> dikompresi zlib level 6, blok 64 KB
//   (deflate + Z_SYNC_FLUSH per blok, blok independen seperti UE4).
// - Metode asli "Zstd" / "Oodle" / lain -> disimpan mentah (None)
//   dan dilaporkan sebagai warning: zstd di repo ini hanya
//   decompress, Oodle dilarang (NO_OODLE). Metode per-entri itu
//   independen, jadi ini tetap pak yang valid.
// - Entri terenkripsi (flags bit 0) dan index terenkripsi DITOLAK.
// - Versi pak dipertahankan (tidak diubah). Mount point, GUID,
//   daftar metode kompresi, dan urutan entri dipertahankan.
//
// Streaming / anti-lag: payload disalin chunk 64 KB (pread/pwrite),
// index dibatasi 64 MB di RAM (sama seperti validator), file
// pengganti dikompresi streaming (tidak pernah load seluruh file
// ke RAM). Verifikasi: .pak hasil dibaca ulang (parse penuh) dan
// dibandingkan dengan yang diharapkan sebelum sukses dilaporkan.
//
// Guard: setiap fungsi publik memanggil GuardEnforceForOp dulu
// (OP_OPEN untuk list, OP_SAVE untuk replace/add/remove) — gagal =
// abort() di C++, sama seperti operasi lain.
#include <cstddef>
#include <cstdint>

namespace gtade {

// Versi pak yang didukung repack (UE4.26 GTA DE = 8).
const int kRepackMinVersion = 3;
const int kRepackMaxVersion = 8;

// Batas repack (bukan whitelist nama).
const int64_t kRepackMaxIndexBytes = 64LL * 1024 * 1024;
const int64_t kRepackMaxReplacementBytes = 1LL * 1024 * 1024 * 1024;
const int kRepackMaxEntries = 1000000;
const int kRepackBlockSize = 65536;

// Daftar entri .pak Epic (parser yang sama dipakai list + repack).
// Mengisi outJson: {"ok":true,"pakVersion":N,"mountPoint":"...",
// "numEntries":N,"entries":[{"path":"...","size":N,
// "compressedSize":N,"methodIndex":N,"methodName":"...",
// "hash":"...","encrypted":0/1,"flags":N,"offset":N}, ...]}
// atau {"ok":false,"error":"..."}.
// 0 = JSON berhasil ditulis.
int RepackListEpicFd(int fd, int64_t fileSize, const char* fileName,
                     char* outJson, size_t outJsonSize);

// Validasi .pak dengan SATU parser Epic yang sama (LoadEpicPak di
// gtade_repack.cpp) — dipakai Single Engine. BUKAN parser kedua:
// gtade_pak.cpp punya parser footer sendiri sebagai BACKUP (file
// tetap ada, tidak dihapus) dan TIDAK dipakai jalur Single Engine.
// JSON sukses: {"ok":true,"status":"VALID","message":"...",
// "fileName":"...","fileSize":N,"sha1":"...","pakVersion":N,
// "mountPoint":"...","numEntries":N,"compressionMethods":[...],
// "indexEncrypted":false,"method":"SINGLE_ENGINE_EPIC"}.
// JSON gagal: {"ok":false,"status":"INVALID","message":"..."}.
// 0 = JSON berhasil ditulis.
int EpicValidateFd(int fd, int64_t fileSize, const char* fileName,
                   char* outJson, size_t outJsonSize);

// Extract SEMUA isi .pak Epic ke outDir (streaming, chunk 64 KB,
// SATU parser Epic yang sama). Metode per entri: None = salin
// mentah, Zlib = inflate per blok 64 KB, Zstd = decompress per
// blok (vendored zstd, hanya decompress). Metode lain (Oodle dsb.)
// dilewati dan dilaporkan sebagai gagal per entri, bukan crash.
// SHA-1 data asli tiap entri diverifikasi terhadap hash index.
// JSON: {"ok":true,"extractRoot":"<outDir>/","written":N,
// "failedCount":M,"failed":["nama: alasan", ...]}.
// 0 = JSON berhasil ditulis.
int EpicExtractAllFd(int fd, int64_t fileSize, const char* fileName,
                     const char* outDir, char* outJson, size_t outJsonSize);

// Ganti isi satu file di dalam .pak, simpan sebagai .pak baru ke outFd.
// entryPath: path lengkap file di dalam .pak, contoh
//   "/Game/SanAndreas/Textures/mytex.uasset" (atau tanpa "/" awal).
// replacementFd/replacementSize: file pengganti (dibaca streaming).
// outFd: file tujuan (SAF "w", seekable). Semua fd tetap milik
// pemanggil (tidak ditutup di sini).
// JSON sukses: {"ok":true,"replaced":"...","method":"Zlib",
// "newSize":N,"entries":N,"pakVersion":N,"warnings":[...]}
// JSON gagal: {"ok":false,"error":"..."}.
int RepackReplaceFd(int srcFd, int64_t srcSize, const char* srcName,
                    const char* entryPath, int replFd, int64_t replSize,
                    int outFd, char* outJson, size_t outJsonSize);

// Tambah satu file baru ke .pak. entryPath harus berada di bawah
// mount point pak (contoh mount "/Game/SanAndreas/" -> path harus
// diawali mount point itu). JSON hasil seperti RepackReplaceFd
// dengan "added" sebagai ganti "replaced".
int RepackAddFd(int srcFd, int64_t srcSize, const char* srcName,
                const char* entryPath, int replFd, int64_t replSize,
                int outFd, char* outJson, size_t outJsonSize);

// Hapus satu file dari .pak (jadi delete record UE4 — lihat header).
// JSON sukses: {"ok":true,"removed":"...","newSize":N,
// "entries":N,"pakVersion":N}. File .pak hasil tetap memuat record
// delete-nya, jadi game menganggap file itu sudah tidak ada.
int RepackRemoveFd(int srcFd, int64_t srcSize, const char* srcName,
                   const char* entryPath, int outFd,
                   char* outJson, size_t outJsonSize);

} // namespace gtade
