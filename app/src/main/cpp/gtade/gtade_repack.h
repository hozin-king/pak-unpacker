#pragma once
// gtade_repack.h — Repack / edit-save .pak GTA DE di C++ (Epic/UE4.26).
//
// SEMUA logika repack ada di sini (C++). Kotlin hanya UI tipis + JNI.
// JANGAN pakai engine lama `PakRepackAll` untuk GTA DE: fungsi itu
// menulis footer PUBGM (magic 0x506E0406) + enkripsi SM4 — format
// yang SALAH untuk GTA DE. Repack GTA DE harus format Epic standar
// (magic 0x5A6F12E1, UE4.26, pak v8..v11), dan itulah yang
// diimplementasikan file ini.
//
// Format yang diimplementasikan (UE4.26, pak v8..v11) — diverifikasi
// terhadap trumank/repak commit cf18345e (entry.rs, pak.rs, footer.rs):
// - Footer (dari ekor file): GUID 16 byte + bEncryptedIndex 1 byte +
//   magic 0x5A6F12E1 + versi u32 (VERSI MAJOR: 8 untuk V8A maupun V8B,
//   11 untuk V11) + indexOffset i64 + indexSize i64 + indexHash
//   (SHA-1, 20 byte) + [v9: frozen 1 byte] + [v8A: 4 x 32 byte nama
//   metode kompresi; v8B+: 5 x 32 byte]. V8A vs V8B dibedakan dari
//   ukuran footer (189 vs 221 byte). Footer ditulis ulang dengan
//   versi + GUID + daftar metode yang SAMA seperti pak sumber.
// - Record entri STANDAR: offset i64, size i64 (terkompresi),
//   uncompressedSize i64, compression index SATU u32 (v8A: 1 byte u8;
//   nilai tersimpan = slot+1, 0 = None), hash SHA-1 20 byte,
//   [v3+ DAN terkompresi: u32 jumlah blok + blok (i64 start, i64 end)
//   relatif thd offset entri], flags u8 (bit 0 = terenkripsi, bit 1 =
//   delete), compression block size u32. TIDAK ADA guid per-entri.
//   Offset entri menunjuk ke HEADER entri di bagian data; data mulai
//   di offset + ukuran header standar.
// - Index v<=9 FLAT: FString mount + u32 jumlah entri + per entri
//   (FString path + record standar). TIDAK ADA directory tree.
// - Index v10/v11: FString mount + u32 jumlah entri + u64 path hash
//   seed + [u32 ada-PHI + offset/size/hash] + [u32 ada-FDI +
//   offset/size/hash] + u32 ukuran blob entri ter-encode + blob +
//   u32 jumlah entri non-encode + record standar. Path berasal dari
//   FDI. Entri ter-encode TIDAK punya hash per-entri. Writer menulis
//   PHI DAN FDI (seperti repak) + semua entri ter-encode (yang tidak
//   bisa di-encode masuk daftar non-encode).
// - Oodle TIDAK didukung dekompresi (library proprietary RAD Game
//   Tools; tidak ada jalan sah untuk membundelnya di HP). Entri Oodle
//   tetap terdaftar dan disalin verbatim saat repack; extract entri
//   Oodle ditolak dengan pesan jelas, tidak pernah disimpan sebagai None.
// - Index terenkripsi (AES-256 ECB): baca didukung dengan kunci hex
//   64 karakter (aesKeyHex, boleh null). Kunci terbukti benar bila
//   SHA-1 index cocok dengan footer DAN index berhasil di-parse.
//   Output repack SELALU ditulis tanpa enkripsi.
//
// Operasi (satu panggilan = satu .pak output lengkap + verifikasi):
// - Replace: ganti isi SATU file di dalam .pak, entri lain disalin
//   (header ditulis ulang + payload disalin streaming; hash/blok
//   dipertahankan).
// - Add: tambah SATU file baru (di-append di akhir). Path baru TIDAK
//   lagi disyaratkan di bawah mount point — mount point adalah path
//   filesystem ("../../../...") sedangkan path entri adalah path
//   virtual ("/Game/..."), dua namespace berbeda.
// - Remove: v<=9 jadi delete record UE4 (flags bit 1, ukuran 0,
//   payload dihilangkan); v10/v11 entri HILANG dari index baru
//   (entri ter-encode tidak punya flag delete).
// - List: baca index Epic dan kembalikan daftar entri (dipakai tab
//   Edit; lister prpak lama TIDAK bisa membaca pak Epic).
//
// Kompresi file pengganti:
// - Metode asli "None" -> disimpan mentah (tanpa kompresi).
// - Metode asli "Zlib" -> dikompresi zlib level 6, blok 64 KB
//   (deflate independen per blok seperti UE4).
// - Metode asli "Zstd" / "Oodle" / lain -> disimpan mentah (None)
//   dan dilaporkan sebagai warning: zstd di repo ini hanya
//   decompress, Oodle tidak didukung. Metode per-entri itu
//   independen, jadi ini tetap pak yang valid.
// - Entri terenkripsi (flags bit 0) dan index terenkripsi tanpa kunci
//   DITOLAK dengan pesan jelas.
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

// Versi pak yang didukung repack (UE4.26 GTA DE = 11).
const int kRepackMinVersion = 8;
const int kRepackMaxVersion = 11;

// Batas repack (bukan whitelist nama).
const int64_t kRepackMaxIndexBytes = 64LL * 1024 * 1024;
const int64_t kRepackMaxReplacementBytes = 1LL * 1024 * 1024 * 1024;
const int kRepackMaxEntries = 1000000;
const int kRepackBlockSize = 65536;

// Daftar entri .pak Epic (parser yang sama dipakai list + repack).
// aesKeyHex: kunci AES-256 hex (64 karakter) untuk index terenkripsi,
// atau null/kosong bila tidak ada.
// Mengisi outJson: {"ok":true,"pakVersion":N,"mountPoint":"...",
// "numEntries":N,"entries":[{"path":"...","size":N,
// "compressedSize":N,"methodIndex":N,"methodName":"...",
// "hash":"...","hasHash":true/false,"isEncoded":true/false,
// "encrypted":0/1,"flags":N,"offset":N}, ...]}
// atau {"ok":false,"error":"..."}.
// 0 = JSON berhasil ditulis.
int RepackListEpicFd(int fd, int64_t fileSize, const char* fileName,
                     const char* aesKeyHex, char* outJson, size_t outJsonSize);

// Validasi .pak dengan SATU parser Epic yang sama (LoadEpicPak di
// gtade_repack.cpp) — dipakai Single Engine. BUKAN parser kedua:
// gtade_pak.cpp punya parser footer sendiri sebagai BACKUP (file
// tetap ada, tidak dihapus) dan TIDAK dipakai jalur Single Engine.
// JSON sukses: {"ok":true,"status":"VALID","message":"...",
// "fileName":"...","fileSize":N,"sha1":"...","pakVersion":N,
// "mountPoint":"...","numEntries":N,"compressionMethods":[...],
// "indexEncrypted":false,"method":"SINGLE_ENGINE_EPIC"}.
// JSON index terenkripsi tanpa kunci: {"ok":false,"status":"NEEDS_KEY",
// "message":"...","fileName":"...","fileSize":N,"sha1":"...",
// "indexEncrypted":true,"method":"SINGLE_ENGINE_EPIC"}.
// JSON gagal: {"ok":false,"status":"INVALID","message":"..."}.
// 0 = JSON berhasil ditulis.
int EpicValidateFd(int fd, int64_t fileSize, const char* fileName,
                   const char* aesKeyHex, char* outJson, size_t outJsonSize);

// Extract SEMUA isi .pak Epic ke outDir (streaming, chunk 64 KB,
// SATU parser Epic yang sama). Metode per entri: None = salin
// mentah, Zlib = inflate per blok 64 KB, Zstd = decompress per
// blok (vendored zstd, hanya decompress). Entri Oodle dilewati
// dengan pesan jelas ("entri ini memakai Oodle, belum didukung").
// SHA-1 data asli tiap entri diverifikasi terhadap hash index
// (entri ter-encode v10+ tidak punya hash — verifikasi dilewati).
// JSON: {"ok":true,"extractRoot":"<outDir>/","written":N,
// "failedCount":M,"failed":["nama: alasan", ...]}.
// 0 = JSON berhasil ditulis.
int EpicExtractAllFd(int fd, int64_t fileSize, const char* fileName,
                     const char* outDir, const char* aesKeyHex,
                     char* outJson, size_t outJsonSize);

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
                    int outFd, const char* aesKeyHex,
                    char* outJson, size_t outJsonSize);

// Tambah satu file baru ke .pak. JSON hasil seperti RepackReplaceFd
// dengan "added" sebagai ganti "replaced".
int RepackAddFd(int srcFd, int64_t srcSize, const char* srcName,
                const char* entryPath, int replFd, int64_t replSize,
                int outFd, const char* aesKeyHex,
                char* outJson, size_t outJsonSize);

// Hapus satu file dari .pak. v<=9: jadi delete record UE4 — file .pak
// hasil tetap memuat record delete-nya, jadi game menganggap file itu
// sudah tidak ada. v10/v11: entri hilang dari index baru.
// JSON sukses: {"ok":true,"removed":"...","newSize":N,
// "entries":N,"pakVersion":N}.
int RepackRemoveFd(int srcFd, int64_t srcSize, const char* srcName,
                   const char* entryPath, int outFd, const char* aesKeyHex,
                   char* outJson, size_t outJsonSize);

} // namespace gtade
