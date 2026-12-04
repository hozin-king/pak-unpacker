# Pak Unpacker

Aplikasi Android untuk **unpack file .pak PUBG Mobile** — alat analisis saja.

- Nama aplikasi: **Pak Unpacker**
- Package: `com.hozinking.pakunpacker`
- Kotlin, minSdk 24, targetSdk 35
- **UNPACK ONLY** — tidak ada repack, modding, patching, inject, atau kirim data.

## Fitur

1. Pilih file `.pak` lewat SAF picker (ACTION_OPEN_DOCUMENT).
2. Baca footer + index, tampilkan daftar isi (nama, ukuran, jenis kompresi,
   status enkripsi, SHA-1) dengan kotak pencarian.
3. **Extract Semua** ke folder pilihan (ACTION_OPEN_DOCUMENT_TREE) dengan
   progress bar + log.
4. Verifikasi SHA-1 per file setelah extract — Hash di index adalah SHA-1
   dari data **tersimpan** (terkompresi/terenkripsi) di dalam .pak, bukan
   dari isi file hasil extract. Terbukti di file 4.6.0: 456/457 cocok
   untuk stored bytes vs hanya 2/457 untuk isi file. Engine native
   memeriksa ini saat extract dan melaporkan hasilnya per file
   (satu hash stale yang diketahui: `CharacterBase.lua` — file-nya
   sendiri ter-extract byte-perfect, hash di index-nya saja yang usang).
5. Pesan error berbahasa Indonesia yang jelas (file salah, versi tidak
   didukung, index rusak, dsb).

## Izin (SAF saja — tanpa izin penyimpanan)

Manifest aplikasi ini **tidak mendeklarasikan izin apa pun**:

| Izin | Status |
|---|---|
| `INTERNET` | ❌ tidak ada — aplikasi bekerja sepenuhnya offline |
| `READ_EXTERNAL_STORAGE` / `WRITE_EXTERNAL_STORAGE` | ❌ tidak ada |
| `MANAGE_EXTERNAL_STORAGE` ("Akses semua file") | ❌ tidak ada |
| Root | ❌ tidak ada |

Cara kerjanya: file `.pak` yang dipilih disalin ke `cacheDir` aplikasi
lewat `ContentResolver.openInputStream`, engine native (NDK) meng-unpack
dari cache, lalu hasil extract disalin keluar ke folder SAF pilihan lewat
`DocumentFile`. Engine native tidak pernah menerima Uri SAF secara
langsung — ia hanya bekerja dengan path file biasa di dalam cache.
Ini pola yang sama dengan aplikasi API Runner Hozin (INTERNET saja,
file dibuka lewat SAF).

## Engine

Engine unpack adalah kode C++ dari **PR-Pak-Tool v1.20** (0xPrince,
open-source) yang sudah terbukti: file `game_patch_4.6.0.21542_0_jfis.pak`
(4.034.313 B) berhasil di-unpack 457/457 entri, terverifikasi SHA-1,
dengan tool Linux yang sama.

Skema yang ditangani (terverifikasi, bukan tebakan):

| Lapisan | Skema |
|---|---|
| Footer | `PakInfoHeader` 45-byte, magic `0x506E0406` |
| Deobfuscation header | ZUC-128 (key 16× `0x01`, IV 16× `0xFF`) |
| Index | AES-256-CBC (kunci dari blob 256-byte via RSA mod-exp e=65537 + SHA-1 unwrap) |
| Blok file | SM4, kunci dinamis per entri (SHA-1 dari `DynKeyArray`) |
| Kompresi | zlib / zstd (tanpa Oodle — lihat bawah) |

Detail lengkap + bukti verifikasi:
[`../apk/pubg-mobile-460/README.md`](../apk/pubg-mobile-460/README.md).

### Kenapa NDK, bukan port Kotlin

Crypto (AES/SM4/ZUC/RSA) + dekompresi (zlib/zstd) + parsing index yang
sudah terbukti benar ada di kode C++ upstream. Menulis ulang di Kotlin
berisiko salah dan tidak ada gunanya — jadi kode C++ itu di-vendor
(`app/src/main/cpp/prpak/`, patch terdokumentasi di
`app/src/main/cpp/prpak/README-PATCHES.md`) dan dibungkus JNI tipis
(`engine.cpp` + `pak_jni.cpp`).

### Dependensi native

- **OpenSSL libcrypto.a** — dibangun dari source resmi (3.0.16) di CI
  oleh `scripts/build-openssl-android.sh` untuk arm64-v8a + armeabi-v7a.
  Dibutuhkan untuk BIGNUM (RSA mod-exp), EVP AES-256-CBC, dan EVP SHA-1.
  NDK tidak menyediakan OpenSSL.
- **zlib** — dari sistem NDK (`-lz`).
- **zstd 1.5.6** — source decompress di-vendor (`app/src/main/cpp/zstd/`).
- **Oodle** — TIDAK disertakan (`-DNO_OODLE`): library proprietary.
  Pak dengan blok Oodle akan gagal extract dengan pesan yang jelas.
  File 4.6.0 tidak mengandung blok Oodle.

## Build & rilis

Repo ini **PRIVAT**. Pola rilis mengikuti standar Hozin:

```
push ke main -> GitHub Actions assembleDebug
             -> auto tag v<versionName>
             -> GitHub release berisi Pak-Unpacker-v<versi>.apk
```

Build lokal butuh Android SDK + NDK 27.2.12479018 + JDK 17.
Build penuh (termasuk OpenSSL) hanya berjalan di GitHub Actions;
di VM ini tidak ada Android SDK, jadi build lokal tidak dilakukan.

## Tes

`tests/harness/` berisi test harness Linux: engine yang sama
(`engine.cpp` + sumber PR-Pak-Tool) dikompilasi untuk x86_64 dan
dijalankan terhadap file .pak 4.6.0 yang sudah diketahui benar —
diharapkan 457 entri dan 19.470.550 B hasil extract, lalu SHA-1 setiap
file hasil extract dibandingkan dengan hash dari index. Lihat
`tests/harness/README.md`.
