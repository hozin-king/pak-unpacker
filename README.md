# Pak Unpacker

A cross-platform extractor for Unreal Engine `.pak` archives — unpack + repack / edit-save. Designed for secure, offline asset analysis, reverse engineering, and data verification with zero external permissions.

## Features

1. **Safe File Selection**: Select `.pak` files via Android SAF (Storage Access Framework) or standard desktop file dialogs.
2. **Index Parsing**: Reads archive footers and index data to display a detailed file list (name, size, compression method, encryption status, and SHA-1 hash) with built-in search functionality.
3. **Bulk Extraction**: Extract all contents to a user-selected directory with a real-time progress bar and detailed logging.
4. **Integrity Verification**: Automatically verifies the SHA-1 hash of each extracted file against the archive's index to ensure data integrity and detect corruption.
5. **Clear Diagnostics**: Provides clear, descriptive error messages for unsupported formats, corrupted indices, or version mismatches.

## Permissions & Privacy

This application is designed with privacy and security in mind. The Android manifest declares **no permissions**:
- ❌ `INTERNET`: The application works entirely offline.
- ❌ `READ_EXTERNAL_STORAGE` / `WRITE_EXTERNAL_STORAGE`: Uses modern SAF (Storage Access Framework) instead of legacy storage permissions.
- ❌ `MANAGE_EXTERNAL_STORAGE`: No broad "All Files Access" required.
- ❌ Root Access: Not required.

**How it works**: The selected `.pak` file is temporarily copied to the app's isolated `cacheDir`. The native C++ engine unpacks it from this secure cache, and the extracted results are written to the user's chosen SAF directory. The native engine never directly accesses external storage paths.

## Architecture & Engine

The unpacking engine is a hardened C++ implementation capable of handling standard Unreal Engine archive structures (v4–v12+).
- **Cryptography**: Uses statically linked OpenSSL (`libcrypto.a`) for index decryption, RSA key unwrapping, and SHA-1 hashing (built per-ABI in CI).
- **Compression**: Supports system `zlib` and vendored `zstd` (decompression only).
- **No Proprietary Dependencies**: Does not rely on closed-source or platform-specific libraries (e.g., Oodle is explicitly excluded via `-DNO_OODLE`).

## Build & Release

### Local Build Requirements
- Android SDK & NDK (r27+)
- JDK 17
- CMake 3.22.1+

### CI/CD Pipeline
The repository uses GitHub Actions for automated, reproducible builds:
1. Builds OpenSSL for the target ABI (`arm64-v8a` only, 64-bit ARMv8+).
2. Compiles the native C++ engine with strict security flags.
3. Assembles the debug/release APK.
4. Automatically tags and creates a GitHub Release with the compiled artifact.

## Testing

A Linux test harness is included in `tests/harness/`. It compiles the core engine for `x86_64` and runs extraction tests against known valid `.pak` files, verifying byte-perfect extraction and SHA-1 hash matches to ensure engine reliability across platforms.

## Disclaimer

This tool is provided for educational purposes, legitimate reverse engineering, modding analysis, and digital forensics. Users are solely responsible for complying with the terms of service and local laws of any software or platforms they analyze.


## Native library key discovery (Android)

The Android app can scan a SAF-selected `.so`, `.dll`, or `.dylib` (maximum 64 MiB) for textual AES-256 and SM4 candidates in ASCII and UTF-16LE strings. AES candidates are only used after the selected standard pak index passes SHA-1 verification against its footer. SM4 candidates are informational only; no verified SM4 validation/use path is available. Scanning is read-only and the selected library remains in app-private cache.

## GTA DE Mod Installer (v1.3.0 — Single Engine)

Ekstensi untuk install DAN edit mod `.pak` GTA Trilogy: The Definitive Edition di Android — GTA III DE (`com.rockstargames.gta3.de` v1.84.3), GTA Vice City DE (`com.rockstargames.gtavc.de` v1.90.0), GTA San Andreas DE (`com.rockstargames.gtasa.de` v1.87.0). Detail lengkap: `DESIGN-GTA-DE.md`.

**Syarat perangkat (fail-fast, tanpa pengecualian):** HP fisik + Android 15+ (API 35) + 64-bit only minimal ARMv8 (arm64-v8a; ARMv8.1/8.2/ARMv9 boleh). Android 14 ke bawah, perangkat 32-bit, dan **emulator apa pun** langsung membuat aplikasi crash di awal dengan pesan logcat yang jelas (`Unsupported Android version` / `32-bit library detected` / `Emulator blocked`). Check ini ada di C++ lib dan diulang sebelum buka/edit/save/install/list `.pak`.

**Arsitektur:** semua logika ada di C++ lib (`app/src/main/cpp/gtade/` — validasi .pak, profil game, install, guard). Kotlin hanya UI tipis + JNI bridge. **v1.3.0 — Single Engine:** SATU parser Epic/UE4.26 (`gtade_repack.cpp`), SATU guard, SATU chunk streaming 64 KB, dan SATU JNI (`NativeLib.engine*` via `single_engine.cpp`) untuk semua operasi — validasi, list, extract, repack, install. Validasi **filename-agnostic**: nama file bebas (`mod lambo.pak`, `500-porcheboxster.pak`) — yang dicek struktur pak-nya (magic/footer, index, SHA-1), bukan namanya. **TIDAK ADA FILE YANG DIHAPUS di v1.3.0** — engine lama (PUBGM/prpak, pembaca Kotlin `UePak`) tetap ada di repo sebagai backup; JNI `repackAll` PUBGM dinonaktifkan (mengembalikan error, tidak memanggil `PakRepackAll`).

**Cara pakai:** buka aplikasi → tombol "Mod GTA DE (III / VC / SA) — Install .pak" → tab Beranda (3 kartu game) → tab Buka .pak (pilih `.pak` via SAF, validasi otomatis, Lihat Isi, Extract) → pilih game (III/VC/SA) → pilih folder `Android/data/<package>/paks/` (SAF grant) → Install. Tab Mod Terpasang: enable/disable (rename `.pak` ↔ `.pak.disabled`), hapus, backup. Tab **Edit .pak** (BARU v1.2.0): muat daftar isi (Epic), ketuk satu file → Ganti File / Hapus File, atau isi path + Tambah File → Save .pak (pilih lokasi output). Repack mempertahankan versi pak, mount point, dan metode kompresi asli; .pak hasil diverifikasi baca-ulang di C++.

**Penting:** game GTA DE bawaan TIDAK memuat folder `paks/` sendiri — mod baru aktif bila game dipatch Morphe ("Load pak mods", lihat morphe.software). Aplikasi ini hanya meng-install file, tidak mem-patch game. Mod `.pak` lama (pre-1.112) harus dikonversi dulu dengan SA DE Pak Updater di PC. Repack GTA DE memakai format Epic/UE4.26 (BUKAN repack PUBGM lama — itu sengaja tidak di-wire). **Verifikasi dulu .pak hasil repack dengan UnrealPak di PC sebelum dipakai di game** — repack v1.2.0 belum diuji terhadap .pak GTA DE asli (lihat DESIGN-GTA-DE.md §8 dan §11).

**Build manual (aman):** buka di Android Studio (JDK 17, NDK 27.2.12479018, CMake 3.22.1, platform android-35) → sync Gradle → Run / Build APK. Atau push ke `main` dan biarkan GitHub Actions membangunnya (workflow `release.yml`; OpenSSL arm64 dibangun otomatis dan di-cache). Jangan jalankan `scripts/` atau `gradlew` dari dalam konten repo yang tidak dikenal tanpa membaca isinya dulu.
