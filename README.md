# Pak Unpacker

A cross-platform, unpack-only extractor for Unreal Engine `.pak` archives. Designed for secure, offline asset analysis, reverse engineering, and data verification with zero external permissions.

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
1. Builds OpenSSL for target ABIs (`arm64-v8a`, `armeabi-v7a`).
2. Compiles the native C++ engine with strict security flags.
3. Assembles the debug/release APK.
4. Automatically tags and creates a GitHub Release with the compiled artifact.

## Testing

A Linux test harness is included in `tests/harness/`. It compiles the core engine for `x86_64` and runs extraction tests against known valid `.pak` files, verifying byte-perfect extraction and SHA-1 hash matches to ensure engine reliability across platforms.

## Disclaimer

This tool is provided for educational purposes, legitimate reverse engineering, modding analysis, and digital forensics. Users are solely responsible for complying with the terms of service and local laws of any software or platforms they analyze.


## Native library key discovery (Android)

The Android app can scan a SAF-selected `.so`, `.dll`, or `.dylib` (maximum 64 MiB) for textual AES-256 and SM4 candidates in ASCII and UTF-16LE strings. AES candidates are only used after the selected standard pak index passes SHA-1 verification against its footer. SM4 candidates are informational only; no verified SM4 validation/use path is available. Scanning is read-only and the selected library remains in app-private cache.
