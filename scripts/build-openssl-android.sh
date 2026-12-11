#!/usr/bin/env bash
# Build OpenSSL libcrypto.a for Android (arm64-v8a ONLY, 64-bit ARMv8+).
#
# 64-bit only: armeabi-v7a (32-bit) DIHAPUS. API target 35 (Android 15),
# sesuai minSdk 35 aplikasi. Jangan tambah ABI lain tanpa mengubah
# abiFilters di app/build.gradle + guard di CMakeLists.txt +
# gate di gtade_guard.cpp (ketiganya harus konsisten).
#
# Why: the NDK does not ship OpenSSL, and the vendored PR-Pak-Tool repo
# only has 32-bit placeholder libs. The engine needs libcrypto for
#   - BIGNUM modular exponentiation (RSA unwrap of the index AES key/IV)
#   - EVP AES-256-CBC (index decryption) and EVP SHA-1 (hash checks)
# Building from the official source tarball is the standard, auditable
# way to get it. Output goes to app/src/main/cpp/openssl/<abi>/
# (lib/libcrypto.a + include/), where CMakeLists.txt picks it up.
#
# Called from .github/workflows/release.yml (cached between runs).
# Requires: NDK (ANDROID_NDK_HOME or ANDROID_NDK_ROOT), perl, make.
set -euo pipefail

OPENSSL_VERSION="3.0.16"
OPENSSL_SHA256="57e03c50feab5d31b152af2b764f10379aecd8ee92f16c985983ce4a99f7ef86"  # resmi, dari openssl.org

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/app/src/main/cpp/openssl"
WORK="${TMPDIR:-/tmp}/openssl-android-build"

NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$NDK" ]; then
    # setup-android action lays the NDK under $ANDROID_SDK_ROOT/ndk/<ver>
    NDK="$(ls -d "${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}"/ndk/* 2>/dev/null | sort -V | tail -n 1)"
fi
if [ -z "$NDK" ] || [ ! -d "$NDK" ]; then
    echo "ERROR: NDK tidak ditemukan (set ANDROID_NDK_HOME)" >&2
    exit 1
fi
echo "NDK: $NDK"

API=35
mkdir -p "$WORK" "$OUT"
cd "$WORK"

TARBALL="openssl-$OPENSSL_VERSION.tar.gz"
if [ ! -f "$TARBALL" ]; then
    curl -sSL -o "$TARBALL" "https://www.openssl.org/source/$TARBALL"
fi
echo "$OPENSSL_SHA256  $TARBALL" | sha256sum -c -

rm -rf "openssl-$OPENSSL_VERSION"
tar xzf "$TARBALL"
cd "openssl-$OPENSSL_VERSION"

export ANDROID_NDK_HOME="$NDK"
export PATH="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH"

build_abi() {
    local abi="$1" target="$2" toolchain="$3"
    local dest="$OUT/$abi"
    if [ -f "$dest/lib/libcrypto.a" ]; then
        echo "== $abi: libcrypto.a sudah ada, skip =="
        return
    fi
    echo "== Membangun OpenSSL $OPENSSL_VERSION untuk $abi ($target) =="
    make distclean >/dev/null 2>&1 || true
    ./Configure "$target" -D__ANDROID_API__="$API" \
                no-shared no-tests \
        --prefix="$dest" --openssldir="$dest" >/dev/null
    make -j"$(nproc)" build_sw >/dev/null
    make install_sw >/dev/null
    # Hanya yang dipakai CMake: lib + header. Buang sisanya supaya repo tetap ramping.
    rm -rf "$dest/bin" "$dest/share" "$dest/ssl" "$dest/lib/pkgconfig" "$dest/lib/engines-3" "$dest/lib/ossl-modules"
    ls -la "$dest/lib/libcrypto.a"
}

build_abi "arm64-v8a"   "android-arm64" "aarch64-linux-android"

echo "Selesai. Hasil di: $OUT"
find "$OUT" -name "libcrypto.a" -o -name "openssl" -type d
