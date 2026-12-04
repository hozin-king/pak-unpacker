# Native build for Pak Unpacker.
#
# The unpack engine is the vendored PR-Pak-Tool v1.20 C++ code
# (app/src/main/cpp/prpak) wrapped by engine.cpp + pak_jni.cpp.
# Crypto/compression come from:
#   - OpenSSL libcrypto.a, built from source in CI by
#     scripts/build-openssl-android.sh into
#     app/src/main/cpp/openssl/<abi>/  (lib/libcrypto.a + include/)
#     (OpenSSL is NOT shipped by the NDK, and the upstream repo only
#     ships 32-bit placeholder libs, so it must be built per-ABI.)
#   - system zlib from the NDK (-lz)
#   - vendored zstd 1.5.6 decompress sources (app/src/main/cpp/zstd)
# Oodle is excluded: -DNO_OODLE (this pak has no Oodle blocks, and
# the Oodle library is proprietary — the reference Linux build used
# NO_OODLE too).

cmake_minimum_required(VERSION 3.22.1)

project("pakunpacker")

set(CMAKE_CXX_STANDARD 14)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# 16KB page size (Android 15+): tanpa ini lib gagal di-load di perangkat
# yang pakai 16KB pages ("dlopen failed: unsupported page size").
# v1.0.0 ter-build dengan alignment 4KB (semua LOAD segment 0x1000).
add_link_options(-Wl,-z,max-page-size=16384)

# NDEBUG: the vendored Macros.h uses _wassert (Windows-only) in its
# __ASSERT when NDEBUG is off; AGP debug builds do not define NDEBUG.
add_compile_definitions(NO_OODLE NDEBUG)

set(PRPAK_DIR ${CMAKE_CURRENT_SOURCE_DIR}/prpak)
set(ZSTD_DIR ${CMAKE_CURRENT_SOURCE_DIR}/zstd)
set(OPENSSL_DIR ${CMAKE_CURRENT_SOURCE_DIR}/openssl/${ANDROID_ABI})

# OpenSSL harus sudah dibangun oleh scripts/build-openssl-android.sh
# (workflow CI menjalankannya sebelum Gradle; cache di antara run).
if(NOT EXISTS ${OPENSSL_DIR}/lib/libcrypto.a)
    message(FATAL_ERROR
        "OpenSSL untuk ${ANDROID_ABI} belum dibangun: "
        "jalankan scripts/build-openssl-android.sh "
        "(butuh Android NDK). Lihat README.md bagian Engine.")
endif()

# The vendored files use relative includes like "../pch.h" from nested
# folders; those only resolve when each source folder is on the
# include path, so every prpak subdir is added here.
include_directories(
    ${PRPAK_DIR}
    ${PRPAK_DIR}/Core
    ${PRPAK_DIR}/Core/Cred
    ${PRPAK_DIR}/Core/Misc
    ${PRPAK_DIR}/Core/Pak
    ${PRPAK_DIR}/EntryPoint
    ${PRPAK_DIR}/EntryPoint/Handler
    ${PRPAK_DIR}/Game
    ${PRPAK_DIR}/Unpacker
    ${PRPAK_DIR}/Utils
    ${PRPAK_DIR}/Utils/Custom
    ${PRPAK_DIR}/include
    ${ZSTD_DIR}
    ${ZSTD_DIR}/common
    ${ZSTD_DIR}/decompress
    ${OPENSSL_DIR}/include
)

add_library(crypto STATIC IMPORTED)
set_target_properties(crypto PROPERTIES
    IMPORTED_LOCATION ${OPENSSL_DIR}/lib/libcrypto.a)

add_library(pakunpacker SHARED
    pak_jni.cpp
    engine.cpp
    # --- vendored PR-Pak-Tool v1.20 (unpack-only) ---
    prpak/Core/Cred/CredsManager.cpp
    prpak/Core/Misc/Compression.cpp
    prpak/Core/Pak/PakManager.cpp
    prpak/EntryPoint/Handler/PakHandler.cpp
    prpak/Game/Offsets.cpp
    prpak/Unpacker/UnPacker.cpp
    prpak/include/SM4/SM4.cpp
    prpak/include/ZUC/ZUC.cpp
    # --- vendored zstd 1.5.6 (decompression only) ---
    zstd/common/debug.c
    zstd/common/entropy_common.c
    zstd/common/error_private.c
    zstd/common/fse_decompress.c
    zstd/common/threading.c
    zstd/common/xxhash.c
    zstd/common/zstd_common.c
    zstd/decompress/huf_decompress.c
    zstd/decompress/zstd_ddict.c
    zstd/decompress/zstd_decompress.c
    zstd/decompress/zstd_decompress_block.c
)

find_library(log-lib log)

target_link_libraries(pakunpacker
    crypto
    z
    ${log-lib})
