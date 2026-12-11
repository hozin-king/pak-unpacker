cmake_minimum_required(VERSION 3.22.1)
project("pakunpacker")

# 64-bit only, minimal ARMv8 ke atas: build selain arm64-v8a ditolak
# di sini — jangan diam-diam menghasilkan .so 32-bit / x86.
if(NOT ANDROID_ABI STREQUAL "arm64-v8a")
    message(FATAL_ERROR "Build ini 64-bit only (ARMv8+): ANDROID_ABI harus arm64-v8a, dapat ${ANDROID_ABI}.")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_link_options(-Wl,-z,max-page-size=16384)
add_compile_definitions(NO_OODLE NDEBUG)

# Hardening (lihat DESIGN-GTA-DE.md bagian Hardening):
# -Os: optimasi untuk ukuran (dipilih ganti -O2 supaya APK lebih kecil).
#   -Os memberi sebagian besar penghematan ukuran -Oz tapi tanpa risiko
#   -Oz yang memperlambat loop panas (dekompresi zstd/zlib, SHA-1) pada
#   file .pak besar — syarat utama aplikasi ini adalah buka file besar
#   jangan lag/crash. -Os juga tetap memenuhi syarat -D_FORTIFY_SOURCE=2
#   (butuh optimasi aktif; -O0 tidak memenuhi).
# -fstack-protector-strong + -D_FORTIFY_SOURCE=2: proteksi stack/buffer.
# -fvisibility=hidden: simbol internal tidak diekspor (hanya fungsi JNI).
# -Wl,-z,relro,-z,now: RELRO penuh + binding awal (anti GOT overwrite).
# -s: strip simbol/debug dari .so hasil link.
add_compile_options(-Os -fstack-protector-strong -D_FORTIFY_SOURCE=2
    -fvisibility=hidden -fvisibility-inlines-hidden)
add_link_options(-Wl,-z,relro,-z,now -s)

set(PRPAK_DIR ${CMAKE_CURRENT_SOURCE_DIR}/prpak)
set(ZSTD_DIR ${CMAKE_CURRENT_SOURCE_DIR}/zstd)
set(OPENSSL_DIR ${CMAKE_CURRENT_SOURCE_DIR}/openssl/${ANDROID_ABI})

if(NOT EXISTS ${OPENSSL_DIR}/lib/libcrypto.a)
    message(FATAL_ERROR "OpenSSL untuk ${ANDROID_ABI} belum dibangun.")
endif()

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
    gtade/gtade_guard.cpp
    gtade/gtade_games.cpp
    gtade/gtade_pak.cpp
    gtade/gtade_repack.cpp
    gtade/gtade_jni.cpp
    # SATU ENGINE (v1.3.0) — satu-satunya jalur .pak yang dipakai UI:
    # single_engine.cpp (facade) + single_engine_jni.cpp (JNI engine*).
    # File-file lama di atas (engine.cpp, prpak/*, pak_jni.cpp,
    # gtade_jni.cpp) TETAP ADA di repo sebagai BACKUP dan tetap
    # dikompilasi ke dalam SATU .so ini — tidak ada file yang dihapus.
    # Mereka tidak dipakai jalur Single Engine.
    gtade/single_engine.cpp
    gtade/single_engine_jni.cpp
    prpak/Core/Cred/CredsManager.cpp
    prpak/Core/Misc/Compression.cpp
    prpak/Core/Pak/PakManager.cpp
    prpak/EntryPoint/Handler/PakHandler.cpp
    prpak/Game/Offsets.cpp
    prpak/Unpacker/UnPacker.cpp
    prpak/include/SM4/SM4.cpp
    prpak/include/ZUC/ZUC.cpp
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
target_link_libraries(pakunpacker crypto z ${log-lib})
