# Native build for Pak Unpacker.
cmake_minimum_required(VERSION 3.22.1)
project("pakunpacker")

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_link_options(-Wl,-z,max-page-size=16384)
add_compile_definitions(NO_OODLE NDEBUG)

set(PRPAK_DIR ${CMAKE_CURRENT_SOURCE_DIR}/prpak)
set(ZSTD_DIR ${CMAKE_CURRENT_SOURCE_DIR}/zstd)
set(OPENSSL_DIR ${CMAKE_CURRENT_SOURCE_DIR}/openssl/${ANDROID_ABI})

if(NOT EXISTS ${OPENSSL_DIR}/lib/libcrypto.a)
    message(FATAL_ERROR
        "OpenSSL untuk ${ANDROID_ABI} belum dibangun: "
        "jalankan scripts/build-openssl-android.sh")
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
    ${ZSTD_DIR}/compress
    ${OPENSSL_DIR}/include
)

add_library(crypto STATIC IMPORTED)
set_target_properties(crypto PROPERTIES
    IMPORTED_LOCATION ${OPENSSL_DIR}/lib/libcrypto.a)

add_library(pakunpacker SHARED
    pak_jni.cpp
    engine.cpp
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
    zstd/compress/fse_compress.c
    zstd/compress/hist.c
    zstd/compress/huf_compress.c
    zstd/compress/zstd_compress.c
    zstd/compress/zstd_compress_literals.c
    zstd/compress/zstd_compress_sequences.c
    zstd/compress/zstd_compress_superblock.c
    zstd/compress/zstd_double_fast.c
    zstd/compress/zstd_fast.c
    zstd/compress/zstd_lazy.c
    zstd/compress/zstd_ldm.c
    zstd/compress/zstd_opt.c
    zstd/compress/zstdmt_compress.c
)

find_library(log-lib log)
target_link_libraries(pakunpacker crypto z ${log-lib})
