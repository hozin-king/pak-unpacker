# ... (pertahankan konfigurasi awal) ...

add_library(pakunpacker SHARED
    pak_jni.cpp
    engine.cpp
    # --- vendored PR-Pak-Tool v1.20 ---
    prpak/Core/Cred/CredsManager.cpp
    prpak/Core/Misc/Compression.cpp
    prpak/Core/Pak/PakManager.cpp
    prpak/EntryPoint/Handler/PakHandler.cpp
    prpak/Game/Offsets.cpp
    prpak/Unpacker/UnPacker.cpp
    prpak/include/SM4/SM4.cpp
    prpak/include/ZUC/ZUC.cpp
    
    # --- vendored zstd 1.5.6 (DECOMPRESSION) ---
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
    
    # --- TAMBAHAN: vendored zstd 1.5.6 (COMPRESSION untuk Repack) ---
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

# ... (pertahankan target_link_libraries) ...
