#!/usr/bin/env bash
# Build the Linux test harness: the same engine.cpp + vendored PR-Pak-Tool
# sources the Android app ships, compiled for x86_64 with system
# libcrypto/libz (the CI Android build uses the same sources with
# CI-built OpenSSL + NDK zlib instead).
# Usage: ./build.sh   -> produces ./test_harness
set -euo pipefail
cd "$(dirname "$0")"

ROOT="$HOME/workspace/pak-unpacker"
CPP="$ROOT/app/src/main/cpp"
PRPAK="$CPP/prpak"

g++ -std=c++14 -DNO_OODLE -DNDEBUG -O2 -Wall \
  -I"$CPP" \
  -I"$PRPAK" \
  -I"$PRPAK/Core" \
  -I"$PRPAK/Core/Cred" \
  -I"$PRPAK/Core/Misc" \
  -I"$PRPAK/Core/Pak" \
  -I"$PRPAK/EntryPoint" \
  -I"$PRPAK/EntryPoint" \
  -I"$PRPAK/EntryPoint/Handler" \
  -I"$PRPAK/Game" \
  -I"$PRPAK/Unpacker" \
  -I"$PRPAK/Utils" \
  -I"$PRPAK/Utils/Custom" \
  -I"$PRPAK/include" \
  -I"$CPP/zstd" \
  -I"$CPP/zstd/common" \
  -I"$CPP/zstd/decompress" \
  "$CPP/engine.cpp" \
  "$PRPAK/Core/Cred/CredsManager.cpp" \
  "$PRPAK/Core/Misc/Compression.cpp" \
  "$PRPAK/Core/Pak/PakManager.cpp" \
  "$PRPAK/EntryPoint/Handler/PakHandler.cpp" \
  "$PRPAK/Game/Offsets.cpp" \
  "$PRPAK/Unpacker/UnPacker.cpp" \
  "$PRPAK/include/SM4/SM4.cpp" \
  "$PRPAK/include/ZUC/ZUC.cpp" \
  "$CPP/zstd/common/debug.c" \
  "$CPP/zstd/common/entropy_common.c" \
  "$CPP/zstd/common/error_private.c" \
  "$CPP/zstd/common/fse_decompress.c" \
  "$CPP/zstd/common/threading.c" \
  "$CPP/zstd/common/xxhash.c" \
  "$CPP/zstd/common/zstd_common.c" \
  "$CPP/zstd/decompress/huf_decompress.c" \
  "$CPP/zstd/decompress/huf_decompress_amd64.S" \
  "$CPP/zstd/decompress/zstd_ddict.c" \
  "$CPP/zstd/decompress/zstd_decompress.c" \
  "$CPP/zstd/decompress/zstd_decompress_block.c" \
  test_main.cpp \
  -lcrypto -lz -o test_harness

echo "Built: $PWD/test_harness"
./test_harness --help 2>&1 | head -2 || true
