# Vendored zstd 1.5.6 — decompression only
#
# Source: https://github.com/facebook/zstd (release v1.5.6 tarball).
# License: BSD (see zstd-1.5.6/LICENSE in the release tarball).
#
# The upstream PR-Pak-Tool repo ships only zstd headers + placeholder
# prebuilt libs (32-bit only). The NDK does not ship zstd, so the
# decompression sources are vendored here and compiled into the app's
# native library by CMakeLists.txt.
#
# Included: lib/zstd.h, lib/zdict.h, lib/zstd_errors.h,
# lib/common/*.c (minus pool.c — single-threaded use only),
# lib/decompress/*.c. Compression sources are NOT included:
# the app never compresses anything (unpack only).
