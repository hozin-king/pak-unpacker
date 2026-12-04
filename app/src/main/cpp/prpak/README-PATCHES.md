# Vendored engine — PR-Pak-Tool v1.20 (0xPrince)

Source: https://github.com/0xPrince/PR-Pak-Tool (tag v1.20, fetched as tarball).
License: free open-source project (see upstream README; attribution kept
in the app's About text via `engineVersion()` = "PR-Pak-Tool 1.20").

## What is vendored here

Only the unpack engine, copied from upstream `Src/jni/`:

- `Core/` — PakManager (footer/index/AES/SM4/ZUC), CredsManager (RSA/BN),
  Compression (zlib/zstd/Oodle dispatch)
- `EntryPoint/Handler/` — PakHandler (load flow), Stucture.h (PakLoadData)
- `Game/Offsets.cpp` — per-version keys/offsets (RSA modulus, ZUC key/IV,
  SM4 salts, 48-entry dynamic-key table). All keys are the public ones
  published upstream; nothing was extracted from the game.
- `Unpacker/` — UnPacker + Handler (entry loop, SHA-1 verify, file writer)
- `Utils/` — IO, text, memory helpers, PRLog (patched, see below)
- `include/AES`, `include/SHA`, `include/SM4`, `include/ZUC` — in-tree
  AES-CBC / SHA-1 wrappers (OpenSSL EVP) + SM4 + ZUC implementations
- `Macros.h`, `pch.h`

NOT vendored (deliberately):

- `EntryPoint/PR_Pak_Tool.cpp` — the CLI `main()`; the app drives the
  engine through `engine.cpp` instead.
- `Android.mk` / `Application.mk` / `.vcxproj` — replaced by CMake
  (`../CMakeLists.txt`).
- `include/openssl/` headers — replaced by the real OpenSSL built from
  source in CI (`scripts/build-openssl-android.sh`).
- `include/lib/` prebuilt `.a` files — placeholders only upstream, and
  32-bit only (armeabi-v7a/x86). Replaced by: system zlib (NDK),
  vendored zstd 1.5.6 sources (`../zstd`), CI-built OpenSSL.
- `include/oodle/` — Oodle is proprietary; excluded with `-DNO_OODLE`
  (same as the reference Linux build). Paks with Oodle-compressed blocks
  report "No Oodle Included" instead of extracting.
- The upstream packer — it is commented out upstream ("Currently
  Supports Only Unpacking"). This app is unpack-only by design.

## Patches applied to the vendored copy

1. **`Utils/Utils.h` — `mkdir` mode `777` → `0777`.**
   Upstream passes decimal 777, which the kernel reads as octal 01411
   (write+execute for owner only, no read) — every subdirectory/file
   create then failed with `EACCES`. Found via `strace` on the Linux
   build; fixed here with the correct octal literal.

2. **`Core/Misc/Compression.cpp` — include paths.**
   `#include <zlib/include/zlib.h>` → `#include <zlib.h>` (NDK system
   zlib), `#include <zstd/include/zstd.h>` → `#include <zstd.h>`
   (vendored zstd in `../zstd`).

3. **`Utils/Custom/PRLog.h` — log sink instead of `printf()`.**
   The `PRINT` macro now formats the line and calls `PakLogSink()`
   (defined in `../engine.cpp`). On Android the sink forwards to logcat
   + the Java log callback (progress + log view); in the Linux test
   harness it prints to stdout. Log format and the `bShowLogs` gate
   are unchanged.

4. **`pch.h` — add missing C standard headers.**
   Upstream relied on `<cstring>` / `<cstdlib>` / `<malloc.h>` arriving
   transitively (via `<iostream>` / OpenSSL headers). With g++ 13 and
   NDK Clang they do not, so `memcpy` / `strlen` / `malloc_usable_size`
   were undeclared. Added explicit includes at the top of `pch.h`
   (including `<malloc.h>` on `__linux__`, which also covers Android,
   for `malloc_usable_size` used by `C_Array`).
releases a newer version, re-copy the files above and re-apply patches
1–3 (they are all mechanical).

5. **`EntryPoint/Handler/PakHandler.hpp` — fix include path + case.**
   Upstream has `#include "../Unpacker/Unpacker.h"`: wrong on two counts —
   from `EntryPoint/Handler/` the correct relative path is
   `../../Unpacker/`, and the file is `UnPacker.h` (capital P). On
   Windows both mistakes are invisible (case-insensitive FS + the
   project's include dirs paper over the level); on Linux/Android they
   are a hard error. Fixed to `#include "../../Unpacker/UnPacker.h"`.
   (The earlier Linux build worked around the case half with a symlink;
   fixing the include is cleaner and survives a fresh copy.)

6. **`Unpacker/Handler.hpp` + `Utils/Custom/PRLog.h` — verify stored-bytes
   SHA-1 for every entry and record the result.**
   Upstream `ReadVerifyEntryContent` compared the stored bytes against
   the index `Hash` but skipped compressed entries (`TODO: FixMe`,
   early `return 1`). Verified on the known-good 4.6.0 pak that the
   index `Hash` IS the SHA-1 of the stored bytes: 456/457 entries match
   on stored bytes vs only 2/457 on decompressed content. So the
   early-return was removed (the comparison now runs for all entries)
   and `HandleEntryEx` records each outcome via `PakRecordVerify()`
   (declared in `PRLog.h`, implemented in `engine.cpp`), so the app can
   show a per-file verification summary. The one remaining mismatch on
   the known-good file is `Content/Lua/.../CharacterBase.lua`, whose
   stored hash is stale (its content hash matches instead) — the file
   itself extracts byte-perfect, so this is reported, not treated as
   an extraction failure.
