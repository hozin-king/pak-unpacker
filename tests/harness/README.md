# Linux test harness

Menguji engine native yang sama dengan yang dikirim di aplikasi Android
(`engine.cpp` + sumber PR-Pak-Tool yang di-vendor), dikompilasi untuk
Linux x86_64 dengan libcrypto/libz sistem — tanpa JNI, tanpa Android SDK.

## Menjalankan

```bash
cd tests/harness
./build.sh
./test_harness ~/workspace/user/files/game_patch_4.6.0.21542_0_jfis.pak /tmp/pak-test-out
```

## Yang dicek

1. `PakListEntries` — footer + index ter-decrypt, 457 entri, nama ter-resolve.
2. `PakExtractAll` — semua entri ter-extract ke `outdir/Output/Unpack/<nama>_<uid>/`.
3. **Verifikasi SHA-1 per file** — Hash di index adalah SHA-1 dari data
   **tersimpan** di dalam .pak (terbukti: 456/457 cocok untuk stored bytes
   vs 2/457 untuk isi file hasil extract). Engine native mencatat satu
   hasil per entri saat extract. Nilai referensi file 4.6.0: 456 OK +
   1 mismatch yang diketahui (`CharacterBase.lua` — hash di index-nya
   usang, file-nya ter-extract byte-perfect).
4. Cross-check dengan hasil extract referensi (tool Linux yang sama):
   `diff -r` antara hasil harness dan
   `~/workspace/apk/pubg-mobile-460/extracted/Output/Unpack/...`
   — harus identik byte-per-byte.
