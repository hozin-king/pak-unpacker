# DESIGN — GTA DE Mod Installer (v1.3.0 — Single Engine)

Dokumen desain ekstensi "GTA DE Mod Installer" untuk Pak Unpacker:
alat install mod `.pak` GTA Trilogy: The Definitive Edition di Android
(GTA III DE, GTA Vice City DE, GTA San Andreas DE).

Bahasa: Bahasa Indonesia. Status: **kode sudah ditulis, BELUM
di-build / diuji** — lihat bagian "Yang belum diuji" di akhir.

---

## 1. Yang ditambah (daftar file)

### C++ — semua logika (`app/src/main/cpp/gtade/`) — BARU
| File | Isi |
|---|---|
| `gtade_guard.h` / `gtade_guard.cpp` | Fail-fast gate: Android 15+, ARMv8+ 64-bit only, anti-emulator, integritas `.so`. |
| `gtade_games.h` / `gtade_games.cpp` | Profil 3 game GTA DE (sumber kebenaran tunggal). |
| `gtade_pak.h` / `gtade_pak.cpp` | Validasi `.pak` streaming (fd), SHA-1, copy fd→fd + verifikasi, nama file aman, toggle enable/disable. |
| `gtade_repack.h` / `gtade_repack.cpp` | **BARU v1.2.0** — Repack / edit-save `.pak` Epic/UE4.26: parse index Epic, ganti/tambah/hapus satu file, tulis `.pak` baru (streaming), hitung ulang SHA-1 index + footer, verifikasi baca-ulang. BUKAN `PakRepackAll` PUBGM. **v1.3.0: + `EpicValidateFd` (validasi pakai parser ini) + `EpicExtractAllFd` (extract streaming None/Zlib/Zstd + SHA-1 per entri) — parser ini adalah SATU parser Epic yang dipakai Single Engine.** |
| `gtade_jni.cpp` | Jembatan tipis JNI (tanpa logika), termasuk 4 fungsi repack. **v1.3.0: tetap ada sebagai BACKUP, tidak dipakai jalur Single Engine.** |
| `single_engine.h` / `single_engine.cpp` | **BARU v1.3.0** — SATU ENGINE: facade tipis di atas SATU parser Epic (`gtade_repack.cpp`), SATU guard (`gtade_guard.cpp`), profil game (`gtade_games.cpp`), utilitas (`gtade_pak.cpp`: copy/SHA-1/nama aman/toggle). Semua operasi guard dulu, lalu delegasi. |
| `single_engine_jni.cpp` | **BARU v1.3.0** — SATU-SATUNYA JNI `.pak` yang dipakai UI (`NativeLib.engine*`). |

### C++ — diubah
| File | Perubahan |
|---|---|
| `app/src/main/cpp/CMakeLists.txt` | Tambah sumber gtade; guard `ANDROID_ABI == arm64-v8a` (FATAL_ERROR bila bukan); hardening flags (lihat §9). |
| `app/src/main/cpp/pak_jni.cpp` | `GuardEnforce()` di awal `listEntries`, `extractAll`, `verifyResults`, `repackAll`. `JNI_OnLoad` tetap satu-satunya (tidak ada yang kedua). |

### Kotlin — UI tipis + JNI bridge saja
| File | Peran |
|---|---|
| `gtade/GtaDeModActivity.kt` | BARU — layar 4 tab (Beranda / Buka .pak / Mod Terpasang / **Edit .pak**). |
| `gtade/GtaDeGame.kt` | Profil game dimuat dari C++ via JNI (bukan tabel Kotlin). |
| `gtade/GtaDePakValidator.kt` | Jembatan tipis ke `gtaDeValidatePakFd` (native). |
| `gtade/GtaDePakStream.kt` | Transport fd SAF saja (buka/tutup fd, info storage/RAM). |
| `gtade/GtaDePakIndex.kt` | Daftar isi + extract lewat **Single Engine** (`SingleEngine.listFile` / `extractPakFd`); gagal = fallback ke `listEntries`/`extractAll` lama (backup). |
| `gtade/GtaDeModInstaller.kt` | Transport SAF (navigasi tree, buka fd) + keputusan dari native — **v1.3.0: memanggil `engine*`**. |
| `gtade/GtaDeRepack.kt` | **BARU v1.2.0** — jembatan tipis ke repack (native). **v1.3.0: lewat `SingleEngine.repackReplace/Add/Remove` + `SingleEngine.listFile`.** |
| `gtade/SingleEngine.kt` | **BARU v1.3.0** — SATU-SATUNYA jalur `.pak` yang dipakai UI: jembatan tipis ke `NativeLib.engine*` (validasi, list, extract, repack, copy, SHA-1, profil game). |
| `gtade/GtaDeRepackNotes.kt` | Catatan repack GTA DE (aktif) + peringatan PUBGM `repackAll` tetap dinonaktifkan (v1.3.0: JNI-nya mengembalikan error, tidak memanggil `PakRepackAll`). |
| `PakUnpackerApp.kt` | BARU — `Application`, fail-fast gate paling awal (**v1.3.0: `engineGuardEnforce`**). |
| `NativeLib.kt` | Tambah `external fun` GTA DE (bridge saja). **v1.3.0: + `external fun engine*` (Single Engine). Fungsi lama tetap ada sebagai backup.** |
| `MainActivity.kt` | Guard di awal `onCreate` + tombol ke `GtaDeModActivity`. **v1.3.0: list/extract MENCOBA DULU Single Engine (`listEntriesSingleEngine` / `extractAllSingleEngine`); gagal = fallback ke jalur lama (PUBGM / UePak Kotlin). Versi engine yang ditampilkan = `engineSingleVersion()`.** |

### Layout / manifest / build — diubah
| File | Perubahan |
|---|---|
| `app/src/main/res/layout/activity_gta_de_mod.xml` | BARU — layout 4 tab, dark, tombol besar. |
| `app/src/main/res/layout/activity_main.xml` | Tambah tombol `btnGtaDeMod`. |
| `app/src/main/AndroidManifest.xml` | `android:name=".PakUnpackerApp"` + activity `GtaDeModActivity`. |
| `app/build.gradle` | `minSdk 35`, `abiFilters 'arm64-v8a'` saja, `versionCode 8`, `versionName '1.3.0'`, R8 aktif di build `release`. |
| `app/proguard-rules.pro` | Keep rule JNI bridge, Application, Activity, ViewBinding, `PakEntry`. |
| `scripts/build-openssl-android.sh` | OpenSSL arm64-v8a saja, API 35. |
| `.github/workflows/pr-build.yml`, `release.yml` | Cache key OpenSSL jadi `...-arm64-api35-...`. |
| `README.md` | Bagian "GTA DE Mod Installer (v1.2.0)" + koreksi ABI CI. |

### TIDAK ADA FILE YANG DIHAPUS (v1.3.0 — koreksi penting)

User TIDAK menyuruh hapus apa pun ("loh kok di hapus? siapa suruh").
Penyatuan v1.3.0 dilakukan dengan MENAMBAH satu lapisan (Single
Engine) di atas kode lama, BUKAN dengan menghapus:
- `engine.cpp` / `prpak/*` (PUBGM), `gtade_pak.cpp` (parser footer
  kedua), `gtade_jni.cpp`, `pak_jni.cpp`, `UePak.kt`, `PubgPak.kt`,
  `NativeKeyScanner.kt`, `VideoMp4.kt`, `EntriesAdapter.kt` —
  SEMUA tetap ada di repo, tetap dikompilasi ke dalam SATU `.so`
  yang sama, dan berfungsi sebagai BACKUP.
- Yang berubah: JNI `repackAll` PUBGM di `pak_jni.cpp`
  DINONAKTIFKAN (mengembalikan error, tidak memanggil
  `PakRepackAll`) — fungsinya tetap ada, tidak dihapus.
  `PakRepackAll` di `engine.cpp` tetap ada, tidak dipanggil siapa pun.
- Jalur lama hanya dipakai sebagai FALLBACK bila Single Engine
  menolak sebuah `.pak` (mis. pak PUBGM / terenkripsi): lihat
  `GtaDePakIndex` (list/extract) dan `MainActivity`
  (`listEntriesSingleEngine` / `extractAllSingleEngine`).

### Yang TIDAK diubah
- Alur unpack-only `MainActivity` (pembaca Kotlin `UePak` warisan)
  tetap ada sebagai fallback — hanya ditambah percobaan Single
  Engine dulu (v1.3.0) di `openCachedPak` / `extractAll` /
  `extractSingleToTree`, plus guard di awal `onCreate` dan tombol
  masuk ke layar GTA DE.
- Repack native PUBGM (`PakRepackAll` / JNI `repackAll`) tetap TIDAK
  di-wire ke Kotlin — formatnya (footer PUBGM + SM4) salah untuk
  GTA DE. Repack GTA DE hanya lewat `gtade_repack.cpp` (lihat §8).

---

## 2. Profil game (terverifikasi)

| Game | Package (DE resmi) | Versi | Update | Play Store |
|---|---|---|---|---|
| GTA III DE | `com.rockstargames.gta3.de` | 1.84.3 | 5 Nov 2025 | https://play.google.com/store/apps/details?id=com.rockstargames.gta3.de |
| GTA Vice City DE | `com.rockstargames.gtavc.de` | 1.90.0 | 4 Sep 2025 | https://play.google.com/store/apps/details?id=com.rockstargames.gtavc.de |
| GTA San Andreas DE | `com.rockstargames.gtasa.de` | 1.87.0 | 4 Nov 2025 | https://play.google.com/store/apps/details?id=com.rockstargames.gtasa.de |

Sumber: listing Google Play + Uptodown (cek 11 Des 2026). Ketiganya:
Unreal Engine 4, arm64-v8a, Android 11+ (aplikasi ini mensyaratkan
Android 15+ — lihat §4).

**Classic BUKAN DE** — package tanpa akhiran `.de`
(`com.rockstargames.gta3` / `.gtavc` / `.gtasa`) adalah game Classic.
Mod `.pak` DE TIDAK jalan di Classic dan sebaliknya. Installer menolak
folder target milik Classic (keputusan di C++,
`gtade_games.cpp::IsClassicPackage`).

---

## 3. Arsitektur — Kotlin = UI only, C++ lib = semua logika

Keputusan arsitektur yang diminta user: **semua logika di lib (C++)**.
Kotlin/Java hanya UI tipis + JNI bridge.

| Lapisan | Isi | Boleh berisi |
|---|---|---|
| **C++ lib** (`app/src/main/cpp/gtade/` + engine yang sudah ada) | Semua keputusan: guard, profil game, validasi `.pak`, SHA-1, copy + verifikasi, nama file aman, toggle, list/extract (engine) | Logika apa pun |
| **JNI bridge** (`gtade_jni.cpp` + `NativeLib.kt` `external fun`) | Teruskan parameter Java → C++ dan JSON hasil C++ → Java | TIDAK ADA logika (kecuali konversi tipe) |
| **Kotlin** (`GtaDeModActivity`, `GtaDeModInstaller`, dst.) | Tampilkan UI, buka SAF picker, buka/tutup fd, navigasi `DocumentFile` (API ini memang hanya ada di Java), tampilkan hasil | TIDAK ADA keputusan validasi / keamanan / nama file |

### Single Engine v1.3.0 — SATU jalur `.pak` (biar tidak ribet, tidak lag, tidak crash)

Masalah yang diperbaiki user ("jadiin 1 engine aja"): sebelumnya ada
3+ jalur `.pak` yang tumpang tindih — engine unpack lama (prpak/PUBGM),
`PakRepackAll` PUBGM (format salah untuk GTA DE), parser Epic di
`gtade_repack.cpp`, parser footer kedua di `gtade_pak.cpp`, dan pembaca
`.pak` Kotlin warisan (`UePak.kt`, load seluruh file ke RAM, batas
256 MB — sumber lag/crash untuk `.pak` besar).

Penyelesaian v1.3.0 (TANPA menghapus file apa pun — lihat §1):
- **SATU parser Epic** (`LoadEpicPak` di `gtade_repack.cpp`, magic
  `0x5A6F12E1`, pak versi 3–8) dipakai BERSAMA oleh validasi
  (`EpicValidateFd`), list (`RepackListEpicFd`), extract
  (`EpicExtractAllFd`), dan repack (`RepackReplace/Add/RemoveFd`).
  Tidak ada lagi dua parser yang bisa berbeda perilaku.
- **SATU guard** (`GuardEnforceForOp` di `gtade_guard.cpp`): Android
  15+, ARMv8+ 64-bit only, emulator diblokir — check yang SAMA di
  awal setiap operasi. `single_engine.cpp` memanggilnya sekali per
  operasi; fungsi gtade di bawahnya mengulang check yang sama
  (idempotent, bukan implementasi kedua).
- **SATU chunk streaming 64 KB** (`kSingleChunkBytes`) untuk semua
  operasi: validasi (SHA-1 streaming), list (index ≤ 64 MB), extract
  (per entri, per blok 64 KB), copy fd→fd, repack (payload disalin
  chunk 64 KB). Tidak ada fungsi yang me-load seluruh `.pak` ke RAM.
  Daftar file di UI di-page (RecyclerView + search di background),
  bukan dirender sekaligus.
- **SATU buffer**: tiap operasi memakai SATU scratch buffer 64 KB
  (dialokasikan sekali per panggilan). Tidak ada thread pool /
  alokasi besar per fungsi; semua operasi jalan sinkron di thread
  pemanggil (`Dispatchers.IO` dari Kotlin).
- **SATU JNI** (`single_engine_jni.cpp`, `NativeLib.engine*`) dan
  **SATU jembatan Kotlin** (`SingleEngine.kt`). Semua UI
  (`GtaDeModActivity`, `GtaDePakIndex`, `GtaDeRepack`,
  `GtaDeModInstaller`, `GtaDePakValidator`, `MainActivity`)
  memanggil `engine*` / `SingleEngine`.
- **SATU profil game sebagai data** (`gtade_games.cpp`): III/VC/SA
  (package + versi) — bukan logika terpisah.

Fungsi JNI Single Engine (di `NativeLib`, implementasi
`single_engine_jni.cpp` → `single_engine.cpp`):

| Fungsi JNI | Kerja di C++ | Dipakai saat |
|---|---|---|
| `engineSingleVersion(): String` | `"SingleEngine 1.3.0 (Epic/UE4.26)"` | Tampilan versi di `MainActivity` |
| `engineGuardEnforce()` / `engineGuardEnforceForOp(op)` | Gate penuh; gagal = `abort()` | Startup + sebelum open/edit/save/install/list |
| `engineGuardCheck(): Int` | Gate, kembalikan kode tanpa crash | Tes / diagnostik |
| `engineVerifySoDir(dir): Int` | Cek native lib dir | Startup |
| `engineGameProfile(id)` / `engineCheckTargetPackage(pkg)` | Profil game / cek paket DE | Muat game, sebelum install |
| `engineValidatePakFd(fd, size, name)` | Validasi Epic streaming → JSON | Buka `.pak` |
| `engineListPakFd(fd, size, name)` | Daftar isi Epic → JSON | Lihat isi / tab Edit |
| `engineExtractPakFd(fd, size, name, outDir)` | **BARU v1.3.0** — extract Epic streaming (None/Zlib/Zstd) + SHA-1 per entri → JSON | Extract |
| `engineSha1Fd(fd, size)` / `engineCopyFd(srcFd, dstFd, size)` | SHA-1 / copy streaming + verifikasi | Verifikasi / install / backup |
| `engineSafeTargetName(raw)` / `engineToggleName(name, enable)` | Nama aman / toggle | Install / enable-disable |
| `engineRepackReplace/Add/Remove(...)` | Repack Epic + verifikasi baca-ulang → JSON | Tab Edit .pak |

Fungsi JNI lama (`gtaDe*` di `gtade_jni.cpp`, `listEntries` /
`extractAll` / `verifyResults` di `pak_jni.cpp`) TETAP ADA sebagai
backup dan tidak dihapus — hanya tidak dipakai jalur Single Engine.
`repackAll` PUBGM sejak v1.3.0 mengembalikan error (dinonaktifkan),
bukan memanggil `PakRepackAll`.

Pengecualian yang jujur (bukan logika bisnis):
- Navigasi SAF tree (`DocumentFile.findFile/createFile`) dan
  `takePersistableUriPermission` adalah API Java — Kotlin hanya
  menjalankan perintah yang namanya sudah diputuskan native.
- Pre-check free space (StatFs) adalah info transport Java; keputusan
  copy + verifikasi SHA-1 tetap di native.
- Pembaca `.pak` Kotlin warisan (`UePak.kt`) di `MainActivity` tetap
  ada apa adanya (lihat §1, "Yang TIDAK diubah"). Layar GTA DE
  TIDAK memakai pembaca Kotlin itu — daftar isi + extract layar GTA DE
  100% lewat engine native C++.

### Fungsi JNI yang diekspos (di `NativeLib`, implementasi `gtade_jni.cpp`)

| Fungsi JNI | Kerja di C++ | Dipakai saat |
|---|---|---|
| `gtaDeGuardEnforce()` | Gate penuh; gagal = log kategori + `abort()` | Startup (`Application`, `MainActivity`, `GtaDeModActivity`) |
| `gtaDeGuardEnforceForOp(op)` | Gate penuh untuk satu operasi (op 0–5, lihat §4) | Sebelum open/edit/save/install/list |
| `gtaDeGuardCheck(): Int` | Gate, kembalikan kode (0 = lolos) tanpa crash | Tes / diagnostik |
| `gtaDeVerifySoDir(dir): Int` | Cek native lib dir (hanya arm64, ada `libpakunpacker.so`) | Startup |
| `gtaDeGameProfile(id): String` | Profil game id 0/1/2 → JSON | Muat `GtaDeGame.ALL` |
| `gtaDeCheckTargetPackage(pkg): String` | DE / Classic / bukan DE → JSON | Sebelum install / grant folder |
| `gtaDeValidatePakFd(fd, size, name): String` | Validasi streaming dari fd → JSON | Buka `.pak` |
| `gtaDeSha1Fd(fd, size): String` | SHA-1 streaming → JSON | Verifikasi (bila perlu) |
| `gtaDeCopyFd(srcFd, dstFd, size): String` | Copy streaming + SHA-1 kedua sisi → JSON | Install / backup / fallback toggle |
| `gtaDeSafeTargetName(raw): String` | Nama target aman → JSON | Install |
| `gtaDeToggleName(name, enable): String` | Nama setelah toggle → JSON | Enable/disable mod |
| `gtaDeRepackList(fd, size, fileName): String` | **BARU v1.2.0** — daftar isi `.pak` Epic (parser C++ sendiri) → JSON | Tab Edit .pak ("Muat Daftar (Epic)") |
| `gtaDeRepackReplace(srcFd, srcSize, srcName, entryPath, replFd, replSize, outFd): String` | **BARU v1.2.0** — ganti isi satu file, tulis `.pak` baru + verifikasi → JSON | Tab Edit .pak (Ganti File → Save .pak) |
| `gtaDeRepackAdd(srcFd, srcSize, srcName, entryPath, replFd, replSize, outFd): String` | **BARU v1.2.0** — tambah satu file baru, tulis `.pak` baru + verifikasi → JSON | Tab Edit .pak (Tambah File → Save .pak) |
| `gtaDeRepackRemove(srcFd, srcSize, srcName, entryPath, outFd): String` | **BARU v1.2.0** — hapus satu file (delete record UE4), tulis `.pak` baru + verifikasi → JSON | Tab Edit .pak (Hapus File → Save .pak) |

Fungsi JNI lama di tabel di atas (`gtaDe*`) tetap ada di
`gtade_jni.cpp` sebagai BACKUP dan tidak dihapus — hanya tidak
dipakai jalur Single Engine (UI memanggil `engine*`).
Fungsi JNI lama (`listEntries`, `extractAll`, `verifyResults`,
`repackAll`) tetap ada di `pak_jni.cpp` dan masing-masing memanggil
`GuardEnforce()` dulu di C++. `repackAll` (PUBGM) sejak v1.3.0
DINONAKTIFKAN (mengembalikan error, tidak memanggil `PakRepackAll`)
— repack GTA DE hanya lewat Single Engine (`engineRepack*`).

---

## 4. Fail-fast gate — Android 15+ DAN ARMv8+ 64-bit only DAN BUKAN emulator

Syarat lolos (ketiganya, tanpa pengecualian):

1. **Android 15+ (API 35).** Cek `android_get_device_api_level() >= 35`
   di C++. Android 14 ke bawah = crash total. Pesan logcat:
   `Unsupported Android version`.
2. **64-bit only, minimal ARMv8 ke atas.** Cek compile-time
   (`__aarch64__`, kalau bukan langsung `#error`) + runtime: `uname`
   machine harus `aarch64`, dan fitur baseline ARMv8 (`HWCAP_FP`,
   `HWCAP_ASIMD`) harus ada. ARMv8.1 / ARMv8.2 / ARMv9 (yang kompatibel
   arm64) lolos karena semuanya `aarch64` superset. `x86_64`, `armv7`,
   32-bit apa pun = crash total. Pesan logcat: `32-bit library detected`.
3. **BUKAN emulator — emulator diblokir total.** Berlaku untuk emulator
   APA PUN, walau Android 15+ dan ARM64. (Aturan ini MEMBATALKAN aturan
   sebelumnya yang membolehkan emulator ARM64 Android 15+ lolos.)
   Deteksi di C++ (`gtade_guard.cpp`): properti build
   (`ro.build.fingerprint`, `ro.product.model/manufacturer/device/name`,
   `ro.hardware`) mengandung `generic` / `sdk` / `emulator` / `goldfish` /
   `ranchu` / `vbox` / `genymotion` / `qemu`; `ro.kernel.qemu == "1"`;
   file khas emulator (`/dev/qemu_pipe`, `/dev/socket/qemud`,
   `/system/bin/qemu-props`). `x86_64` sudah ditolak check ABI, tapi
   emulator ARM64 juga diblokir check ini — jadi check emulator tidak
   bergantung pada ABI. Pesan logcat: `Emulator blocked`.

Gagal di salah satu = log kategori umum (FATAL) lalu `abort()` (SIGABRT)
di C++ — proses mati total, tidak bisa ditangkap / di-bypass dari Java.
Tidak ada dialog, tidak ada "lanjut dengan risiko", tidak ada jalan
setengah-setengah yang berujung lag/crash di tengah buka `.pak` besar.

### Di mana check diulang (semua di C++, check yang SAMA)

| Titik | Pemanggil | Operasi |
|---|---|---|
| Startup aplikasi | `PakUnpackerApp.onCreate()` | `gtaDeGuardEnforce()` + `gtaDeVerifySoDir()` |
| Startup layar utama | `MainActivity.onCreate()` (baris pertama) | `gtaDeGuardEnforce()` |
| Startup layar GTA DE | `GtaDeModActivity.onCreate()` (sebelum UI) | `gtaDeGuardEnforce()` |
| Sebelum `openPak()` | `GtaDeModActivity.onPakPicked` / `listPakEntries` / `loadRepackEntries` | `gtaDeGuardEnforceForOp(OP_OPEN)` + guard di awal setiap JNI |
| Sebelum `editPak()` | `toggleMod` / `deleteMod` (enable/disable/hapus = "edit" mod) + `selectRepackEntry` / `requestRepackRemove` (edit isi `.pak`) | `gtaDeGuardEnforceForOp(OP_EDIT)` |
| Sebelum `savePak()` | `extractToTree` / `backupMod` / `installCurrentPak` + `saveRepackTo` (tulis `.pak` hasil repack) | `gtaDeGuardEnforceForOp(OP_SAVE)` / `OP_INSTALL` |
| Sebelum list mod | `GtaDeModInstaller.listInstalled` | `gtaDeGuardEnforceForOp(OP_LIST)` |
| Setiap entry point native lama | `pak_jni.cpp` (`listEntries`, `extractAll`, `verifyResults`, `repackAll`) | `GuardEnforce()` di baris pertama |

Catatan pemetaan (diperbarui v1.2.0): "edit `.pak`" dan "save `.pak`"
sekarang adalah operasi BENAR-BENAR mengedit isi `.pak` (tab Edit
`.pak`: ganti/tambah/hapus file lalu Save `.pak` baru, dikerjakan
`gtade_repack.cpp`), BUKAN hanya enable/disable mod. Check guard
yang sama (Android 15+ / ARMv8+ / anti-emulator, di C++) diulang
sebelum open, edit, dan save `.pak` — sama persis seperti di startup.

### Emulator — berlaku di mana saja
Check yang sama jalan di HP fisik dan emulator, tanpa pengecualian.
Emulator `x86_64` gagal di check ABI; emulator ARM64 gagal di check
emulator. Tidak ada mode "boleh di emulator untuk tes".

---

## 5. Build config — 64-bit only, minSdk 35

Ketiga lapisan ini harus konsisten (semuanya sudah diubah):

| Lapisan | Nilai |
|---|---|
| `app/build.gradle` | `minSdk 35`, `targetSdk 35`, `abiFilters 'arm64-v8a'` saja, `versionCode 7`, `versionName '1.2.0'` |
| `app/src/main/cpp/CMakeLists.txt` | `FATAL_ERROR` bila `ANDROID_ABI != arm64-v8a` |
| `scripts/build-openssl-android.sh` | OpenSSL arm64-v8a saja, API 35 |
| CI (`.github/workflows/*.yml`) | Cache key OpenSSL `...-arm64-api35-...` |
| C++ gate (`gtade_guard.cpp`) | Runtime: API >= 35, `aarch64` + HWCAP ARMv8, anti-emulator |

**Android 14 ke bawah tidak didukung lagi.** HP Android 14 / 32-bit
tidak bisa install aplikasi ini (minSdk 35), dan kalaupun APK lama
dipasang, gate C++ akan crash di awal.

---

## 6. Validasi filename-agnostic (keputusan desain)

- Terima SEMUA file `.pak` dengan nama bebas: `mod lambo.pak`,
  `500-porcheboxster.pak`, `my-mod.pak`. **Tidak ada whitelist nama
  file** (`pakchunk0-*.pak`, `gtasachunk.pak`, dll.) sebagai syarat
  buka file — nama-nama itu TIDAK ADA di kode validasi (C++ maupun
  Kotlin), sengaja.
- Satu-satunya cek berbasis nama: ekstensi `.pak` (case-insensitive),
  karena game hanya memuat file berekstensi `.pak` dari folder `paks/`.
- Validasi berdasarkan STRUKTUR (di C++, `gtade_pak.cpp`):
  magic/footer Unreal Pak (`0x5A6F12E1`), versi pak, `indexOffset` +
  `indexSize` konsisten dengan ukuran file, SHA-1 index (footer vs
  isi index, streaming), mount point + jumlah entri dari header index.
  Struktur valid → buka. Struktur rusak → tolak dengan pesan jelas.
- SHA-1 dipakai untuk dua hal struktural saja, BUKAN pencocokan dengan
  daftar resmi Rockstar: (a) SHA-1 index vs footer (bukti internal
  index utuh); (b) SHA-1 seluruh file (streaming) hanya untuk
  membuktikan salinan ter-install identik byte-per-byte dengan sumber.
  Isi mod `.pak` memang custom — tidak ada daftar nama resmi yang
  dicocokkan.
- UI file picker: mime `*/*`, filter hanya ekstensi `.pak` sesudah
  user memilih.
- Validator ini LEBIH KETAT dari pembaca warisan: bila SHA-1 index
  tidak cocok, validator MENOLAK (pembaca warisan hanya memberi
  peringatan lalu tetap mencoba parse). Untuk install mod, gagal
  tertutup (fail-closed) adalah perilaku yang benar.
- Pak terenkripsi tanpa kunci terbukti → status `NEEDS_KEY` (bukan
  tolak diam-diam): user diminta buktikan kunci AES-256 dulu di layar
  Unpack utama lewat SHA-1 index.
- Keluarga PUBGM → status `NATIVE_REQUIRED`: validasi lanjut lewat
  engine native (butuh path file → copy chunked ke cache, lihat §7).

---

## 7. Anti-lag / anti-crash untuk `.pak` besar

- **JANGAN load seluruh `.pak` ke RAM.** Validasi di C++ membaca
  HANYA ekor file (footer, maks 8 KB via `pread`) + region index
  secara streaming (SHA-1 per chunk 64 KB) + 4 KB pertama index
  (mount + jumlah entri). Payload tidak pernah dibaca.
- **JANGAN copy ke `cacheDir` kalau tidak perlu.** Validasi standar
  tidak butuh cache — baca langsung dari fd SAF
  (`ParcelFileDescriptor` → `detachFd()` → fd mentah ke native).
  Native TIDAK PERNAH menutup fd; Kotlin wajib `closeFd()` di `finally`.
- Copy ke cache HANYA bila engine native butuh path file (keluarga
  PUBGM / list isi / extract), dilakukan native (`CopyFd`, chunk
  64 KB) dengan pre-check free space + verifikasi SHA-1 kedua sisi
  di C++.
- **Install = copy streaming fd → fd langsung** (sumber SAF → tujuan
  SAF), tanpa transit di `cacheDir`. File `.pak` besar tidak pernah
  transit di storage internal.
- **Daftar file lazy + paging.** Daftar isi baru dimuat saat user
  menekan "Lihat isi", di `Dispatchers.IO`, hanya metadata entri
  (nama/ukuran/kompresi/hash) dari index. UI memakai `RecyclerView`
  (`ListAdapter` + `DiffUtil`, recycle row) — ribuan entri tidak
  pernah dirender sekaligus. Search jalan di `Dispatchers.Default`,
  bukan di UI thread.
- **Decompress streaming per-file** oleh engine native (zlib/zstd),
  satu file dalam satu waktu, buffer kecil; resource dilepas setelah
  selesai. Modul Kotlin murni warisan tidak dipakai layar GTA DE.
- **Guard:** cek ukuran file, free space (StatFs), dan RAM rendah
  sebelum copy besar; error jelas bila storage/RAM tidak cukup —
  jangan force close. Batas: index > 64 MB ditolak, file >= 4 GiB
  ditolak, file > 512 MB diberi peringatan (bukan penolakan — bisa
  jadi pak game asli, bukan mod).
- **C++ engine:** alokasi dibatasi (buffer 64 KB, index dibatasi
  64 MB), `std::string`/`std::vector` dipindah (move) bukan disalin
  di loop panas, tidak ada salin string besar di loop.

---

## 8. UI yang direncanakan (Material 3 dark, sederhana)

Warna: palet `istana_*` yang sudah ada (`istana_bg #0D1017`,
`istana_card #161B21`, `istana_teal #05C5C0`, teks putih/abu).
Tombol besar, teks jelas, untuk HP. Prioritas: **1 tap pilih file,
1 tap pilih game, 1 tap install.** Tanpa Fragment / Navigation
component (visibility switching, sesuai template).

- **Beranda:** 3 kartu game besar — GTA III DE, GTA Vice City DE,
  GTA San Andreas DE — masing-masing: status terpasang / belum
  (via `PackageManager`), versi terpasang, versi didukung, jumlah
  mod terpasang (dari folder `paks` bila grant tersedia). Tap kartu
  = buka detail game (tab Mod Terpasang untuk game itu).
- **Tab / bottom nav:** Beranda, Buka `.pak`, Mod Terpasang, **Edit .pak** (BARU v1.2.0).
- **Layar Edit .pak (repack):** tombol "Muat Daftar (Epic)" (daftar
  isi lewat parser Epic C++ — lister prpak lama tidak bisa membaca
  pak Epic); ketuk satu entri untuk memilihnya; "Ganti File"
  (pilih file pengganti) / "Hapus File" / isi path + "Tambah File";
  "Save .pak" (pilih lokasi output via SAF `CreateDocument`).
  Status menampilkan hasil + verifikasi. Satu operasi repack per
  save (ganti / tambah / hapus satu file); untuk edit beberapa file,
  save lalu edit lagi file hasilnya.
- **Layar Buka `.pak`:** tombol pilih file `.pak` via SAF (mime
  `*/*`); tampilkan nama file bebas (contoh `mod lambo.pak`),
  ukuran, hasil validasi + peringatan; tombol "Lihat Isi" (lazy)
  dan "Extract"; daftar isi dengan search (background thread);
  panel Install di bawah: pilih target game (III/VC/SA), tampilkan
  folder tujuan `Android/data/<package>/paks/`, tombol "Pilih Folder
  paks Game", tombol Install dengan progress bar, peringatan backup.
- **Layar Install:** (panel di layar Buka `.pak`) — pilih game,
  tujuan, Install + progress + status SHA-1. Install menimpa file
  dengan nama sama — backup dulu.
- **Layar Mod Terpasang:** list `.pak` per game (nama, ukuran,
  status aktif/nonaktif), tombol toggle enable/disable
  (rename `.pak` ↔ `.pak.disabled`, tanpa copy ulang), hapus,
  backup ke folder pilihan user.

### Batasan SAF (Android 11+)
Akses `File` langsung ke `Android/data/<paket lain>/` diblokir
(scoped storage). Aplikasi TIDAK meminta `MANAGE_EXTERNAL_STORAGE`
(izin berat, ditolak Play Store untuk aplikasi seperti ini). Jalur
resmi: user memilih folder `Android/data/<package>/paks/` lewat
`ACTION_OPEN_DOCUMENT_TREE`, izin disimpan
(`takePersistableUriPermission`) dan dipakai lagi. Tanpa grant user,
install tidak bisa — dan itu yang benar.

### Morphe (wajib dibaca user)
Game GTA DE bawaan **TIDAK** memuat folder `paks/` sendiri. Mod `.pak`
baru aktif bila game dipatch Morphe ("Load pak mods",
https://morphe.software, patch: https://github.com/RAZORRZR0/gtasa-de-morphe-patches).
Aplikasi ini HANYA meng-install file ke folder `paks/` — tidak berisi
Morphe dan tidak mem-patch game. Peringatan ini tampil di atas layar
GTA DE dan di status setelah install berhasil.

### Pak Updater & repack (v1.2.0 — repack SUDAH ADA)
- Mod `.pak` lama (pre-1.112, sebelum Nov 2024) TIDAK LANGSUNG bisa
  dipakai di GTA DE terbaru — harus dikonversi dulu dengan
  "SA DE Pak Updater 1.1.1" di PC, bukan dengan repack buta.
- Membuat `.pak` sendiri yang benar butuh PC + Unreal Engine 4.26 +
  UnrealPak (atau GTA DE Modding Utility / GTAModTools) — repack di
  aplikasi ini adalah untuk MENGEDIT `.pak` mod yang sudah ada
  (ganti/tambah/hapus satu file), bukan membuat `.pak` dari nol
  dari asset mentah (model `.uasset` tetap harus di-cook di PC).
- **Repack AKTIF** di aplikasi ini sejak v1.2.0
  (`gtade_repack.cpp`, tab Edit .pak). Format yang dipakai adalah
  Epic/UE4.26 (magic `0x5A6F12E1`, pak versi 3..8 — GTA DE = 8).
  JANGAN pakai `PakRepackAll` / JNI `repackAll` lama untuk GTA DE:
  itu menulis footer PUBGM + SM4 dan SALAH untuk GTA DE.
- Cara kerja repack (C++ saja):
  1. Parse footer + index Epic lengkap (mount point, entri,
     directory tree). Index terenkripsi / entri terenkripsi DITOLAK.
  2. Payload entri yang tidak diubah disalin byte-per-byte
     (streaming chunk 64 KB). File pengganti dikompresi sesuai
     metode asli entri: None → mentah; Zlib → zlib level 6,
     blok 64 KB independen (tiap blok stream zlib sendiri, seperti
     UnrealPak); Zstd/Oodle → disimpan mentah (None) + warning.
     Untuk operasi Tambah (tidak ada metode asli), file baru
     disimpan mentah (None) — paling aman.
  3. Hapus = delete record UE4 (flags bit 1, ukuran 0, tanpa
     payload) — index entri lain tidak bergeser. Tambah = entri
     baru di-append + dimasukkan ke directory tree; path baru
     WAJIB di bawah mount point pak.
  4. Index ditulis ulang dengan versi + GUID + daftar metode
     kompresi yang SAMA seperti pak sumber (blok metode footer
     disalin verbatim); SHA-1 index + footer dihitung ulang.
  5. Verifikasi: `.pak` hasil dibaca ulang (parse penuh) dan
     dibandingkan (nama, ukuran, hash, payload tidak tumpang
     tindih dengan index). Gagal verifikasi = repack dilaporkan
     gagal dan file output dihapus Kotlin.
- **WAJIB diverifikasi dengan UnrealPak di PC sebelum dipakai di
  game.** Verifikasi internal di atas membuktikan `.pak` hasil
  konsisten dengan format yang diimplementasikan — tapi layout
  entri/directory UE4.26 diimplementasikan dari dokumentasi format
  tanpa build/test terhadap `.pak` GTA DE asli (lihat §11).
  Langkahnya: di PC, buka `.pak` hasil dengan UnrealPak, pastikan
  daftar isinya sama dan file pengganti terbaca, lalu install ke
  folder `paks/` dan cek di game yang sudah dipatch Morphe.
  Jangan distribusikan `.pak` hasil repack sebelum langkah ini lolos.

---

## 9. Hardening

### Yang di-strip / dioptimasi (native lib)
- CMake: `-O2`, `-DNDEBUG`, `-fstack-protector-strong`,
  `-D_FORTIFY_SOURCE=2`, `-fvisibility=hidden`,
  `-fvisibility-inlines-hidden`, `-Wl,-z,relro,-z,now`,
  `-s` (strip simbol/debug dari `.so` hasil link).
  Flag keamanan template yang sudah ada dipertahankan
  (`-Wl,-z,max-page-size=16384`, `NO_OODLE`).
- Simbol internal `gtade_*` disembunyikan (hidden visibility) —
  yang diekspor hanya fungsi JNI (wajib, supaya JVM menemukannya
  lewat nama). Tidak ada nama fungsi logika penting yang gampang
  dibaca dari `.so` hasil strip.
- Tidak ada debug flag, backdoor, atau cara bypass tersembunyi.
  Tidak ada pengecualian "mode debug" untuk gate.

### Obfuscate / minify (Kotlin/Java)
- R8/ProGuard aktif untuk build `release` (`minifyEnabled true`,
  `shrinkResources true`, `proguard-rules.pro`): keep hanya yang
  wajib (JNI bridge `NativeLib`, `onNativeLog`, `PakUnpackerApp`,
  Activity, ViewBinding, `PakEntry`). Semua logika penting sudah di
  C++, jadi R8 hanya mengecilkan + mengaburkan UI.
- Build `debug` tetap tanpa minify (tes internal). **APK distribusi
  WAJIB build `release` (dengan signing)** — lihat §10.

### Anti-bypass
- Check Android 15+ / ARMv8+ / anti-emulator TIDAK cuma sekali di
  startup Java. Check dilakukan di **C++ lib** (`gtade_guard.cpp`)
  dan **diulang di setiap titik penting**: startup (`Application`,
  kedua Activity), sebelum open, edit, save, install, dan list
  (lihat tabel §4), plus di baris pertama setiap entry point JNI
  lama (`pak_jni.cpp`). Kalau check Java di-patch / di-bypass,
  check C++ tetap jalan — dan gagalnya = `abort()`, bukan exception
  yang bisa ditangkap.
- **Log:** hanya kategori umum ke logcat
  (`Unsupported Android version` / `32-bit library detected` /
  `Emulator blocked` / `Integrity check failed`). Detail internal
  check (nilai properti, nama file, dst.) TIDAK di-log.
- **Integritas dasar:** `GuardVerifySoDir()` — native lib dir harus
  mengandung `arm64`, tidak boleh ada subdir/file 32-bit
  (`armeabi-v7a` / `x86` / `arm`), dan `libpakunpacker.so` harus ada.
  `CheckSoSelf()` (via `dladdr`) — `.so` yang sedang berjalan harus
  berasal dari APK sendiri (path memuat `libpakunpacker.so` dan
  `arm64`). Gagal = gate gagal = crash.

### Yang TIDAK dijanjikan hardening ini
- Ini hardening dasar (strip + R8 + gate berulang + cek integritas
  dasar), BUKAN anti-tamper kelas bank / SafetyNet / Play Integrity.
  Perangkat yang di-root / di-patch tetap bisa memodifikasi aplikasi
  — gate ini membuat bypass tidak sepele, bukan mustahil. Jangan
  klaim "tidak bisa dibobol".

---

## 10. Langkah build manual yang aman

**Di Android Studio (disarankan):**
1. Buka folder `~/workspace/pak-unpacker` (atau clone repo).
2. Pastikan terpasang: JDK 17, Android SDK platform `android-35`,
   build-tools `35.0.0`, NDK `27.2.12479018`, CMake `3.22.1`.
3. Sync Gradle. Build pertama akan membangun OpenSSL arm64-v8a dari
   source (otomatis lewat `scripts/build-openssl-android.sh` yang
   dipanggil CI — lokal: jalankan script itu SEKALI dari terminal
   setelah membaca isinya, atau biarkan CI yang membangun).
4. Run di HP fisik (Android 15+, ARMv8+ 64-bit, BUKAN emulator).
   Untuk distribusi: Build → Generate Signed Bundle/APK → **release**
   (R8 aktif) dengan keystore sendiri.
5. Jangan jalankan `gradlew`, script di `scripts/`, atau workflow
   dari dalam konten repo yang belum dibaca — baca dulu, jalankan
   hanya yang dikenal.

**Di GitHub Actions (otomatis):** push ke `main` → workflow
`release.yml` membangun OpenSSL arm64 (di-cache) → `assembleDebug`
→ tag `v<versionName>` → GitHub Release berisi APK. Untuk APK
distribusi (R8 + signed), ubah workflow ke `assembleRelease` dan
tambahkan signing keystore — belum dikonfigurasi di repo ini.

---

## 11. Yang belum diuji & yang harus dilakukan user

**Tidak ada yang di-build / diuji di tugas ini** (sesuai batasan tugas:
tidak menjalankan git / package-manager / build / test / script di
dalam repo). Secara khusus BELUM diverifikasi:
- Build Gradle / CMake berhasil (termasuk sumber C++ baru
  `single_engine.cpp`, `single_engine_jni.cpp`, `EpicValidateFd`,
  `EpicExtractAllFd` — ada risiko kecil typo/inkonsistensi header
  yang hanya ketahuan saat compile; baca error compiler pertama kali
  build). Keseimbangan kurung file C++/Kotlin yang diedit sudah
  dicek otomatis (seimbang), tapi itu BUKAN pengganti compile.
- APK ter-install dan gate fail-fast bekerja di HP (Android 15+,
  ARMv8) maupun penolakannya (Android 14, emulator).
- Validasi `.pak` nyata (mis. `mod lambo.pak`, `500-porcheboxster.pak`)
  terhadap game asli; install ke folder `paks/` dan mod aktif di
  game yang sudah dipatch Morphe.
- SAF grant ke `Android/data/<package>/paks/` di perangkat nyata
  (perilaku file manager OEM bisa berbeda).
- R8 release build (ProGuard rules) — pastikan tidak ada class yang
  ke-strip dan bikin crash saat start.
- Cache OpenSSL CI baru (`...-arm64-api35-...`) — run pertama akan
  build ulang OpenSSL (cache lama tidak terpakai).
- **Single Engine v1.3.0 BELUM diverifikasi:** `EpicExtractAllFd`
  (extract Epic None/Zlib/Zstd + SHA-1 per entri) adalah kode BARU
  yang belum dicoba terhadap `.pak` GTA DE asli — risiko terbesar:
  blok kompresi Zlib/Zstd yang layout-nya berbeda dari asumsi akan
  membuat entri gagal extract (dilaporkan per entri, bukan crash).
  Uji extract dulu pada satu `.pak` mod kecil dan bandingkan hasilnya
  dengan UnrealPak di PC. Juga belum diuji: fallback ke jalur lama
  bila Single Engine menolak pak PUBGM/terenkripsi, dan
  `listEntriesSingleEngine` di `MainActivity`.
- **Repack v1.2.0 BELUM diverifikasi terhadap `.pak` GTA DE asli:**
  compile C++ baru (`gtade_repack.cpp`, JNI baru) belum dicoba;
  layout entri/directory index Epic yang diimplementasikan
  (FPakEntry v8, directory tree) belum dibuktikan dengan UnrealPak.
  Risiko terbesar: bila satu field layout berbeda dari UnrealPak,
  `.pak` hasil akan ditolak game walau verifikasi internal lolos
  (parser dan writer memakai asumsi yang sama). Karena itu langkah
  pertama setelah build adalah verifikasi UnrealPak (lihat §8).

**Langkah user selanjutnya:**
1. Build di Android Studio (lihat §10), perbaiki error compile bila
   ada (kemungkinan besar di sekitar JNI / header C++ baru —
   `single_engine.*`, `EpicValidateFd`, `EpicExtractAllFd`).
2. **Verifikasi Single Engine dulu:** buka satu `.pak` mod GTA DE
   kecil di layar utama — daftar isi harus muncul lewat Single
   Engine (log "Berhasil (Single Engine)"), lalu extract dan
   bandingkan hasilnya dengan UnrealPak di PC. Bila extract gagal
   per entri, catat metode kompresinya (None/Zlib/Zstd/Oodle).
3. **Verifikasi repack dulu dengan UnrealPak di PC:** ambil satu
   `.pak` mod GTA DE kecil, ganti satu file tekstur kecil lewat
   tab Edit .pak, buka `.pak` hasil dengan UnrealPak di PC,
   pastikan daftar isi sama dan file pengganti terbaca. Bila
   UnrealPak menolak / daftar isi rusak, JANGAN pakai `.pak`
   hasil di game — laporkan layout mana yang salah.
4. Uji di HP fisik Android 15+ ARMv8: install, buka, pilih `.pak`
   mod (nama bebas), validasi, install ke SA DE, cek SHA-1.
5. Uji penolakan: emulator (harus crash dengan log
   `Emulator blocked`), HP Android 14 (harus crash
   `Unsupported Android version`).
6. Uji Morphe: patch game, aktifkan "Load pak mods", pastikan mod
   `.pak` yang di-install tampil di game.
7. Bila semua lolos, build `release` (R8) + signing untuk distribusi.

**Pekerjaan lanjutan (di luar tugas ini):** workflow
`assembleRelease` + signing di CI; tes unit untuk `GuardCheck()`
(logika check dipisah supaya bisa diuji — JNI bridge tetap tipis);
uji fallback Single Engine -> jalur lama untuk pak PUBGM/terenkripsi.
