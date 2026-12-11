package com.hozinking.pakunpacker

import android.app.Application

/**
 * Application — fail-fast gate PALING AWAL.
 *
 * onCreate() adalah titik pertama kode aplikasi berjalan, sebelum
 * activity apa pun dimuat. Di sini:
 * 1. Kalau lib native gagal di-load -> throw (fail-closed: aplikasi
 *    tidak boleh jalan tanpa lib yang berisi semua logika + check).
 * 2. Panggil gtaDeGuardEnforce() (C++): Android 15+ (API 35),
 *    64-bit only minimal ARMv8, dan BUKAN emulator. Gagal = log
 *    kategori umum + abort() di C++ (crash total, tidak bisa
 *    ditangkap Java). Pesan log: "Unsupported Android version" /
 *    "32-bit library detected" / "Emulator blocked" /
 *    "Integrity check failed".
 * 3. Verifikasi native lib dir (hanya .so arm64, ada
 *    libpakunpacker.so) — gagal = throw.
 *
 * Check yang sama diulang di MainActivity.onCreate,
 * GtaDeModActivity.onCreate, dan sebelum setiap operasi
 * buka/edit/save/install/list (lihat DESIGN-GTA-DE.md).
 * Jangan tambah jalan pintas / debug flag di sini.
 */
class PakUnpackerApp : Application() {
    override fun onCreate() {
        if (!NativeLib.isLoaded) {
            throw RuntimeException(
                "Native library unavailable: libpakunpacker.so gagal di-load " +
                    "(${NativeLib.loadError?.message}). Aplikasi tidak bisa jalan.",
            )
        }
        // Fail-fast di C++ (abort bila gagal — tidak kembali).
        NativeLib.engineGuardEnforce()
        // Integritas dasar native lib dir.
        val code = NativeLib.engineVerifySoDir(applicationInfo.nativeLibraryDir)
        if (code != 0) {
            throw RuntimeException("Integrity check failed")
        }
        super.onCreate()
    }
}
