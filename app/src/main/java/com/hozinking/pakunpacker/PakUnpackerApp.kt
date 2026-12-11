package com.hozinking.pakunpacker

import android.app.Application
import android.util.Log

/**
 * Application.
 *
 * PROTEKSI RUNTIME DINONAKTIFKAN TOTAL (v1.3.1, atas instruksi user):
 * tidak ada lagi throw / abort di startup. Kalau lib native gagal
 * di-load atau verifikasi native lib dir gagal, hanya di-log sebagai
 * warning — aplikasi tetap membuka UI dan menampilkan error, bukan
 * mati sebelum Activity. 64-bit only tetap dijamin di build
 * (abiFilters arm64-v8a, minSdk 35).
 */
class PakUnpackerApp : Application() {
    override fun onCreate() {
        super.onCreate()
        // Dulu: throw kalau lib gagal di-load. Sekarang: log warning saja.
        if (!NativeLib.isLoaded) {
            Log.w(
                "PakUnpacker",
                "Native library gagal di-load: ${NativeLib.loadError?.message}. " +
                    "Aplikasi tetap dibuka, fitur native tidak tersedia.",
            )
        }
        // Dulu: engineGuardEnforce() (abort di C++) + throw kalau
        // engineVerifySoDir gagal. Sekarang: guard tidak dipanggil,
        // hasil verifikasi hanya di-log sebagai warning.
        val code = NativeLib.engineVerifySoDir(applicationInfo.nativeLibraryDir)
        if (code != 0) {
            Log.w("PakUnpacker", "Verifikasi native lib dir gagal (code=$code), lanjut tanpa proteksi.")
        }
    }
}
