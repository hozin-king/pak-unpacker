package com.hozinking.pakunpacker

/**
 * Jembatan ke engine native (C++) di libpakunpacker.so.
 *
 * listEntries / extractAll mengembalikan JSON string:
 *   sukses list:   {"ok":true,"version":14,"mountPoint":"ShadowTrackerExtra/",
 *                   "numEntries":457,"fileSize":4034313,"gameId":"PUBGM_GLOBAL",
 *                   "entries":[{"name":"...","size":123,"compressedSize":45,
 *                   "hash":"<40 hex sha1>","compression":6,"encrypted":1,
 *                   "flag":20,"keyId":3}, ...]}
 *   sukses extract: {"ok":true,"extractRoot":"/cache/extract/Output/Unpack/<nama>_<uid>/"}
 *   gagal:          {"ok":false,"code":-3,"error":"...","detail":"..."}
 *
 * onNativeLog dipanggil dari native (log engine) di thread native —
 * MainActivity memasang logListener dan melempar ke main thread sendiri.
 */
object NativeLib {
    init {
        System.loadLibrary("pakunpacker")
    }

    @JvmStatic external fun listEntries(pakPath: String): String

    @JvmStatic external fun extractAll(pakPath: String, outDir: String): String

    /** Hasil verifikasi SHA-1 (stored bytes) dari extractAll terakhir. */
    @JvmStatic external fun verifyResults(): String

    @JvmStatic external fun engineVersion(): String

    /** Dipanggil dari native. Jangan panggil dari Kotlin. */
    @JvmStatic
    fun onNativeLog(type: Int, msg: String) {
        logListener?.invoke(type, msg)
    }

    var logListener: ((type: Int, msg: String) -> Unit)? = null
}
