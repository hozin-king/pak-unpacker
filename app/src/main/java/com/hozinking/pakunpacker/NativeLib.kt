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
    /** Error saat load library, kalau ada — supaya gagal load tidak jadi crash diam-diam. */
    var loadError: Throwable? = null
        private set

    /** true kalau lib native berhasil di-load. */
    val isLoaded: Boolean get() = loadError == null

    init {
        try {
            System.loadLibrary("pakunpacker")
        } catch (t: Throwable) {
            // UnsatisfiedLinkError itu Error, bukan Exception — harus ditangkap di sini
            // supaya MainActivity tetap tampil dan bisa menjelaskan penyebabnya.
            loadError = t
        }
    }

    @JvmStatic external fun listEntries(pakPath: String): String

    @JvmStatic external fun extractAll(pakPath: String, outDir: String): String

    /** Hasil verifikasi SHA-1 (stored bytes) dari extractAll terakhir. */
    @JvmStatic external fun verifyResults(): String

    @JvmStatic external fun engineVersion(): String

    // === SINGLE ENGINE v1.3.0 (single_engine_jni.cpp) ===
    // SATU-SATUNYA jalur .pak yang dipakai UI. Semua fungsi di bawah
    // memakai SATU parser Epic/UE4.26 + SATU guard (Android 15+ /
    // ARMv8+ / anti-emulator) di C++. Fungsi-fungsi lama di atas
    // (listEntries/extractAll/gtaDe*) TETAP ADA sebagai BACKUP dan
    // tidak dihapus — hanya tidak dipakai jalur Single Engine.
    @JvmStatic external fun engineSingleVersion(): String
    @JvmStatic external fun engineGuardEnforce()
    @JvmStatic external fun engineGuardEnforceForOp(op: Int)
    @JvmStatic external fun engineGuardCheck(): Int
    @JvmStatic external fun engineVerifySoDir(nativeLibDir: String): Int
    @JvmStatic external fun engineGameProfile(id: Int): String
    @JvmStatic external fun engineCheckTargetPackage(packageName: String): String
    @JvmStatic external fun engineValidatePakFd(fd: Int, size: Long, fileName: String, keyHex: String?): String
    @JvmStatic external fun engineListPakFd(fd: Int, size: Long, fileName: String, keyHex: String?): String
    @JvmStatic external fun engineExtractPakFd(fd: Int, size: Long, fileName: String, outDir: String, keyHex: String?): String
    @JvmStatic external fun engineSha1Fd(fd: Int, size: Long): String
    @JvmStatic external fun engineCopyFd(srcFd: Int, dstFd: Int, size: Long): String
    @JvmStatic external fun engineSafeTargetName(raw: String): String
    @JvmStatic external fun engineToggleName(name: String, enable: Boolean): String
    @JvmStatic external fun engineRepackReplace(srcFd: Int, srcSize: Long, srcName: String, entryPath: String, replFd: Int, replSize: Long, outFd: Int, keyHex: String?): String
    @JvmStatic external fun engineRepackAdd(srcFd: Int, srcSize: Long, srcName: String, entryPath: String, replFd: Int, replSize: Long, outFd: Int, keyHex: String?): String
    @JvmStatic external fun engineRepackRemove(srcFd: Int, srcSize: Long, srcName: String, entryPath: String, outFd: Int, keyHex: String?): String

    // === GTA DE (gtade_jni.cpp) — JEMBATAN TIPIS SAJA ===
    // Semua logika ada di C++ (gtade_guard / gtade_games / gtade_pak).
    // Fungsi-fungsi ini hanya meneruskan parameter dan hasil JSON.
    // Setiap fungsi (kecuali gtaDeGuardCheck) menjalankan
    // GuardEnforce() di C++ dulu: Android 15+, ARMv8+ 64-bit only,
    // anti-emulator — gagal = crash total (abort), tidak bisa
    // ditangkap dari Java.
    @JvmStatic external fun gtaDeGuardEnforce()
    @JvmStatic external fun gtaDeGuardEnforceForOp(op: Int)
    @JvmStatic external fun gtaDeGuardCheck(): Int
    @JvmStatic external fun gtaDeVerifySoDir(nativeLibDir: String): Int
    @JvmStatic external fun gtaDeGameProfile(id: Int): String
    @JvmStatic external fun gtaDeCheckTargetPackage(packageName: String): String
    @JvmStatic external fun gtaDeValidatePakFd(fd: Int, size: Long, fileName: String): String
    @JvmStatic external fun gtaDeSha1Fd(fd: Int, size: Long): String
    @JvmStatic external fun gtaDeCopyFd(srcFd: Int, dstFd: Int, size: Long): String
    @JvmStatic external fun gtaDeSafeTargetName(raw: String): String
    @JvmStatic external fun gtaDeToggleName(name: String, enable: Boolean): String

    // === REPACK / EDIT-SAVE .pak GTA DE (gtade_repack.cpp) ===
    // Format Epic/UE4.26 (bukan PUBGM). JNI `repackAll` lama di
    // pak_jni.cpp sengaja TIDAK di-wire ke sini — itu menulis footer
    // PUBGM + SM4 dan SALAH untuk GTA DE.
    // gtaDeRepackList: daftar isi .pak Epic (parser C++ sendiri).
    // gtaDeRepackReplace/Add/Remove: tulis .pak baru ke outFd + verifikasi.
    // Semua memanggil GuardEnforce() di C++ dulu (gagal = abort).
    @JvmStatic external fun gtaDeRepackList(fd: Int, size: Long, fileName: String): String
    @JvmStatic external fun gtaDeRepackReplace(srcFd: Int, srcSize: Long, srcName: String, entryPath: String, replFd: Int, replSize: Long, outFd: Int): String
    @JvmStatic external fun gtaDeRepackAdd(srcFd: Int, srcSize: Long, srcName: String, entryPath: String, replFd: Int, replSize: Long, outFd: Int): String
    @JvmStatic external fun gtaDeRepackRemove(srcFd: Int, srcSize: Long, srcName: String, entryPath: String, outFd: Int): String

    // Kode operasi guard — HARUS sama dengan GuardOp di gtade_guard.h.
    // const di badan object (bukan companion object: companion tidak
    // boleh ada di dalam object — "Modifier 'companion' is not
    // applicable inside 'standalone object'"). Pemakaian tetap
    // NativeLib.OP_OPEN dst, nilai tidak berubah.
    const val OP_STARTUP = 0
    const val OP_OPEN = 1
    const val OP_EDIT = 2
    const val OP_SAVE = 3
    const val OP_INSTALL = 4
    const val OP_LIST = 5

    /** Dipanggil dari native. Jangan panggil dari Kotlin. */
    @JvmStatic
    fun onNativeLog(type: Int, msg: String) {
        logListener?.invoke(type, msg)
    }

    var logListener: ((type: Int, msg: String) -> Unit)? = null
}
