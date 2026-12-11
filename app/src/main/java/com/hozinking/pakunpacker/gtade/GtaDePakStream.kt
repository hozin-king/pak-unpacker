package com.hozinking.pakunpacker.gtade

import android.app.ActivityManager
import android.content.Context
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.os.StatFs
import com.hozinking.pakunpacker.NativeLib
import org.json.JSONObject
import java.io.File

/**
 * Transport file-descriptor untuk modul GTA DE — BUKAN logika.
 *
 * File ini hanya: buka fd dari SAF, tutup fd, baca info storage/RAM.
 * Semua KEPUTUSAN ada di C++:
 * - Validasi struktur .pak, SHA-1, copy + verifikasi: gtade_pak.cpp
 *   (dipanggil lewat NativeLib.gtaDeValidatePakFd / gtaDeCopyFd /
 *   gtaDeSha1Fd).
 * - Nama file aman / toggle enable-disable: gtade_pak.cpp.
 *
 * Kontrak fd: fungsi open* mengembalikan fd mentah (detachFd —
 * kepemilikan pindah ke pemanggil). Native TIDAK PERNAH menutup fd
 * yang diterimanya; pemanggil WAJIB memanggil closeFd() di finally.
 */
object GtaDePakStream {

    const val BUFFER_SIZE: Int = 64 * 1024

    /** Buka fd baca dari Uri SAF. Pemanggil wajib closeFd(). */
    fun openReadFd(context: Context, uri: Uri): Int {
        val pfd = context.contentResolver.openFileDescriptor(uri, "r")
            ?: error("Tidak bisa membuka file yang dipilih")
        return pfd.detachFd()
    }

    /** Buka fd tulis ke Uri SAF (mode "w"). Pemanggil wajib closeFd(). */
    fun openWriteFd(context: Context, uri: Uri): Int {
        val pfd = context.contentResolver.openFileDescriptor(uri, "w")
            ?: error("Tidak bisa membuka file tujuan")
        return pfd.detachFd()
    }

    /** Buka fd baca-tulis ke File lokal (truncate dulu). Pemanggil wajib closeFd(). */
    fun openReadWriteFd(file: File): Int {
        val pfd = ParcelFileDescriptor.open(
            file,
            ParcelFileDescriptor.MODE_READ_WRITE or
                ParcelFileDescriptor.MODE_CREATE or
                ParcelFileDescriptor.MODE_TRUNCATE,
        )
        return pfd.detachFd()
    }

    /** Tutup fd mentah. Aman dipanggil berkali-kali. */
    fun closeFd(fd: Int) {
        if (fd < 0) return
        try {
            // Os.close() butuh FileDescriptor, bukan Int mentah — bungkus
            // fd mentah dulu (adoptFd mengambil alih kepemilikan), lalu close().
            ParcelFileDescriptor.adoptFd(fd).close()
        } catch (_: Throwable) {
        }
    }

    /** Ukuran file dari Uri SAF (-1 bila tidak diketahui). */
    fun sizeOfUri(context: Context, uri: Uri): Long {
        context.contentResolver.query(uri, null, null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                val idx = c.getColumnIndex(android.provider.OpenableColumns.SIZE)
                if (idx >= 0) return c.getLong(idx)
            }
        }
        return -1L
    }

    /** SHA-1 streaming via NATIVE (fd -> gtade_pak.cpp::Sha1Fd). */
    fun sha1OfUri(context: Context, uri: Uri, size: Long): String {
        val fd = openReadFd(context, uri)
        try {
            val json = JSONObject(NativeLib.engineSha1Fd(fd, size))
            if (!json.optBoolean("ok")) error(json.optString("error", "Gagal hitung SHA-1."))
            return json.getString("sha1")
        } finally {
            closeFd(fd)
        }
    }

    /** Free space (byte) di partisi tempat [dir] berada. Info saja. */
    fun freeSpaceBytes(dir: File): Long {
        return try {
            StatFs(dir.absolutePath).availableBytes
        } catch (_: Throwable) {
            -1L
        }
    }

    /** Info RAM: (availMem byte, lowMemory flag). Info saja. */
    fun memoryInfo(context: Context): Pair<Long, Boolean> {
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
            ?: return -1L to false
        val info = ActivityManager.MemoryInfo()
        am.getMemoryInfo(info)
        return info.availMem to info.lowMemory
    }

    /**
     * Copy Uri -> File lokal via NATIVE (fd -> fd, gtade_pak.cpp::CopyFd:
     * streaming 64 KB + verifikasi SHA-1 kedua sisi di C++).
     * Pre-check free space di sini hanya transport precondition
     * (StatFs adalah API Java); keputusan copy + verifikasi di native.
     */
    fun copyUriToFileViaNative(
        context: Context,
        uri: Uri,
        dest: File,
        totalBytes: Long,
    ): String {
        if (totalBytes > 0) {
            val free = freeSpaceBytes(dest.parentFile ?: context.cacheDir)
            if (free >= 0 && totalBytes > free) {
                error(
                    "Storage tidak cukup: butuh ${GtaDePakValidator.formatSize(totalBytes)}, " +
                        "sisa ${GtaDePakValidator.formatSize(free)}. " +
                        "Kosongkan dulu, jangan dipaksa.",
                )
            }
        }
        val (_, lowMemory) = memoryInfo(context)
        if (lowMemory) {
            error("RAM HP sedang rendah. Tutup aplikasi lain dulu, baru coba lagi.")
        }
        val srcFd = openReadFd(context, uri)
        val dstFd = openReadWriteFd(dest)
        try {
            val json = JSONObject(NativeLib.engineCopyFd(srcFd, dstFd, totalBytes))
            if (!json.optBoolean("ok")) {
                dest.delete()
                error(json.optString("error", "Copy gagal."))
            }
            return json.getString("sha1")
        } catch (t: Throwable) {
            dest.delete()
            throw t
        } finally {
            closeFd(srcFd)
            closeFd(dstFd)
        }
    }
}
