package com.hozinking.pakunpacker.gtade

import android.content.Context
import android.net.Uri
import android.os.ParcelFileDescriptor
import com.hozinking.pakunpacker.NativeLib
import com.hozinking.pakunpacker.PakEntry
import org.json.JSONObject
import java.io.File

/**
 * Single Engine (v1.3.0) — SATU-SATUNYA jalur .pak yang dipakai UI.
 *
 * File ini hanya jembatan tipis ke `NativeLib.engine*` (JNI
 * single_engine_jni.cpp -> single_engine.cpp -> SATU parser Epic
 * di gtade_repack.cpp + SATU guard di gtade_guard.cpp).
 * TIDAK ADA logika .pak di Kotlin.
 *
 * Jalur lama (NativeLib.listEntries/extractAll/gtaDe*,
 * UePak.kt/PubgPak.kt di MainActivity) TETAP ADA di repo sebagai
 * BACKUP dan tidak dihapus — hanya tidak dipakai di sini. Kalau
 * Single Engine menolak sebuah .pak, pemanggil BOLEH jatuh kembali
 * ke jalur backup lama (lihat GtaDePakIndex / MainActivity).
 */
object SingleEngine {

    data class ExtractResult(
        val ok: Boolean,
        val extractRoot: String,
        val written: Int,
        val failed: List<String>,
    )

    fun guard(op: Int) = NativeLib.engineGuardEnforceForOp(op)

    fun version(): String = try {
        NativeLib.engineSingleVersion()
    } catch (t: Throwable) {
        "SingleEngine (tidak bisa dimuat: ${t.message})"
    }

    /** Validasi .pak — JSON mentah Single Engine (status VALID/INVALID). */
    fun validatePakFd(fd: Int, size: Long, fileName: String): JSONObject {
        guard(NativeLib.OP_OPEN)
        return JSONObject(NativeLib.engineValidatePakFd(fd, size, fileName))
    }

    /** Daftar isi .pak Epic (metadata saja, paging di UI). */
    fun listPak(fd: Int, size: Long, fileName: String): List<PakEntry> {
        guard(NativeLib.OP_OPEN)
        val json = JSONObject(NativeLib.engineListPakFd(fd, size, fileName))
        if (!json.optBoolean("ok")) {
            error(json.optString("error", "List isi .pak gagal."))
        }
        val arr = json.optJSONArray("entries") ?: return emptyList()
        val out = ArrayList<PakEntry>(arr.length())
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            out += PakEntry(
                name = o.optString("path"),
                size = o.optLong("size"),
                compressedSize = o.optLong("compressedSize"),
                hash = o.optString("hash"),
                compression = o.optInt("methodIndex"),
                encrypted = o.optInt("encrypted"),
                flag = o.optInt("flags"),
                keyId = -1,
                offset = o.optLong("offset", -1),
                compressionLabelOverride = o.optString("methodName").ifEmpty { null },
            )
        }
        return out
    }

    /** Daftar isi dari file lokal (buka fd baca, tutup lagi). */
    fun listFile(file: File): List<PakEntry> {
        val pfd = ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
        val fd = pfd.detachFd()
        try {
            return listPak(fd, file.length(), file.name)
        } finally {
            GtaDePakStream.closeFd(fd)
        }
    }

    /**
     * Extract semua isi .pak Epic ke folder lokal [outDir] (streaming
     * 64 KB di C++, SHA-1 per entri diverifikasi di C++).
     * @return ExtractResult — `failed` berisi entri yang dilewati
     *   (mis. metode kompresi tidak didukung), bukan crash.
     */
    fun extractPakFd(fd: Int, size: Long, fileName: String, outDir: File): ExtractResult {
        guard(NativeLib.OP_SAVE)
        val json = JSONObject(NativeLib.engineExtractPakFd(fd, size, fileName, outDir.absolutePath))
        if (!json.optBoolean("ok")) {
            error(json.optString("error", "Extract .pak gagal."))
        }
        val failed = ArrayList<String>()
        json.optJSONArray("failed")?.let { arr ->
            for (i in 0 until arr.length()) failed += arr.optString(i)
        }
        return ExtractResult(
            ok = true,
            extractRoot = json.optString("extractRoot", outDir.absolutePath),
            written = json.optInt("written", 0),
            failed = failed,
        )
    }

    /** Extract dari Uri SAF (buka fd baca, tutup lagi). */
    fun extractUri(context: Context, uri: Uri, size: Long, fileName: String, outDir: File): ExtractResult {
        val fd = GtaDePakStream.openReadFd(context, uri)
        try {
            return extractPakFd(fd, size, fileName, outDir)
        } finally {
            GtaDePakStream.closeFd(fd)
        }
    }

    fun repackReplace(srcFd: Int, srcSize: Long, srcName: String, entryPath: String, replFd: Int, replSize: Long, outFd: Int): String {
        guard(NativeLib.OP_SAVE)
        return NativeLib.engineRepackReplace(srcFd, srcSize, srcName, entryPath, replFd, replSize, outFd)
    }

    fun repackAdd(srcFd: Int, srcSize: Long, srcName: String, entryPath: String, replFd: Int, replSize: Long, outFd: Int): String {
        guard(NativeLib.OP_SAVE)
        return NativeLib.engineRepackAdd(srcFd, srcSize, srcName, entryPath, replFd, replSize, outFd)
    }

    fun repackRemove(srcFd: Int, srcSize: Long, srcName: String, entryPath: String, outFd: Int): String {
        guard(NativeLib.OP_SAVE)
        return NativeLib.engineRepackRemove(srcFd, srcSize, srcName, entryPath, outFd)
    }

    fun gameProfile(id: Int): JSONObject {
        guard(NativeLib.OP_LIST)
        return JSONObject(NativeLib.engineGameProfile(id))
    }

    fun checkTargetPackage(packageName: String): JSONObject {
        guard(NativeLib.OP_INSTALL)
        return JSONObject(NativeLib.engineCheckTargetPackage(packageName))
    }

    fun safeTargetName(raw: String): String {
        guard(NativeLib.OP_INSTALL)
        val json = JSONObject(NativeLib.engineSafeTargetName(raw))
        if (!json.optBoolean("ok")) error(json.optString("error", "Nama file tidak aman."))
        return json.optString("name")
    }

    fun toggleName(name: String, enable: Boolean): String {
        guard(NativeLib.OP_EDIT)
        val json = JSONObject(NativeLib.engineToggleName(name, enable))
        if (!json.optBoolean("ok")) error(json.optString("error", "Nama mod tidak sesuai."))
        return json.optString("name")
    }

    fun sha1Fd(fd: Int, size: Long): String {
        guard(NativeLib.OP_OPEN)
        val json = JSONObject(NativeLib.engineSha1Fd(fd, size))
        if (!json.optBoolean("ok")) error(json.optString("error", "Gagal hitung SHA-1."))
        return json.optString("sha1")
    }

    fun copyFd(srcFd: Int, dstFd: Int, size: Long): JSONObject {
        guard(NativeLib.OP_SAVE)
        return JSONObject(NativeLib.engineCopyFd(srcFd, dstFd, size))
    }
}
