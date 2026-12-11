package com.hozinking.pakunpacker.gtade

import android.content.Context
import android.net.Uri
import android.os.ParcelFileDescriptor
import com.hozinking.pakunpacker.NativeLib
import com.hozinking.pakunpacker.PakEntry
import org.json.JSONObject
import java.io.File

/**
 * Single Engine (v1.4.0) — SATU-SATUNYA jalur .pak yang dipakai UI.
 *
 * File ini hanya jembatan tipis ke `NativeLib.engine*` (JNI
 * single_engine_jni.cpp -> single_engine.cpp -> SATU parser Epic
 * di gtade_repack.cpp + SATU guard di gtade_guard.cpp).
 * TIDAK ADA logika .pak di Kotlin.
 *
 * Jalur lama (NativeLib.listEntries/extractAll/gtaDe*,
 * UePak.kt/PubgPak.kt di MainActivity) TETAP ADA di repo sebagai
 * BACKUP dan tidak dihapus — hanya dipakai untuk pak keluarga PUBGM
 * yang BUKAN Epic (lihat ListResult.NotEpic). Pak Epic yang GAGAL
 * dibuka Single Engine TIDAK BOLEH jatuh diam-diam ke jalur lama:
 * kegagalannya ditampilkan ke user apa adanya (ListResult.Failed).
 *
 * aesKeyHex: kunci AES-256 hex (64 karakter) untuk index .pak
 * terenkripsi, atau null bila tidak ada. Kunci yang terbukti benar
 * (SHA-1 index cocok) disimpan otomatis ke KeyStoreDb dan dipakai
 * lagi otomatis saat pak yang sama dibuka.
 */
object SingleEngine {

    data class ExtractResult(
        val ok: Boolean,
        val extractRoot: String,
        val written: Int,
        val failed: List<String>,
    )

    /** Hasil list isi .pak — membedakan "bukan Epic" dari "Epic tapi gagal". */
    sealed class ListResult {
        data class Success(val entries: List<PakEntry>) : ListResult()
        /** Bukan .pak Epic (mis. keluarga PUBGM): pemanggil BOLEH pakai jalur lama. */
        data object NotEpic : ListResult()
        /** .pak Epic tapi gagal dibaca — JANGAN fallback, tampilkan pesannya. */
        data class Failed(val message: String) : ListResult()
    }

    /** Pesan C++ saat footer/magic Epic tidak ditemukan = bukan pak Epic. */
    private fun isNotEpicMessage(message: String): Boolean =
        message.contains("magic/footer tidak ditemukan")

    fun guard(op: Int) = NativeLib.engineGuardEnforceForOp(op)

    fun version(): String = try {
        NativeLib.engineSingleVersion()
    } catch (t: Throwable) {
        "SingleEngine (tidak bisa dimuat: ${t.message})"
    }

    /** Validasi .pak — JSON mentah Single Engine (status VALID/INVALID/NEEDS_KEY). */
    fun validatePakFd(fd: Int, size: Long, fileName: String, aesKeyHex: String? = null): JSONObject {
        guard(NativeLib.OP_OPEN)
        return JSONObject(NativeLib.engineValidatePakFd(fd, size, fileName, aesKeyHex))
    }

    /** Daftar isi .pak Epic (metadata saja, paging di UI). */
    fun listPak(fd: Int, size: Long, fileName: String, aesKeyHex: String? = null): List<PakEntry> {
        guard(NativeLib.OP_OPEN)
        val json = JSONObject(NativeLib.engineListPakFd(fd, size, fileName, aesKeyHex))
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

    /** Daftar isi dengan klasifikasi gagal (dipakai routing utama). */
    fun listPakResult(fd: Int, size: Long, fileName: String, aesKeyHex: String? = null): ListResult {
        return try {
            val entries = listPak(fd, size, fileName, aesKeyHex)
            if (entries.isEmpty()) {
                ListResult.Failed("Struktur pak terbaca, tapi index-nya kosong (0 entri).")
            } else {
                ListResult.Success(entries)
            }
        } catch (t: Throwable) {
            val msg = t.message.orEmpty()
            if (isNotEpicMessage(msg)) ListResult.NotEpic else ListResult.Failed(msg.ifEmpty { "List isi .pak gagal." })
        }
    }

    /** Daftar isi dari file lokal (buka fd baca, tutup lagi). */
    fun listFile(file: File, aesKeyHex: String? = null): List<PakEntry> {
        val pfd = ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
        val fd = pfd.detachFd()
        try {
            return listPak(fd, file.length(), file.name, aesKeyHex)
        } finally {
            GtaDePakStream.closeFd(fd)
        }
    }

    /** Daftar isi dari file lokal, dengan klasifikasi gagal. */
    fun listFileResult(file: File, aesKeyHex: String? = null): ListResult {
        val pfd = ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
        val fd = pfd.detachFd()
        try {
            return listPakResult(fd, file.length(), file.name, aesKeyHex)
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
    fun extractPakFd(fd: Int, size: Long, fileName: String, outDir: File, aesKeyHex: String? = null): ExtractResult {
        guard(NativeLib.OP_SAVE)
        val json = JSONObject(NativeLib.engineExtractPakFd(fd, size, fileName, outDir.absolutePath, aesKeyHex))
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
    fun extractUri(context: Context, uri: Uri, size: Long, fileName: String, outDir: File, aesKeyHex: String? = null): ExtractResult {
        val fd = GtaDePakStream.openReadFd(context, uri)
        try {
            return extractPakFd(fd, size, fileName, outDir, aesKeyHex)
        } finally {
            GtaDePakStream.closeFd(fd)
        }
    }

    fun repackReplace(srcFd: Int, srcSize: Long, srcName: String, entryPath: String, replFd: Int, replSize: Long, outFd: Int, aesKeyHex: String? = null): String {
        guard(NativeLib.OP_SAVE)
        return NativeLib.engineRepackReplace(srcFd, srcSize, srcName, entryPath, replFd, replSize, outFd, aesKeyHex)
    }

    fun repackAdd(srcFd: Int, srcSize: Long, srcName: String, entryPath: String, replFd: Int, replSize: Long, outFd: Int, aesKeyHex: String? = null): String {
        guard(NativeLib.OP_SAVE)
        return NativeLib.engineRepackAdd(srcFd, srcSize, srcName, entryPath, replFd, replSize, outFd, aesKeyHex)
    }

    fun repackRemove(srcFd: Int, srcSize: Long, srcName: String, entryPath: String, outFd: Int, aesKeyHex: String? = null): String {
        guard(NativeLib.OP_SAVE)
        return NativeLib.engineRepackRemove(srcFd, srcSize, srcName, entryPath, outFd, aesKeyHex)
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
