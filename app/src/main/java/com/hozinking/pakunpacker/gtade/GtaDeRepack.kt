package com.hozinking.pakunpacker.gtade

import android.content.Context
import android.net.Uri
import com.hozinking.pakunpacker.NativeLib
import com.hozinking.pakunpacker.PakEntry
import org.json.JSONObject
import java.io.File

/**
 * Repack / edit-save .pak GTA DE — JEMBATAN TIPIS ke C++ saja.
 *
 * Semua logika ada di `gtade_repack.cpp` (format Epic/UE4.26):
 * parse index, ganti/tambah/hapus satu file, tulis .pak baru
 * (streaming), hitung ulang SHA-1 index + footer, lalu verifikasi
 * dengan baca ulang .pak hasil. File ini hanya:
 * - membuka/menutup fd SAF (lewat GtaDePakStream),
 * - memanggil fungsi native lewat NativeLib,
 * - mem-parse JSON hasil native.
 *
 * TIDAK ADA logika repack di Kotlin. Guard fail-fast (Android 15+ /
 * ARMv8+ / anti-emulator) jalan di C++ di setiap pemanggilan native
 * — gagal = crash total (abort), tidak bisa ditangkap Java.
 *
 * Catatan: JNI `repackAll` lama (PUBGM, footer 0x506E0406 + SM4)
 * sengaja TIDAK dipakai di sini — formatnya salah untuk GTA DE.
 */
object GtaDeRepack {

    data class RepackResult(
        val ok: Boolean,
        val message: String,
        val newSize: Long = -1,
        val entries: Int = -1,
        val method: String = "",
        val warnings: List<String> = emptyList(),
    )

    private fun parseResult(json: String): RepackResult {
        val o = JSONObject(json)
        if (!o.optBoolean("ok")) {
            return RepackResult(false, o.optString("error", "Repack gagal."))
        }
        val warnings = ArrayList<String>()
        val arr = o.optJSONArray("warnings")
        if (arr != null) {
            for (i in 0 until arr.length()) warnings += arr.optString(i)
        }
        val changed = o.optString("replaced", o.optString("added", o.optString("removed", "")))
        val msg = buildString {
            append("Repack berhasil")
            if (changed.isNotEmpty()) append(": $changed")
            append(". Ukuran baru: ${GtaDePakValidator.formatSize(o.optLong("newSize", -1))}. ")
            append("${o.optInt("entries", -1)} entri, versi pak ${o.optInt("pakVersion", -1)}. ")
            append("Terverifikasi: .pak hasil dibaca ulang dan SHA-1 index cocok.")
            if (warnings.isNotEmpty()) append(" Peringatan: ${warnings.joinToString(" ")}")
        }
        return RepackResult(
            ok = true,
            message = msg,
            newSize = o.optLong("newSize", -1),
            entries = o.optInt("entries", -1),
            method = o.optString("method", ""),
            warnings = warnings,
        )
    }

    /**
     * Daftar isi .pak Epic (parser C++ sendiri — lister prpak lama
     * tidak bisa membaca pak Epic). Dipakai tab Edit.
     * @param cachedFile file cache yang sudah disiapkan validator
     *   (boleh null — bila null, file disalin chunked via native).
     * @param aesKeyHex kunci AES-256 hex untuk index terenkripsi, atau null.
     */
    fun listEpic(
        context: Context,
        uri: Uri,
        fileSize: Long,
        fileName: String,
        cachedFile: File?,
        aesKeyHex: String? = null,
    ): List<PakEntry> {
        NativeLib.engineGuardEnforceForOp(NativeLib.OP_OPEN)
        val existing = cachedFile?.takeIf { it.exists() }
        val owned = existing == null
        val cached = existing ?: run {
            val dest = File(context.cacheDir, "gta_de_repack_list.pak")
            GtaDePakStream.copyUriToFileViaNative(context, uri, dest, fileSize)
            dest
        }
        try {
            // Daftar isi via SINGLE ENGINE (parser Epic tunggal).
            return SingleEngine.listFile(cached, aesKeyHex)
        } finally {
            if (owned) cached.delete()
        }
    }

    /**
     * Jalankan satu operasi repack (ganti / tambah / hapus) dan tulis
     * .pak baru ke [outUri] (SAF, dibuat via CreateDocument).
     * @param op "replace" | "add" | "remove"
     * @param replUri file pengganti (wajib untuk replace/add, null untuk remove)
     * @param replSize ukuran file pengganti (-1 bila tidak ada)
     * @param aesKeyHex kunci AES-256 hex untuk index terenkripsi, atau null.
     * @throws IllegalStateException dengan pesan Bahasa Indonesia bila gagal.
     *   Bila gagal, file output setengah jadi DIHAPUS supaya tidak ada
     *   .pak rusak — dan penghapusan itu DISEBUTKAN di pesan error,
     *   bukan diam-diam.
     */
    fun run(
        context: Context,
        srcUri: Uri,
        srcSize: Long,
        srcName: String,
        op: String,
        entryPath: String,
        replUri: Uri?,
        replSize: Long,
        outUri: Uri,
        aesKeyHex: String? = null,
    ): RepackResult {
        NativeLib.engineGuardEnforceForOp(NativeLib.OP_SAVE)
        require(op == "replace" || op == "add" || op == "remove") { "Operasi repack tidak dikenal: $op" }
        if ((op == "replace" || op == "add") && replUri == null) {
            error("Pilih dulu file pengganti.")
        }
        val srcFd = GtaDePakStream.openReadFd(context, srcUri)
        var replFd = -1
        var outFd = -1
        try {
            if (replUri != null) replFd = GtaDePakStream.openReadFd(context, replUri)
            outFd = GtaDePakStream.openWriteFd(context, outUri)
            val json = when (op) {
                "replace" -> SingleEngine.repackReplace(srcFd, srcSize, srcName, entryPath, replFd, replSize, outFd, aesKeyHex)
                "add" -> SingleEngine.repackAdd(srcFd, srcSize, srcName, entryPath, replFd, replSize, outFd, aesKeyHex)
                else -> SingleEngine.repackRemove(srcFd, srcSize, srcName, entryPath, outFd, aesKeyHex)
            }
            val result = parseResult(json)
            if (!result.ok) {
                // Hapus output setengah jadi supaya tidak ada .pak rusak.
                // Penghapusan ini disebutkan di pesan error di bawah.
                runCatching {
                    context.contentResolver.delete(outUri, null, null)
                }
                error(result.message + " File output setengah jadi sudah dihapus.")
            }
            return result
        } finally {
            GtaDePakStream.closeFd(srcFd)
            GtaDePakStream.closeFd(replFd)
            GtaDePakStream.closeFd(outFd)
        }
    }
}
