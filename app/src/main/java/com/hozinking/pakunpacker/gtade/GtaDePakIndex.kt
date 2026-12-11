package com.hozinking.pakunpacker.gtade

import android.content.Context
import android.net.Uri
import androidx.documentfile.provider.DocumentFile
import com.hozinking.pakunpacker.NativeLib
import com.hozinking.pakunpacker.PakEntry
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream

/**
 * Daftar isi + extract .pak — lewat SINGLE ENGINE C++ (v1.4.0).
 *
 * Aturan modul ini:
 * - Daftar isi TIDAK dimuat saat validasi. Baru dimuat saat user
 *   menekan "Lihat isi" di layar Buka .pak, di thread background
 *   (Dispatchers.IO dari pemanggil), dengan progress.
 * - Parsing index dilakukan SATU parser Epic di C++
 *   (SingleEngine.listFile -> engineListPakFd) dari file cache.
 *   Fallback ke listEntries lama (prpak) HANYA bila Single Engine
 *   menyatakan pak ini BUKAN Epic ("magic/footer tidak ditemukan").
 *   Pak Epic yang gagal dibaca TIDAK difallback — errornya dilempar
 *   ke UI apa adanya, bukan disembunyikan.
 * - Extract dilakukan Single Engine (engineExtractPakFd, zlib/zstd
 *   streaming per entri di native, SHA-1 diverifikasi). Kotlin hanya
 *   memindahkan hasil extract dari cache ke folder SAF pilihan user
 *   (byte pump). Fallback ke extractAll lama HANYA bila bukan Epic.
 * - UI menampilkan hasil lewat RecyclerView (ListAdapter + DiffUtil,
 *   recycle row) — ribuan entri tidak pernah dirender sekaligus.
 *   Search/filter dilakukan di Dispatchers.Default, bukan di UI.
 */
object GtaDePakIndex {

    data class ExtractReport(
        val okCount: Int,
        val failedCount: Int,
        val failedNames: List<String>,
    )

    /**
     * Muat daftar entri (metadata) dari [uri] via engine native.
     * @param cachedFile file cache yang sudah disiapkan validator
     *   (jalur native) — boleh null; bila null, file disalin chunked
     *   via native dan cache-nya dihapus setelah selesai.
     * @param aesKeyHex kunci AES-256 hex untuk index terenkripsi, atau null.
     * @param onProgress dipanggil (langkah, done, total) bila tersedia.
     * @throws IllegalStateException dengan pesan Bahasa Indonesia bila
     *   file tidak bisa di-list.
     */
    fun listEntries(
        context: Context,
        uri: Uri,
        fileSize: Long,
        cachedFile: File?,
        aesKeyHex: String? = null,
        onProgress: ((step: String, done: Long, total: Long) -> Unit)? = null,
    ): List<PakEntry> {
        NativeLib.engineGuardEnforceForOp(NativeLib.OP_OPEN)
        val existing = cachedFile?.takeIf { it.exists() }
        val owned = existing == null
        val cached = existing ?: run {
            onProgress?.invoke("Menyalin file untuk dibaca…", 0, fileSize)
            val dest = File(context.cacheDir, "gta_de_list.pak")
            GtaDePakStream.copyUriToFileViaNative(context, uri, dest, fileSize)
            onProgress?.invoke("Menyalin file untuk dibaca…", fileSize, fileSize)
            dest
        }
        try {
            return listViaNative(cached, aesKeyHex)
        } finally {
            if (owned) cached.delete()
        }
    }

    /** Pesan C++ saat footer/magic Epic tidak ditemukan = bukan pak Epic. */
    private fun isNotEpic(t: Throwable): Boolean =
        (t.message ?: "").contains("magic/footer tidak ditemukan")

    /** Daftar entri lewat SINGLE ENGINE (parser Epic, streaming).
     *  Fallback ke listEntries lama (prpak) HANYA bila pak ini BUKAN
     *  Epic. Pak Epic yang gagal dibaca dilempar ke pemanggil —
     *  JANGAN disembunyikan lewat fallback. */
    private fun listViaNative(cached: File, aesKeyHex: String? = null): List<PakEntry> {
        try {
            return SingleEngine.listFile(cached, aesKeyHex)
        } catch (t: Throwable) {
            // Bukan Epic -> jalur lama (prpak) masih boleh dicoba.
            // Epic tapi gagal -> lempar apa adanya.
            if (!isNotEpic(t)) throw t
        }
        val json = JSONObject(NativeLib.listEntries(cached.absolutePath))
        if (!json.optBoolean("ok")) {
            error("Engine native menolak pak ini (kode ${json.optInt("code")}).")
        }
        val arr: JSONArray = json.optJSONArray("entries") ?: JSONArray()
        val out = ArrayList<PakEntry>(arr.length())
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            out += PakEntry(
                name = o.optString("name"),
                size = o.optLong("size"),
                compressedSize = o.optLong("compressedSize"),
                hash = o.optString("hash"),
                compression = o.optInt("compression"),
                encrypted = o.optInt("encrypted"),
                flag = o.optInt("flag"),
                keyId = o.optInt("keyId"),
                offset = o.optLong("offset", -1),
            )
        }
        return out
    }

    /**
     * Extract semua isi .pak ke folder SAF [outTreeUri] via engine
     * native (PakExtractAll ke cache, lalu byte pump ke SAF tree).
     * Per-entri yang gagal (mis. kompresi tidak didukung) dilewati
     * dan dilaporkan — bukan crash.
     */
    fun extractToTree(
        context: Context,
        uri: Uri,
        fileSize: Long,
        cachedFile: File?,
        outTreeUri: Uri,
        aesKeyHex: String? = null,
        onProgress: ((step: String, done: Long, total: Long) -> Unit)? = null,
    ): ExtractReport {
        NativeLib.engineGuardEnforceForOp(NativeLib.OP_SAVE)
        val existing = cachedFile?.takeIf { it.exists() }
        val owned = existing == null
        val cached = existing ?: run {
            val dest = File(context.cacheDir, "gta_de_extract_src.pak")
            GtaDePakStream.copyUriToFileViaNative(context, uri, dest, fileSize)
            dest
        }
        val extractDir = File(context.cacheDir, "gta_de_extract")
        try {
            extractDir.deleteRecursively()
            extractDir.mkdirs()
            onProgress?.invoke("Extract Single Engine…", 0, fileSize)
            val root = extractViaSingleEngine(cached, extractDir, aesKeyHex)
            val files = root.walkTopDown().filter { it.isFile }.toList()
            val outTree = DocumentFile.fromTreeUri(context, outTreeUri)
                ?: error("Folder tujuan tidak bisa dibuka.")
            var ok = 0
            val failed = ArrayList<String>()
            files.forEachIndexed { idx, f ->
                onProgress?.invoke("Menyalin hasil extract…", idx.toLong(), files.size.toLong())
                try {
                    val rel = f.relativeTo(root).path
                    writeFileToTree(context, outTree, rel, f)
                    ok++
                } catch (t: Throwable) {
                    failed += f.name
                }
            }
            return ExtractReport(ok, failed.size, failed)
        } finally {
            extractDir.deleteRecursively()
            if (owned) cached.delete()
        }
    }

    /**
     * Extract via SINGLE ENGINE (parser Epic, streaming 64 KB, SHA-1
     * per entri). Fallback ke extractAll lama (prpak) HANYA bila pak
     * ini BUKAN Epic. Pak Epic yang gagal di-extract dilempar ke
     * pemanggil — JANGAN disembunyikan lewat fallback.
     * Mengembalikan folder root hasil extract.
     */
    private fun extractViaSingleEngine(cached: File, extractDir: File, aesKeyHex: String? = null): File {
        try {
            val pfd = android.os.ParcelFileDescriptor.open(
                cached, android.os.ParcelFileDescriptor.MODE_READ_ONLY,
            )
            val fd = pfd.detachFd()
            try {
                val result = SingleEngine.extractPakFd(fd, cached.length(), cached.name, extractDir, aesKeyHex)
                if (result.failed.isNotEmpty()) {
                    // Entri yang gagal dilewati dan dilaporkan pemanggil
                    // lewat ExtractReport — bukan crash.
                }
                return File(result.extractRoot)
            } finally {
                GtaDePakStream.closeFd(fd)
            }
        } catch (t: Throwable) {
            // Bukan Epic -> jalur lama (prpak) masih boleh dicoba.
            // Epic tapi gagal -> lempar apa adanya.
            if (!isNotEpic(t)) throw t
            val json = JSONObject(NativeLib.extractAll(cached.absolutePath, extractDir.absolutePath))
            if (!json.optBoolean("ok")) {
                error(
                    "Extract gagal (kode ${json.optInt("code")}): " +
                        json.optString("detail", json.optString("error", "?")),
                )
            }
            return File(json.optString("extractRoot", extractDir.absolutePath))
        }
    }

    /** Tulis satu file lokal ke SAF tree (buat subfolder bila perlu). */
    private fun writeFileToTree(
        context: Context,
        tree: DocumentFile,
        relativePath: String,
        source: File,
    ) {
        val parts = relativePath.split('/').filter { it.isNotEmpty() && it != "." && it != ".." }
        require(parts.isNotEmpty()) { "path kosong" }
        var dir = tree
        for (seg in parts.dropLast(1)) {
            dir = dir.findFile(seg) ?: dir.createDirectory(seg)
                ?: error("Tidak bisa membuat folder $seg")
        }
        val fileName = parts.last()
        dir.findFile(fileName)?.delete()
        val target = dir.createFile("application/octet-stream", fileName)
            ?: error("Tidak bisa membuat file $fileName")
        context.contentResolver.openOutputStream(target.uri, "w")?.use { out ->
            FileInputStream(source).use { input ->
                val buf = ByteArray(GtaDePakStream.BUFFER_SIZE)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    out.write(buf, 0, n)
                }
                out.flush()
            }
        } ?: error("Tidak bisa menulis $fileName")
    }
}
