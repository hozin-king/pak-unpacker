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
 * Daftar isi + extract .pak — lewat ENGINE NATIVE C++ (bukan Kotlin).
 *
 * Aturan modul ini:
 * - Daftar isi TIDAK dimuat saat validasi. Baru dimuat saat user
 *   menekan "Lihat isi" di layar Buka .pak, di thread background
 *   (Dispatchers.IO dari pemanggil), dengan progress.
 * - Parsing index dilakukan engine native C++ (PakListEntries) dari
 *   file cache — Kotlin hanya menyalin file secara streaming via
 *   native (fd -> fd) lalu membaca JSON hasil native.
 * - Extract dilakukan engine native C++ (PakExtractAll, zlib/zstd
 *   streaming per-file di native). Kotlin hanya memindahkan hasil
 *   extract dari cache ke folder SAF pilihan user (byte pump).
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
     * @param onProgress dipanggil (langkah, done, total) bila tersedia.
     * @throws IllegalStateException dengan pesan Bahasa Indonesia bila
     *   file tidak bisa di-list.
     */
    fun listEntries(
        context: Context,
        uri: Uri,
        fileSize: Long,
        cachedFile: File?,
        onProgress: ((step: String, done: Long, total: Long) -> Unit)? = null,
    ): List<PakEntry> {
        NativeLib.gtaDeGuardEnforceForOp(NativeLib.OP_OPEN)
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
            return listViaNative(cached)
        } finally {
            if (owned) cached.delete()
        }
    }

    /** Daftar entri lewat engine native (butuh path file). */
    private fun listViaNative(cached: File): List<PakEntry> {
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
        onProgress: ((step: String, done: Long, total: Long) -> Unit)? = null,
    ): ExtractReport {
        NativeLib.gtaDeGuardEnforceForOp(NativeLib.OP_SAVE)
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
            onProgress?.invoke("Extract native…", 0, fileSize)
            val json = JSONObject(NativeLib.extractAll(cached.absolutePath, extractDir.absolutePath))
            if (!json.optBoolean("ok")) {
                error(
                    "Extract native gagal (kode ${json.optInt("code")}): " +
                        json.optString("detail", json.optString("error", "?")),
                )
            }
            val root = File(json.optString("extractRoot", extractDir.absolutePath))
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
