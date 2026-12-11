package com.hozinking.pakunpacker.gtade

import android.content.Context
import android.net.Uri
import androidx.documentfile.provider.DocumentFile
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream

/**
 * Jembatan SAF <-> filesystem biasa untuk alur folder repak — v1.5.0.
 *
 * Repak (Rust) hanya bisa membaca/menulis PATH FILESYSTEM biasa,
 * sedangkan folder hasil Unpack Semua harus bisa diedit user di luar
 * aplikasi (file manager) — jadi folder kerja user adalah SAF tree,
 * dan Rust bekerja di staging `cacheDir`:
 * - Unpack Semua: Rust ekstrak ke staging -> salin staging -> SAF tree.
 * - Repack dari Folder: salin SAF tree -> staging -> Rust pack dari staging.
 * - Import: salin satu file (SAF) -> folder SAF (atau staging).
 * - Export satu entri: Rust ekstrak ke staging -> salin ke file SAF.
 *
 * Semua penyalinan streaming (buffer 64 KB) — TIDAK PERNAH load file
 * utuh ke RAM. Folder dibuat mengikuti path relatif persis
 * (tidak ada file yang menumpuk datar).
 *
 * Catatan performa: DocumentFile.findFile() itu query per panggilan,
 * jadi folder tujuan di-cache per path relatif (bukan dicari ulang
 * untuk tiap file) — penting untuk .pak dengan ribuan entri.
 */
object RepakSaf {

    data class CopyReport(
        val written: Int = 0,
        val bytes: Long = 0,
        val failures: List<String> = emptyList(),
    )

    private const val BUFFER = 64 * 1024

    private fun mimeFor(fileName: String): String = when (fileName.substringAfterLast('.', "").lowercase()) {
        "txt", "ini", "lua", "json", "xml" -> "text/plain"
        "png", "jpg", "jpeg" -> "image/*"
        else -> "application/octet-stream"
    }

    /** Salin SEMUA file di bawah [root] ke folder SAF [treeUri], dengan path relatif yang sama. */
    fun copyDirToSaf(
        context: Context,
        root: File,
        treeUri: Uri,
        onProgress: ((done: Int, total: Int, name: String) -> Unit)? = null,
    ): CopyReport {
        val destRoot = DocumentFile.fromTreeUri(context, treeUri)
            ?: error("Folder tujuan (SAF) tidak bisa dibuka.")
        val files = root.walkTopDown().filter { it.isFile }.toList()
        var written = 0
        var bytes = 0L
        val failures = ArrayList<String>()
        // Cache folder tujuan per path relatif — findFile() mahal.
        val dirCache = HashMap<String, DocumentFile>()
        dirCache[""] = destRoot
        fun dirFor(relDir: String): DocumentFile {
            dirCache[relDir]?.let { return it }
            val parentRel = relDir.substringBeforeLast('/', "")
            val parent = dirFor(parentRel)
            val name = relDir.substringAfterLast('/')
            val found = parent.findFile(name)?.takeIf { it.isDirectory }
            val dir = found ?: parent.createDirectory(name)
                ?: error("Tidak bisa membuat folder $relDir di tujuan.")
            dirCache[relDir] = dir
            return dir
        }
        files.forEachIndexed { index, file ->
            val rel = file.relativeTo(root).path.replace(File.separatorChar, '/')
            try {
                val relDir = rel.substringBeforeLast('/', "")
                val dir = dirFor(relDir)
                val name = rel.substringAfterLast('/')
                dir.findFile(name)?.takeIf { it.isFile }?.delete()
                val target = dir.createFile(mimeFor(name), name)
                    ?: error("Tidak bisa membuat file $name")
                context.contentResolver.openOutputStream(target.uri, "w")?.use { out ->
                    FileInputStream(file).use { input ->
                        val buf = ByteArray(BUFFER)
                        var n: Int
                        while (input.read(buf).also { n = it } >= 0) {
                            out.write(buf, 0, n)
                            bytes += n
                        }
                        out.flush()
                    }
                } ?: error("Tidak bisa menulis ke $name")
                written++
            } catch (t: Throwable) {
                failures += "$rel: ${t.message}"
            }
            onProgress?.invoke(index + 1, files.size, rel)
        }
        return CopyReport(written, bytes, failures)
    }

    /** Salin SEMUA file di bawah folder SAF [treeUri] ke [dest] (filesystem biasa), dengan path relatif yang sama. */
    fun copySafToDir(
        context: Context,
        treeUri: Uri,
        dest: File,
        onProgress: ((done: Int, total: Int, name: String) -> Unit)? = null,
    ): CopyReport {
        val srcRoot = DocumentFile.fromTreeUri(context, treeUri)
            ?: error("Folder sumber (SAF) tidak bisa dibuka.")
        val files = ArrayList<Pair<DocumentFile, String>>()
        fun walk(dir: DocumentFile, rel: String) {
            for (child in dir.listFiles()) {
                val childRel = if (rel.isEmpty()) child.name ?: continue else "$rel/${child.name}"
                if (child.isDirectory) {
                    walk(child, childRel)
                } else if (child.isFile) {
                    files += child to childRel
                }
            }
        }
        walk(srcRoot, "")
        var written = 0
        var bytes = 0L
        val failures = ArrayList<String>()
        files.forEachIndexed { index, (doc, rel) ->
            try {
                val out = File(dest, rel)
                // Keamanan path: tolak `..` / absolut dari nama SAF.
                val canonDest = dest.canonicalFile
                val canonOut = out.canonicalFile
                require(canonOut.path.startsWith(canonDest.path + File.separator)) {
                    "Path tidak aman di folder sumber: $rel"
                }
                out.parentFile?.mkdirs()
                context.contentResolver.openInputStream(doc.uri)?.use { input ->
                    FileOutputStream(out).use { output ->
                        val buf = ByteArray(BUFFER)
                        var n: Int
                        while (input.read(buf).also { n = it } >= 0) {
                            output.write(buf, 0, n)
                            bytes += n
                        }
                        output.flush()
                    }
                } ?: error("Tidak bisa membaca $rel")
                written++
            } catch (t: Throwable) {
                failures += "$rel: ${t.message}"
            }
            onProgress?.invoke(index + 1, files.size, rel)
        }
        return CopyReport(written, bytes, failures)
    }

    /** Salin satu file SAF [uri] ke [destFile] (filesystem biasa), streaming. */
    fun copyUriToFile(context: Context, uri: Uri, destFile: File) {
        destFile.parentFile?.mkdirs()
        context.contentResolver.openInputStream(uri)?.use { input ->
            FileOutputStream(destFile).use { output ->
                input.copyTo(output, BUFFER)
                output.flush()
            }
        } ?: error("Tidak bisa membaca file yang dipilih.")
    }

    /** Salin satu file lokal [src] ke folder SAF [treeUri] di path relatif [rel]. */
    fun copyFileToSaf(context: Context, treeUri: Uri, rel: String, src: File) {
        val root = DocumentFile.fromTreeUri(context, treeUri)
            ?: error("Folder tujuan (SAF) tidak bisa dibuka.")
        val parts = rel.split('/').filter { it.isNotEmpty() }
        require(parts.isNotEmpty()) { "Path kosong." }
        var dir = root
        for (i in 0 until parts.size - 1) {
            dir = dir.findFile(parts[i])?.takeIf { it.isDirectory }
                ?: dir.createDirectory(parts[i])
                ?: error("Tidak bisa membuat folder ${parts[i]}")
        }
        val name = parts.last()
        dir.findFile(name)?.takeIf { it.isFile }?.delete()
        val target = dir.createFile(mimeFor(name), name)
            ?: error("Tidak bisa membuat file $name")
        context.contentResolver.openOutputStream(target.uri, "w")?.use { out ->
            FileInputStream(src).use { input ->
                input.copyTo(out, BUFFER)
                out.flush()
            }
        } ?: error("Tidak bisa menulis ke $name")
    }
}
