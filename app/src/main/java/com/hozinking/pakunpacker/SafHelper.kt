package com.hozinking.pakunpacker

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.documentfile.provider.DocumentFile
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream

/**
 * Semua akses file lewat Storage Access Framework (SAF).
 * Aplikasi ini TIDAK meminta izin penyimpanan apa pun:
 * tidak ada READ/WRITE_EXTERNAL_STORAGE, tidak ada MANAGE_EXTERNAL_STORAGE.
 * File .pak dipilih lewat ACTION_OPEN_DOCUMENT, folder output lewat
 * ACTION_OPEN_DOCUMENT_TREE, dan engine native hanya bekerja di dalam
 * cacheDir aplikasi (file .pak disalin masuk, hasil extract disalin keluar).
 */
object SafHelper {

    /** Nama tampilan + ukuran file dari sebuah Uri dokumen. */
    fun queryNameAndSize(context: Context, uri: Uri): Pair<String?, Long> {
        var name: String? = null
        var size = -1L
        context.contentResolver.query(uri, null, null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                val nameIdx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeIdx = c.getColumnIndex(OpenableColumns.SIZE)
                if (nameIdx >= 0) name = c.getString(nameIdx)
                if (sizeIdx >= 0) size = c.getLong(sizeIdx)
            }
        }
        return name to size
    }

    /** Stream a SAF file into app-private cache without an artificial size cap. */
    fun copyUriToFile(context: Context, uri: Uri, dest: File) {
        try {
            context.contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(dest).use { output -> input.copyTo(output, 64 * 1024) }
            } ?: error("Tidak bisa membaca file yang dipilih")
        } catch (t: Throwable) {
            dest.delete()
            throw t
        }
    }

    /**
     * Salin SAF -> file lokal DENGAN progres (byte tersalin, total).
     * Dipakai layar utama (v1.5.1) supaya penyalinan file besar
     * (mis. 294 MB) ke cache tidak terlihat diam: pemanggil menampilkan
     * "Menyalin file ke cache… 45%". [totalBytes] boleh -1 bila tidak
     * diketahui — progres tetap dilaporkan per byte. Callback dipanggil
     * dari thread pemanggil (tiap ~1 MB); pemanggil yang mem-post ke UI.
     * Isi sama persis dengan copyUriToFile — hanya ditambah laporan.
     */
    fun copyUriToFileWithProgress(
        context: Context,
        uri: Uri,
        dest: File,
        totalBytes: Long = -1L,
        onProgress: ((copied: Long, total: Long) -> Unit)? = null,
    ) {
        try {
            context.contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(dest).use { output ->
                    val buf = ByteArray(64 * 1024)
                    var copied = 0L
                    var lastReport = 0L
                    var n: Int
                    while (input.read(buf).also { n = it } >= 0) {
                        output.write(buf, 0, n)
                        copied += n
                        if (onProgress != null && copied - lastReport >= 1024 * 1024) {
                            lastReport = copied
                            onProgress(copied, totalBytes)
                        }
                    }
                    output.flush()
                    onProgress?.invoke(copied, totalBytes)
                }
            } ?: error("Tidak bisa membaca file yang dipilih")
        } catch (t: Throwable) {
            dest.delete()
            throw t
        }
    }

    private fun mimeFor(fileName: String): String = when (fileName.substringAfterLast('.', "").lowercase()) {
        "txt", "ini", "lua", "json", "xml" -> "text/plain"
        "png", "jpg", "jpeg" -> "image/*"
        else -> "application/octet-stream"
    }

    private fun findOrCreateDir(parent: DocumentFile, name: String): DocumentFile {
        parent.findFile(name)?.takeIf { it.isDirectory }?.let { return it }
        return parent.createDirectory(name)
            ?: error("Tidak bisa membuat folder $name")
    }

    private fun findOrCreateFile(parent: DocumentFile, name: String): DocumentFile {
        parent.findFile(name)?.takeIf { it.isFile }?.let {
            // Timpa file lama dengan nama yang sama.
            it.delete()
        }
        return parent.createFile(mimeFor(name), name)
            ?: error("Tidak bisa membuat file $name")
    }

    /**
     * Salin satu file lokal ke dalam folder SAF (treeUri) dengan path relatif.
     * Menimpa file lama dengan nama yang sama.
     */
    fun copyFileToTree(
        context: Context,
        treeUri: Uri,
        relativePath: String,
        src: File
    ) {
        val root = DocumentFile.fromTreeUri(context, treeUri)
            ?: error("Folder output tidak bisa dibuka")
        val parts = relativePath.split('/').filter { it.isNotEmpty() }
        require(parts.isNotEmpty()) { "Path kosong" }
        var dir = root
        for (i in 0 until parts.size - 1) {
            dir = findOrCreateDir(dir, parts[i])
        }
        val target = findOrCreateFile(dir, parts.last())
        context.contentResolver.openOutputStream(target.uri, "w")?.use { output ->
            FileInputStream(src).use { input ->
                input.copyTo(output)
                output.flush()
            }
        } ?: error("Tidak bisa menulis ke ${parts.last()}")
    }
}
