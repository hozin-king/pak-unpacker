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
 * ACTION_OPEN_DOCUMENT_TREE, dan engine native hanya bekerja di cacheDir.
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

    /** Salin isi Uri ke file lokal (dipakai untuk memasukkan .pak ke cache). */
    fun copyUriToFile(context: Context, uri: Uri, dest: File) {
        try {
            context.contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(dest).use { output -> input.copyTo(output) }
            }
        } ?: error("Tidak bisa membaca file yang dipilih")
    }

    /** Stream a selected SAF file into private cache without an artificial size cap. */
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
        val parts = relativePath.split('/').filter { it.isNotEmpty()}
        require(parts.isNotEmpty())
        var parent = root
        for (part in parts.dropLast(1)) parent = findOrCreateDir(parent, part)
        val target = findOrCreateFile(parent, parts.last())
        context.contentResolver.openOutputStream(target.uri, "w")?.use { out ->
            FileInputStream(src).use { it.copyTo(out) }
        } ?: error("Tidak bisa menulis ${parts.last()}")
    }
}
