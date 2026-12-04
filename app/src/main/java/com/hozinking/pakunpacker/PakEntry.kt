package com.hozinking.pakunpacker

/** Satu entri file di dalam .pak (dari index yang sudah di-decrypt). */
data class PakEntry(
    val name: String,
    val size: Long,
    val compressedSize: Long,
    val hash: String,
    val compression: Int,
    val encrypted: Int,
    val flag: Int,
    val keyId: Int
) {
    val fileName: String
        get() = name.substringAfterLast('/')

    val directory: String
        get() = name.substringBeforeLast('/', "")

    val extension: String
        get() = name.substringAfterLast('.', "").lowercase()

    val compressionLabel: String
        get() = when (compression) {
            0 -> "Tanpa kompresi"
            1 -> "zlib"
            6 -> "zstd"
            7 -> "Oodle"
            8 -> "zstd-dict"
            else -> "Kompresi $compression"
        }
}
