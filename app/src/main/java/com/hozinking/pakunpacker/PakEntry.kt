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
    val keyId: Int,
    /** Offset entri di dalam .pak; -1 bila tidak diketahui (jalur native tidak memberi offset). */
    val offset: Long = -1,
    /**
     * Label kompresi dari sumbernya, bila penomoran metode sumber
     * berbeda dari penomoran PUBGM (pak standar Epic memakai
     * 1=Zlib, 2=Gzip, 3=Oodle, 4=Zstd, 5=LZ4). Null = pakai pemetaan PUBGM.
     */
    val compressionLabelOverride: String? = null
) {
    val fileName: String
        get() = name.substringAfterLast('/')

    val directory: String
        get() = name.substringBeforeLast('/', "")

    val extension: String
        get() = name.substringAfterLast('.', "").lowercase()

    val compressionLabel: String
        get() = compressionLabelOverride ?: when (compression) {
            0 -> "Tanpa kompresi"
            1 -> "zlib"
            6 -> "zstd"
            7 -> "Oodle"
            8 -> "zstd-dict"
            else -> "Kompresi $compression"
        }
}
