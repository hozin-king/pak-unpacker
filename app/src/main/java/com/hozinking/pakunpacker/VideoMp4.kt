package com.hozinking.pakunpacker

import java.io.File
import java.io.RandomAccessFile

/**
 * Modul media UMUM (push110, v1.78.0) — identifikasi +
 * info video MP4 dari struktur berkasnya sendiri.
 * SENGAJA tidak khusus PUBG/pak: dipakai penampil pak
 * sekarang, dan penampil berkas lain bisa memakainya
 * apa adanya. Murni JVM (stdlib + java.io) supaya bisa
 * diuji gerbang harness langsung.
 *
 * Latar: entri .mp4 di dalam pak (mis. MoviesPak
 * PUBG) sebelumnya jatuh ke jalur teks/biner dan
 * SALAH dicatat sebagai "data lokalisasi ICU" oleh
 * catatan jujur PubgPak — padahal video MP4 punya
 * tanda tangan yang tegas: kotak "ftyp" pada offset 4.
 *
 * Info dibaca dari kotak moov: mvhd (skala waktu +
 * durasi -> detik) dan tkhd jalur video (lebar/tinggi,
 * bilangan tetap 16.16). Pembacaan berjalan di atas
 * RandomAccessFile dengan melompat antar-kotak
 * tingkat atas (hanya kepala kotak yang dibaca), jadi
 * berkas belasan MB tidak dimuat ke RAM.
 */
object VideoMp4 {

    /** Info terbaca satu berkas MP4; field null = tidak terbaca. */
    data class Info(
        /** Durasi dalam detik dari mvhd; null bila tidak ada/rusak. */
        val durasiDetik: Double?,
        /** Lebar jalur video pertama yang berukuran dari tkhd. */
        val lebar: Int?,
        /** Tinggi jalur video pertama yang berukuran dari tkhd. */
        val tinggi: Int?,
        /** Merk utama ftyp (mis. "isom", "mp42"), bila terbaca. */
        val merk: String?,
    )

    /** Panjang awalan minimum untuk memutuskan ftyp. */
    private const val AWALAN_MIN = 12

    /**
     * Apakah [awalan] berkepala kotak ftyp MP4
     * (byte 4..7 == "ftyp"). Keputusan hanya dari isi,
     * bukan nama berkas — berkas video tanpa ekstensi
     * .mp4 pun dikenali, dan berkas biner lain (data
     * ICU dsb.) tidak akan tertukar karena tanda tangan
     * ini spesifik posisi dan nilainya.
     */
    fun adalahMp4(awalan: ByteArray?): Boolean {
        if (awalan == null || awalan.size < 8) return false
        return awalan[4] == 'f'.code.toByte() &&
            awalan[5] == 't'.code.toByte() &&
            awalan[6] == 'y'.code.toByte() &&
            awalan[7] == 'p'.code.toByte()
    }

    /** Merk utama ftyp dari [awalan] (byte 8..11 ASCII), atau null. */
    fun merkDari(awalan: ByteArray?): String? {
        if (awalan == null || awalan.size < AWALAN_MIN || !adalahMp4(awalan)) {
            return null
        }
        val sb = StringBuilder()
        for (i in 8 until 12) {
            val c = awalan[i].toInt() and 0xFF
            if (c < 0x20 || c > 0x7E) return null
            sb.append(c.toChar())
        }
        return sb.toString()
    }

    /**
     * Baca info MP4 dari [file] lewat lompatan kotak.
     * Mengembalikan null bila berkas bukan MP4 (tidak
     * berkepala ftyp) atau strukturnya rusak parah;
     * field di dalam Info boleh null sendiri-sendiri
     * (moov ada tetapi mvhd/tkhd tidak ketemu dsb.).
     */
    fun info(file: File): Info? {
        if (!file.isFile || file.length() < AWALAN_MIN) return null
        return try {
            RandomAccessFile(file, "r").use { raf ->
                val kepala = ByteArray(AWALAN_MIN)
                raf.seek(0)
                if (raf.read(kepala) < AWALAN_MIN) return null
                if (!adalahMp4(kepala)) return null
                val merk = merkDari(kepala)
                var durasi: Double? = null
                var lebar: Int? = null
                var tinggi: Int? = null
                jalanKotak(raf, 0L, raf.length()) { tipe, isiOff, isiLen ->
                    if (tipe == "moov") {
                        jalanKotak(raf, isiOff, isiOff + isiLen) { t2, o2, l2 ->
                            when (t2) {
                                "mvhd" -> {
                                    durasi = bacaMvhd(raf, o2, l2) ?: durasi
                                    true
                                }
                                "trak" -> {
                                    if (lebar == null) {
                                        jalanKotak(raf, o2, o2 + l2) { t3, o3, l3 ->
                                            if (t3 == "tkhd") {
                                                val d = bacaTkhd(raf, o3, l3)
                                                if (d != null) {
                                                    lebar = d.first
                                                    tinggi = d.second
                                                }
                                            }
                                            true
                                        }
                                    }
                                    true
                                }
                                else -> true
                            }
                        }
                    }
                    // moov ketemu -> berhenti menelusuri kotak atas.
                    tipe != "moov"
                }
                Info(durasi, lebar, tinggi, merk)
            }
        } catch (e: Exception) {
            null
        }
    }

    /**
     * Telusuri kotak-kotak ISO-BMFF pada rentang
     * [dari, sampai) di [raf]. [aksi] menerima (tipe,
     * offset isi, panjang isi); kembalikan false dari
     * aksi untuk berhenti. Kotak berukuran 1 memakai
     * ukuran-besar 64-bit; ukuran 0 = sampai akhir
     * rentang induknya. Struktur rusak -> berhenti
     * diam-diam (info parsial lebih baik daripada gagal).
     */
    private fun jalanKotak(
        raf: RandomAccessFile,
        dari: Long,
        sampai: Long,
        aksi: (String, Long, Long) -> Boolean,
    ) {
        var pos = dari
        val kepala = ByteArray(16)
        while (pos + 8 <= sampai) {
            raf.seek(pos)
            if (raf.read(kepala, 0, 8) < 8) return
            var ukuran = u32be(kepala, 0)
            val tipe = String(kepala, 4, 4, Charsets.US_ASCII)
            var kepalaLen = 8L
            if (ukuran == 1L) {
                if (pos + 16 > sampai || raf.read(kepala, 8, 8) < 8) return
                ukuran = u64be(kepala, 8)
                kepalaLen = 16L
            } else if (ukuran == 0L) {
                ukuran = sampai - pos
            }
            if (ukuran < kepalaLen || pos + ukuran > sampai + 8) {
                // Ukuran tidak masuk akal; longgarkan batas
                // akhir sebesar kepala saja, selain itu berhenti.
                if (pos + ukuran > raf.length()) return
            }
            val isiOff = pos + kepalaLen
            val isiLen = ukuran - kepalaLen
            if (!aksi(tipe, isiOff, isiLen)) return
            if (ukuran <= 0) return
            pos += ukuran
        }
    }

    /** mvhd: kembalikan durasi detik, atau null. */
    private fun bacaMvhd(raf: RandomAccessFile, isiOff: Long, isiLen: Long): Double? {
        if (isiLen < 20) return null
        val buf = ByteArray(minOf(isiLen, 36L).toInt())
        raf.seek(isiOff)
        if (raf.read(buf) < buf.size) return null
        val versi = buf[0].toInt() and 0xFF
        val skala: Long
        val durasiMentah: Double
        if (versi == 1) {
            if (buf.size < 32) return null
            skala = u32be(buf, 20)
            durasiMentah = u64be(buf, 24).toDouble()
        } else {
            skala = u32be(buf, 12)
            durasiMentah = u32be(buf, 16).toDouble()
        }
        if (skala <= 0) return null
        return durasiMentah / skala.toDouble()
    }

    /** tkhd: kembalikan (lebar, tinggi) piksel, atau null. */
    private fun bacaTkhd(raf: RandomAccessFile, isiOff: Long, isiLen: Long): Pair<Int, Int>? {
        // Letak lebar relatif terhadap awal isi tkhd:
        // v0 = 76, v1 = 88 (lihat susunan field tkhd:
        // versi/flags, waktu buat/ubah, id jalur,
        // cadangan, durasi, cadangan 8, layer/grup/
        // volume/cadangan 8, matriks 36, lalu lebar,
        // tinggi sebagai tetap 16.16).
        if (isiLen < 8) return null
        val kepalaVer = ByteArray(1)
        raf.seek(isiOff)
        if (raf.read(kepalaVer) < 1) return null
        val versi = kepalaVer[0].toInt() and 0xFF
        val offLebar = if (versi == 1) 88 else 76
        if (isiLen < offLebar + 8) return null
        val buf = ByteArray(8)
        raf.seek(isiOff + offLebar)
        if (raf.read(buf) < 8) return null
        val lebar = (u32be(buf, 0) ushr 16).toInt()
        val tinggi = (u32be(buf, 4) ushr 16).toInt()
        if (lebar <= 0 || tinggi <= 0) return null
        return lebar to tinggi
    }

    private fun u32be(b: ByteArray, off: Int): Long =
        ((b[off].toLong() and 0xFF) shl 24) or
            ((b[off + 1].toLong() and 0xFF) shl 16) or
            ((b[off + 2].toLong() and 0xFF) shl 8) or
            (b[off + 3].toLong() and 0xFF)

    private fun u64be(b: ByteArray, off: Int): Long =
        (u32be(b, off) shl 32) or u32be(b, off + 4)

    /**
     * Label info ringkas untuk UI: "Video MP4 • 17,2 MB
     * • 1:23 • 1280×720" — bagian yang tidak terbaca
     * dibuang, bukan dikarang. [ukuranByte] dari indeks
     * pak/berkas, bukan dari isi.
     */
    fun labelInfo(ukuranByte: Long, info: Info?): String {
        val sb = StringBuilder("Video MP4")
        sb.append(" • ").append(PubgPak.formatSize(ukuranByte))
        if (info?.durasiDetik != null) {
            val total = info.durasiDetik.roundToLong()
            val m = total / 60
            val s = total % 60
            sb.append(" • ")
            if (m > 0) sb.append(m).append(':')
            sb.append(if (m > 0 && s < 10) "0$s" else s.toString())
            if (m == 0L) sb.append(" dtk")
        }
        if (info?.lebar != null && info.tinggi != null) {
            sb.append(" • ").append(info.lebar).append('×').append(info.tinggi)
        }
        return sb.toString()
    }

    private fun Double.roundToLong(): Long = kotlin.math.round(this).toLong()
}
