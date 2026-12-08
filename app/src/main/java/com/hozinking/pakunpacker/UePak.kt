package com.hozinking.pakunpacker

import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.zip.Inflater
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * push132 — Mesin PAK Unreal UMUM (murni, tanpa Android):
 * deteksi keluarga pak dari ISI berkas, pembaca indeks +
 * ekstraksi untuk (a) keluarga pak standar Epic (UE4/UE5,
 * indeks klasik peta-nama versi <= 9 dan indeks terkode +
 * direktori versi 10/11) dan (b) keluarga PUBGM Global
 * (magic 0x506E0406, footer terobfusksi ZUC, kunci indeks
 * terbungkus RSA di dalam pak itu sendiri, blok SM4 kustom /
 * SP / XOR / dinamis — port setia dari perkakas riset yang
 * terbukti 457/457 pada korpus nyata, lihat
 * ~/workspace/pubgm-analysis/FINDINGS.md).
 *
 * Prinsip Kas (5 Des 2026): aplikasi menemukan formatnya
 * SENDIRI dari isi — tidak ada keputusan berdasar nama
 * berkas. Kunci indeks keluarga standar dibuktikan oleh
 * [UeDiscovery] lewat hash SHA-1 indeks di footer; keluarga
 * PUBGM membuktikan dirinya lewat gerbang SHA-1 yang sama
 * sesudah kunci dipulihkan dari seksi info enkripsi pak.
 *
 * Batasan jujur: kompresi ZSTD tidak didekompresi di modul
 * murni ini (jalur PUBG lama memakai Rust untuk itu);
 * entri ZSTD terdaftar penuh dari indeks tetapi ekstraksinya
 * gagal dengan alasan yang disebut. Berkas dimuat sebagai
 * ByteArray (pak raksasa > memori akan ditolak jujur oleh
 * pemanggil).
 */

/** Kursor little-endian bersama modul UE. */
internal class UeCursor(val b: ByteArray, var pos: Int = 0) {
    class Gagal(msg: String) : Exception(msg)
    fun sisa(): Int = b.size - pos
    fun perlu(n: Int) { if (n < 0 || n > sisa()) throw Gagal("data habis (perlu $n, sisa ${sisa()})") }
    fun u8(): Int { perlu(1); return b[pos++].toInt() and 0xFF }
    fun byte(): ByteArray { perlu(1); val r = byteArrayOf(b[pos]); pos++; return r }
    fun bytes(n: Int): ByteArray { perlu(n); val r = b.copyOfRange(pos, pos + n); pos += n; return r }
    fun lewati(n: Int) { perlu(n); pos += n }
    fun u16(): Int = u8() or (u8() shl 8)
    fun i32(): Int { perlu(4); var v = 0; for (i in 0..3) v = v or ((b[pos + i].toInt() and 0xFF) shl (8 * i)); pos += 4; return v }
    fun u32(): Long = i32().toLong() and 0xFFFFFFFFL
    fun i64(): Long { perlu(8); var v = 0L; for (i in 0..7) v = v or ((b[pos + i].toInt() and 0xFF).toLong() shl (8 * i)); pos += 8; return v }
    /** FString UE: i32 panjang (negatif = UTF-16LE, termasuk NUL). */
    fun fstring(): String {
        val len = i32()
        if (len == 0) return ""
        if (len < 0) {
            val n = -len; perlu(n * 2)
            val s = String(b, pos, n * 2, Charsets.UTF_16LE); pos += n * 2
            return s.trimEnd('\u0000')
        }
        perlu(len)
        val s = String(b, pos, len, Charsets.UTF_8); pos += len
        return s.trimEnd('\u0000')
    }
}

enum class UeKeluargaPak(val label: String) {
    STANDAR("Pak standar Epic (UE4/UE5)"),
    PUBGM("Keluarga PUBGM Global (Tencent)"),
    TIDAK_DIKENAL("Bukan pak Unreal yang dikenal"),
}

/** Satu entri pak dari indeks (kedua keluarga). */
data class UeEntriPak(
    val idx: Int,
    val nama: String?,
    val offset: Long,
    val ukuran: Long,
    val ukuranTerkompresi: Long,
    val metodeKompresi: Int,
    val namaMetodeKompresi: String,
    val terenkripsi: Boolean,
    val flagEnkripsi: Int = 0,
    val idKunciEnkripsi: Int = -1,
    val blok: List<LongArray> = emptyList(), // [awal, akhir) per blok terkompresi
    val ukuranBlok: Long = 0,
)

/** Hasil buka pak: metadata + entri + fungsi ekstrak per entri. */
class UePakHasil(
    val keluarga: UeKeluargaPak,
    val versi: Int,
    val mountPoint: String,
    val indeksTerenkripsi: Boolean,
    val kunciIndeksHex: String?,
    val entri: List<UeEntriPak>,
    val catatan: List<String>,
    private val ekstraktor: (UeEntriPak) -> ByteArray,
) {
    fun ekstrak(e: UeEntriPak): ByteArray = ekstraktor(e)
}

object UeSniff {
    const val MAGIC_STANDAR: Long = 0x5A6F12E1L
    const val MAGIC_PUBGM: Long = 0x506E0406L

    private fun u32le(b: ByteArray, off: Int): Long {
        if (off < 0 || off + 4 > b.size) return -1
        var v = 0L
        for (i in 0..3) v = v or ((b[off + i].toInt() and 0xFF).toLong() shl (8 * i))
        return v
    }

    /** Posisi magic footer standar, atau -1. Memindai ekor berkas. */
    fun posisiMagicStandar(b: ByteArray): Int {
        val dari = maxOf(0, b.size - 4096)
        var ketemu = -1
        var i = dari
        while (i + 44 <= b.size) {
            if (u32le(b, i) == MAGIC_STANDAR) {
                val versi = u32le(b, i + 4)
                val off = UeCursor(b, i + 8).i64()
                val size = UeCursor(b, i + 16).i64()
                // (v1.88.5 tahap B + push166-BGH) nomor versi
                // bukan gerbang sama sekali (dulu <= 999):
                // footer+indeks dibuktikan struktural di buka()
                // (SHA-1 indeks + parse indeks modern).
                if (versi >= 1 && off >= 0 && size >= 0 && off + size <= b.size) ketemu = i
            }
            i++
        }
        return ketemu
    }

    /** Deteksi keluarga murni dari isi (ekor berkas). */
    fun deteksi(b: ByteArray): UeKeluargaPak {
        if (b.size >= 45 && u32le(b, b.size - 44) == MAGIC_PUBGM) return UeKeluargaPak.PUBGM
        if (posisiMagicStandar(b) >= 0) return UeKeluargaPak.STANDAR
        return UeKeluargaPak.TIDAK_DIKENAL
    }
}

/** ZUC standar (GM/T 0001-2016) — port dari zuc.py riset. */
internal object UeZuc {
    private val S0 = intArrayOf(
        0x3e, 0x72, 0x5b, 0x47, 0xca, 0xe0, 0x00, 0x33, 0x04, 0xd1, 0x54, 0x98, 0x09, 0xb9, 0x6d, 0xcb,
        0x7b, 0x1b, 0xf9, 0x32, 0xaf, 0x9d, 0x6a, 0xa5, 0xb8, 0x2d, 0xfc, 0x1d, 0x08, 0x53, 0x03, 0x90,
        0x4d, 0x4e, 0x84, 0x99, 0xe4, 0xce, 0xd9, 0x91, 0xdd, 0xb6, 0x85, 0x48, 0x8b, 0x29, 0x6e, 0xac,
        0xcd, 0xc1, 0xf8, 0x1e, 0x73, 0x43, 0x69, 0xc6, 0xb5, 0xbd, 0xfd, 0x39, 0x63, 0x20, 0xd4, 0x38,
        0x76, 0x7d, 0xb2, 0xa7, 0xcf, 0xed, 0x57, 0xc5, 0xf3, 0x2c, 0xbb, 0x14, 0x21, 0x06, 0x55, 0x9b,
        0xe3, 0xef, 0x5e, 0x31, 0x4f, 0x7f, 0x5a, 0xa4, 0x0d, 0x82, 0x51, 0x49, 0x5f, 0xba, 0x58, 0x1c,
        0x4a, 0x16, 0xd5, 0x17, 0xa8, 0x92, 0x24, 0x1f, 0x8c, 0xff, 0xd8, 0xae, 0x2e, 0x01, 0xd3, 0xad,
        0x3b, 0x4b, 0xda, 0x46, 0xeb, 0xc9, 0xde, 0x9a, 0x8f, 0x87, 0xd7, 0x3a, 0x80, 0x6f, 0x2f, 0xc8,
        0xb1, 0xb4, 0x37, 0xf7, 0x0a, 0x22, 0x13, 0x28, 0x7c, 0xcc, 0x3c, 0x89, 0xc7, 0xc3, 0x96, 0x56,
        0x07, 0xbf, 0x7e, 0xf0, 0x0b, 0x2b, 0x97, 0x52, 0x35, 0x41, 0x79, 0x61, 0xa6, 0x4c, 0x10, 0xfe,
        0xbc, 0x26, 0x95, 0x88, 0x8a, 0xb0, 0xa3, 0xfb, 0xc0, 0x18, 0x94, 0xf2, 0xe1, 0xe5, 0xe9, 0x5d,
        0xd0, 0xdc, 0x11, 0x66, 0x64, 0x5c, 0xec, 0x59, 0x42, 0x75, 0x12, 0xf5, 0x74, 0x9c, 0xaa, 0x23,
        0x0e, 0x86, 0xab, 0xbe, 0x2a, 0x02, 0xe7, 0x67, 0xe6, 0x44, 0xa2, 0x6c, 0xc2, 0x93, 0x9f, 0xf1,
        0xf6, 0xfa, 0x36, 0xd2, 0x50, 0x68, 0x9e, 0x62, 0x71, 0x15, 0x3d, 0xd6, 0x40, 0xc4, 0xe2, 0x0f,
        0x8e, 0x83, 0x77, 0x6b, 0x25, 0x05, 0x3f, 0x0c, 0x30, 0xea, 0x70, 0xb7, 0xa1, 0xe8, 0xa9, 0x65,
        0x8d, 0x27, 0x1a, 0xdb, 0x81, 0xb3, 0xa0, 0xf4, 0x45, 0x7a, 0x19, 0xdf, 0xee, 0x78, 0x34, 0x60)
    private val S1 = intArrayOf(
        0x55, 0xc2, 0x63, 0x71, 0x3b, 0xc8, 0x47, 0x86, 0x9f, 0x3c, 0xda, 0x5b, 0x29, 0xaa, 0xfd, 0x77,
        0x8c, 0xc5, 0x94, 0x0c, 0xa6, 0x1a, 0x13, 0x00, 0xe3, 0xa8, 0x16, 0x72, 0x40, 0xf9, 0xf8, 0x42,
        0x44, 0x26, 0x68, 0x96, 0x81, 0xd9, 0x45, 0x3e, 0x10, 0x76, 0xc6, 0xa7, 0x8b, 0x39, 0x43, 0xe1,
        0x3a, 0xb5, 0x56, 0x2a, 0xc0, 0x6d, 0xb3, 0x05, 0x22, 0x66, 0xbf, 0xdc, 0x0b, 0xfa, 0x62, 0x48,
        0xdd, 0x20, 0x11, 0x06, 0x36, 0xc9, 0xc1, 0xcf, 0xf6, 0x27, 0x52, 0xbb, 0x69, 0xf5, 0xd4, 0x87,
        0x7f, 0x84, 0x4c, 0xd2, 0x9c, 0x57, 0xa4, 0xbc, 0x4f, 0x9a, 0xdf, 0xfe, 0xd6, 0x8d, 0x7a, 0xeb,
        0x2b, 0x53, 0xd8, 0x5c, 0xa1, 0x14, 0x17, 0xfb, 0x23, 0xd5, 0x7d, 0x30, 0x67, 0x73, 0x08, 0x09,
        0xee, 0xb7, 0x70, 0x3f, 0x61, 0xb2, 0x19, 0x8e, 0x4e, 0xe5, 0x4b, 0x93, 0x8f, 0x5d, 0xdb, 0xa9,
        0xad, 0xf1, 0xae, 0x2e, 0xcb, 0x0d, 0xfc, 0xf4, 0x2d, 0x46, 0x6e, 0x1d, 0x97, 0xe8, 0xd1, 0xe9,
        0x4d, 0x37, 0xa5, 0x75, 0x5e, 0x83, 0x9e, 0xab, 0x82, 0x9d, 0xb9, 0x1c, 0xe0, 0xcd, 0x49, 0x89,
        0x01, 0xb6, 0xbd, 0x58, 0x24, 0xa2, 0x5f, 0x38, 0x78, 0x99, 0x15, 0x90, 0x50, 0xb8, 0x95, 0xe4,
        0xd0, 0x91, 0xc7, 0xce, 0xed, 0x0f, 0xb4, 0x6f, 0xa0, 0xcc, 0xf0, 0x02, 0x4a, 0x79, 0xc3, 0xde,
        0xa3, 0xef, 0xea, 0x51, 0xe6, 0x6b, 0x18, 0xec, 0x1b, 0x2c, 0x80, 0xf7, 0x74, 0xe7, 0xff, 0x21,
        0x5a, 0x6a, 0x54, 0x1e, 0x41, 0x31, 0x92, 0x35, 0xc4, 0x33, 0x07, 0x0a, 0xba, 0x7e, 0x0e, 0x34,
        0x88, 0xb1, 0x98, 0x7c, 0xf3, 0x3d, 0x60, 0x6c, 0x7b, 0xca, 0xd3, 0x1f, 0x32, 0x65, 0x04, 0x28,
        0x64, 0xbe, 0x85, 0x9b, 0x2f, 0x59, 0x8a, 0xd7, 0xb0, 0x25, 0xac, 0xaf, 0x12, 0x03, 0xe2, 0xf2)
    private val EK_D = intArrayOf(0x44D7, 0x26BC, 0x626B, 0x135E, 0x5789, 0x35E2, 0x7135, 0x09AF,
        0x4D78, 0x2F13, 0x6BC4, 0x1AF1, 0x5E26, 0x3C4D, 0x789A, 0x47AC)
    private const val M31: Long = 0x7FFFFFFFL

    private fun mulPow2(x: Long, k: Int): Long = (((x shl k) or (x shr (31 - k))) and M31)
    private fun addm(a: Long, b: Long): Long { val c = a + b; return (c and M31) + (c shr 31) }
    private fun rot(x: Long, k: Int): Long = (((x shl k) or (x shr (32 - k))) and 0xFFFFFFFFL)
    private fun l1(x: Long): Long = (x xor rot(x, 2) xor rot(x, 10) xor rot(x, 18) xor rot(x, 24)) and 0xFFFFFFFFL
    private fun l2(x: Long): Long = (x xor rot(x, 8) xor rot(x, 14) xor rot(x, 22) xor rot(x, 30)) and 0xFFFFFFFFL

    private class Mesin(key: ByteArray, iv: ByteArray) {
        val s = LongArray(16) { i -> (((key[i].toInt() and 0xFF).toLong() shl 23) or (EK_D[i].toLong() shl 8) or (iv[i].toInt() and 0xFF).toLong()) and M31 }
        var r1 = 0L; var r2 = 0L
        val x = LongArray(4)

        fun bitReorg() {
            x[0] = (((s[15] and 0x7FFF8000L) shl 1) or (s[14] and 0xFFFFL)) and 0xFFFFFFFFL
            x[1] = (((s[11] and 0xFFFFL) shl 16) or (s[9] shr 15)) and 0xFFFFFFFFL
            x[2] = (((s[7] and 0xFFFFL) shl 16) or (s[5] shr 15)) and 0xFFFFFFFFL
            x[3] = (((s[2] and 0xFFFFL) shl 16) or (s[0] shr 15)) and 0xFFFFFFFFL
        }

        fun f(): Long {
            val w = ((x[0] xor r1) + r2) and 0xFFFFFFFFL
            val w1 = (r1 + x[1]) and 0xFFFFFFFFL
            val w2 = r2 xor x[2]
            val u = l1(((w1 shl 16) or (w2 shr 16)) and 0xFFFFFFFFL)
            val v = l2(((w2 shl 16) or (w1 shr 16)) and 0xFFFFFFFFL)
            r1 = ((S0[(u shr 24).toInt()].toLong() shl 24) or (S1[((u shr 16) and 0xFF).toInt()].toLong() shl 16) or
                (S0[((u shr 8) and 0xFF).toInt()].toLong() shl 8) or S1[(u and 0xFF).toInt()].toLong()) and 0xFFFFFFFFL
            r2 = ((S0[(v shr 24).toInt()].toLong() shl 24) or (S1[((v shr 16) and 0xFF).toInt()].toLong() shl 16) or
                (S0[((v shr 8) and 0xFF).toInt()].toLong() shl 8) or S1[(v and 0xFF).toInt()].toLong()) and 0xFFFFFFFFL
            return w
        }

        fun lfsr(u: Long?) {
            var f = s[0]
            f = addm(f, mulPow2(s[0], 8))
            f = addm(f, mulPow2(s[4], 20))
            f = addm(f, mulPow2(s[10], 21))
            f = addm(f, mulPow2(s[13], 17))
            f = addm(f, mulPow2(s[15], 15))
            if (u != null) f = addm(f, u)
            for (i in 0..14) s[i] = s[i + 1]
            s[15] = f and M31
        }

        fun kataBerikut(): Long {
            bitReorg()
            val w = f() xor x[3]
            lfsr(null)
            return w and 0xFFFFFFFFL
        }
    }

    /** 16 kata header persis GenerateKeyArray referensi (init 32 + 1 langkah ekstra). */
    fun headerKeys(): LongArray {
        val key = ByteArray(16) { 0x01 }
        val iv = ByteArray(16) { 0xFF.toByte() }
        val m = Mesin(key, iv)
        repeat(32) { m.bitReorg(); val w = m.f(); m.lfsr(w shr 1) }
        m.bitReorg(); m.f(); m.lfsr(null)
        return LongArray(16) { m.kataBerikut() }
    }
}

/** SM4 varian kustom PUBGM (S-box/FK/CK non-standar) — port sm4_custom.py. */
internal object UeSm4Pubgm {
    private val SBOX = intArrayOf(52, 102, 37, 116, 137, 120, 228, 169, 90, 65, 188, 122, 214, 22, 33, 35, 77, 97, 218, 148, 155, 223, 19, 60, 105, 58, 49, 10, 95, 215, 153, 149, 241, 174, 114, 61, 7, 96, 36, 182, 152, 238, 196, 162, 45, 136, 221, 141, 4, 234, 187, 17, 202, 62, 93, 161, 246, 63, 176, 151, 128, 71, 43, 166, 230, 247, 217, 177, 89, 192, 124, 190, 84, 40, 183, 126, 79, 248, 67, 110, 160, 80, 14, 245, 144, 184, 251, 163, 123, 98, 25, 70, 3, 42, 185, 143, 159, 119, 180, 91, 131, 135, 8, 235, 226, 30, 66, 240, 15, 232, 113, 106, 117, 173, 85, 31, 181, 171, 51, 250, 127, 21, 189, 133, 216, 6, 104, 179, 82, 48, 72, 11, 0, 237, 239, 178, 87, 142, 231, 108, 213, 229, 46, 83, 130, 5, 249, 129, 244, 86, 191, 140, 75, 227, 219, 74, 145, 76, 44, 211, 64, 41, 78, 32, 20, 54, 121, 9, 111, 209, 55, 224, 57, 12, 138, 146, 56, 18, 53, 109, 225, 253, 147, 154, 23, 212, 201, 156, 107, 132, 38, 157, 175, 118, 193, 158, 208, 150, 197, 203, 233, 115, 73, 210, 205, 100, 195, 199, 1, 125, 243, 172, 252, 222, 164, 68, 50, 27, 194, 186, 28, 2, 198, 39, 69, 139, 242, 24, 167, 16, 81, 29, 200, 207, 99, 255, 47, 13, 88, 206, 101, 165, 220, 26, 59, 134, 254, 34, 92, 168, 94, 103, 170, 236, 112, 204)
    private val FK = longArrayOf(1184304796, 1270900830, 1493524870, 3164752158)
    private val CK = longArrayOf(964907, 973793155, 2654690407, 2916866751, 2071233739, 1226140771, 3348805095, 2045549823, 388349611, 800627875, 612403927, 3721562911, 1195432523, 3150178931, 612053223, 2445162591, 67183755, 1174197155, 1393249511, 3331183455, 3822152747, 1332317203, 1804781383, 1990130463, 1282653851, 3376591251, 2910902311, 925872959, 332098219, 735840931, 396665415, 3588844719)

    private fun rotl(x: Long, n: Int): Long = (((x shl n) or (x shr (32 - n))) and 0xFFFFFFFFL)
    private fun tau(w: Long): Long {
        val b0 = SBOX[((w shr 24) and 0xFF).toInt()]; val b1 = SBOX[((w shr 16) and 0xFF).toInt()]
        val b2 = SBOX[((w shr 8) and 0xFF).toInt()]; val b3 = SBOX[(w and 0xFF).toInt()]
        return ((b0.toLong() shl 24) or (b1.toLong() shl 16) or (b2.toLong() shl 8) or b3.toLong()) and 0xFFFFFFFFL
    }
    private fun lLin(w: Long): Long = (w xor rotl(w, 2) xor rotl(w, 10) xor rotl(w, 18) xor rotl(w, 24)) and 0xFFFFFFFFL
    private fun lKunci(w: Long): Long = (w xor rotl(w, 13) xor rotl(w, 23)) and 0xFFFFFFFFL

    private fun kunciRonde(key: ByteArray): LongArray {
        val k = LongArray(36)
        for (i in 0..3) {
            var v = 0L
            for (j in 0..3) v = (v shl 8) or (key[i * 4 + j].toInt() and 0xFF).toLong()
            k[i] = v xor FK[i]
        }
        val rk = LongArray(32)
        for (i in 0..31) {
            k[i + 4] = (k[i] xor lKunci(tau(k[i + 1] xor k[i + 2] xor k[i + 3] xor CK[i]))) and 0xFFFFFFFFL
            rk[i] = k[i + 4]
        }
        return rk
    }

    /** Dekripsi ECB atas blok-blok penuh 16 byte; sisa ekor diteruskan apa adanya (persis referensi). */
    fun dekripsi(data: ByteArray, key: ByteArray): ByteArray {
        val rk = kunciRonde(key).reversedArray()
        val n = (data.size / 16) * 16
        val out = ByteArray(data.size)
        var off = 0
        while (off < n) {
            val x = LongArray(36)
            for (i in 0..3) {
                var v = 0L
                for (j in 0..3) v = (v shl 8) or (data[off + i * 4 + j].toInt() and 0xFF).toLong()
                x[i] = v
            }
            for (i in 0..31) x[i + 4] = (x[i] xor lLin(tau(x[i + 1] xor x[i + 2] xor x[i + 3] xor rk[i]))) and 0xFFFFFFFFL
            val urutan = intArrayOf(35, 34, 33, 32)
            for (k in 0..3) {
                val v = x[urutan[k]]
                for (j in 0..3) out[off + k * 4 + j] = ((v shr (24 - 8 * j)) and 0xFF).toByte()
            }
            off += 16
        }
        System.arraycopy(data, n, out, n, data.size - n)
        return out
    }
}

internal fun ByteArray.hexUe(): String = joinToString("") { "%02x".format(it.toInt() and 0xFF) }
internal fun sha1Ue(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-1").digest(b)
internal fun aesCbcDekripsi(key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray {
    val c = Cipher.getInstance("AES/CBC/NoPadding")
    c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
    return c.doFinal(data)
}
internal fun aesEcbDekripsi(key: ByteArray, data: ByteArray): ByteArray {
    val c = Cipher.getInstance("AES/ECB/NoPadding")
    c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"))
    return c.doFinal(data)
}
/** Dekompresi zlib (format zlib, bukan raw deflate). */
internal fun zlibTiup(data: ByteArray, ukuranHarap: Int): ByteArray {
    val inf = Inflater(false)
    inf.setInput(data)
    val out = ByteArrayOutputStream()
    val buf = ByteArray(65536)
    while (!inf.finished()) {
        val n = inf.inflate(buf)
        if (n == 0) {
            if (inf.needsInput() || inf.needsDictionary()) break
        } else out.write(buf, 0, n)
        if (ukuranHarap > 0 && out.size() > ukuranHarap) break
    }
    inf.end()
    return out.toByteArray()
}


/**
 * Pembaca keluarga PUBGM Global — port setia pak_extract.py
 * (riset 4 Des 2026, terbukti 457/457 + 83/83 + 3/3 entri).
 * Kunci indeks TIDAK disimpan di aplikasi: ia dipulihkan dari
 * seksi info enkripsi di dalam pak itu sendiri (RSA-OAEP-like
 * unwrap), lalu dibuktikan oleh gerbang SHA-1 indeks footer.
 * Modulus RSA adalah konstanta FORMAT keluarga ini (dipulihkan
 * riset dari kode game yang terbit; tercatat di FINDINGS) —
 * pemindaian membuktikan modulus TIDAK muncul sebagai byte
 * berurutan di libUE4.so (lihat notes.md push132).
 */
object UePubgmPak {
    private val RSA_MODULUS_V8_12 = longArrayOf(
        0x4947DCB8, 0x82249FE4, 0x4AB61FF3, 0xDB8DD9D8, 0x1C064F31, 0xBF715B7D, 0x9B37070B, 0x7E203326,
        0x333500FB, 0xE16ECA0A, 0x827C91AD, 0xB7C62888, 0x9BA9F443, 0xEEF9355B, 0xA835BF18, 0x788EF0DE,
        0x88A3DB39, 0x03EB8774, 0x1DB2FD34, 0x8C2FCA41, 0x307B93BA, 0xEED719E4, 0x032874E7, 0x7B8ADEDA,
        0x2338B67C, 0xB2FE1633, 0xC64FCC57, 0x2739D5ED, 0x9ECCC4C1, 0x986F6AFC, 0x919E4595, 0xF05F8AC3,
        0xE1740E7B, 0x563928ED, 0xE27E3734, 0x05F8FC0A, 0xEB3EFED3, 0xCF479509, 0x87650B89, 0x1610E226,
        0xD9C44E3A, 0x84B81D1C, 0xCC883563, 0x958EFF24, 0xBF59C716, 0x168C216C, 0x38B46F67, 0x66412A80,
        0x639B16D0, 0xFD0BE5A3, 0xFB42581E, 0xD67D38AB, 0x6C76C0A3, 0xB9CF4FDF, 0xBECCF2BE, 0x484774F1,
        0xBE32FD84, 0xB6EC11CF, 0x6C669881, 0x0CC7750B, 0xA2EBBE06, 0xEE243E53, 0x85CADD42, 0x492BC90C)
    private val RSA_MODULUS_V13P = longArrayOf(
        0x736ABCE4, 0x56A3C0AD, 0xBD72AB7A, 0xE9BCEAC9, 0x8572AC07, 0xC27D4C7C, 0xCC9BBE81, 0x7973EA5E,
        0xDB963CE8, 0x99760C2C, 0x93EE19F2, 0x54E1118D, 0xEF7324E9, 0xDE0D59C3, 0x0F236465, 0xA0945901,
        0xE4EA9EA0, 0x9D9C195B, 0x33278401, 0xADB5690A, 0x8B960277, 0x221A7AB2, 0xD3583108, 0x6CED4999,
        0x78E21F5E, 0x0E5B0D79, 0x9E80CB77, 0xF14DEB45, 0x7B114208, 0x5822B411, 0xF638F09D, 0x52BF804E,
        0xAAEC6899, 0x06E8311A, 0x012BF7B2, 0xB4116C0C, 0x691C456D, 0xDC06D4E1, 0x740555E5, 0x71A8F7C3,
        0x0D6C21A6, 0xE6063E4D, 0xC8F2610F, 0xF54333BB, 0x425DD6C6, 0x9E4B2374, 0x5DE411EA, 0xABC1666C,
        0xD759F54B, 0x9A85B4FA, 0x499E1F9D, 0x233C1ECA, 0x82D4BF7F, 0x212D952D, 0xF4780E1F, 0xC3347B8A,
        0xED6072A0, 0xE78C180D, 0xADE909BD, 0x6D238505, 0xE9A6249A, 0x9831B719, 0x504050EF, 0xCBE8B9F2)
    private val SM4_SALTS = arrayOf(
        "Q0hVTKey\$as*1ZFlQCiA", "eb691efea914241317a8", "xG2qW5lP7lV2iN5fN5pG",
        "xT1cJ6dL5wC0kK1rB4dK", "qC4jS5bZ6fL5xE6nD4zA", "gD4jQ2aL3bS3lC3xT0iW",
        "xU1yQ8wE9zY3gZ3bT5aE", "uQ3cO2dX7xY4xU7gH7iS", "gW1fR0jK6wQ4oN0oK1kZ",
        "aJ4pV7iZ7pU4wP2aC2cZ", "cX6jT3cM2oT3vK0kJ1qN", "iT2vS0cS6yT6cZ1sE1lO",
        "hM1pH9iY8wM9hT4lN5uJ", "kG6bC8jK0fL0dE4sH4mL", "dB6lB3vE0eZ8wM8rI0aC",
        "tP7sP7nI9rA2vQ4cV5yQ", "aT0cL1yN4pT3sZ7eM2vY", "uV6fU8fC9zN3mP5dH8mN",
        "rT6aQ6oZ1yM0gO5tO1aN", "jU5bH7lQ0fM9hK2kI0oF", "iQ0eM0mJ7uT0kV6kL5zY",
        "wD2rP3lP9xF4mE1eC5jS", "rG0lR2rZ5vM6mW5lM1rR", "fO3kW1fE6eD0pU1kY7xK",
        "nE1jQ6qK5tW7rM8iD5vV", "cR0hW3gJ7cA1fJ9uR0kV", "iK3bV6wA7jP8aN8iI9nP")
    private val DYN_SALTS = arrayOf(
        "edbcba1dc6b11068b44a", "4fdf06dd5830dea4a927", "92bd3c6ca58d471b03df",
        "5267814520c2b1904294", "f31085d8cefbf7e4adaf", "589df0f2a3203ef9b9cc",
        "354d3b38e8e518477d8c", "b57b1eeeed9d590e4692", "2cbdd9c8cc6d20867fa2",
        "d47158ca2923a75af7ef", "2a1138b5e375c7c9101a", "c9347da5d7111fe9f1d9",
        "8e74503f8a94724dbb08", "0259d21abd4adf59ca05", "18ca7d8e7b13f4760404",
        "e9528dbafe091b886af5", "d6860287a330f9a92210", "751a5feeb49616d1cceb",
        "6955d9dfab070681d752", "068b4cfc607fa13a1ffb", "4fb7a2e36b9d156b79f8",
        "44e497e008d6789f2dbf", "0dc887496bb94080f2c4", "032a5c6c206b96db376a",
        "e4bb6ceb363e5841d946", "06d780b85eade141e5fd", "a6a915cd11add12a94e9",
        "5967e403b057bc02a8a9", "87bae21ce1a1631ad6c9", "14f8efdb5552af690d44",
        "9477ecd3fee28c7d2a34", "b4ecef20999b7ccb205e", "ec7c6575fc2a54caeb0d",
        "afa22d65c9f5a95f0f73", "e5901d4631734da09feb", "e31c6f4e994cb4330504",
        "df473da3aa9b5704ce73", "46e490567d02cdb312b3", "f838b560ec26d4ba67fd",
        "0137997eb869c94efc0e", "64be433e9a4d06947800", "c9ee4765f8e9ec35b0e7",
        "56eed0401753d9e5ee86", "5412cc837199fa08d229", "48750e47caff0540e2ee",
        "ec7f2df1f109a7f1d681", "d27f14b0749eb8cc2eff", "88317eb67e4a875f319e")

    const val COMP_NONE = 0; const val COMP_ZLIB = 1; const val COMP_ZSTD = 6
    const val COMP_OODLE = 7; const val COMP_ZSTDDICT = 8

    private class Mentah(
        val hash: ByteArray, val offset: Long, val ukuran: Long, val metode: Int,
        val ukuranKomp: Long, val blok: List<LongArray>, val ukuranBlok: Long,
        val terenkripsi: Boolean, val flag: Int, val idKunci: Int,
    )

    private fun rsaUnpad(g: ByteArray): ByteArray? {
        if (g.size < 43 || g[0] != 0.toByte()) return null
        val fh = g.copyOfRange(1, 21)
        val lh = g.copyOfRange(21, g.size)
        val h1 = sha1Ue(lh)
        for (i in 0..19) fh[i] = (fh[i].toInt() xor h1[i].toInt()).toByte()
        val h2 = sha1Ue(fh)
        for (i in lh.indices) lh[i] = (lh[i].toInt() xor h2[i % 20].toInt()).toByte()
        if (!sha1Ue(ByteArray(20)).contentEquals(lh.copyOfRange(0, 20))) return null
        var idx = 0
        while (idx < lh.size - 20 && lh[20 + idx] == 0.toByte()) idx++
        if (idx >= lh.size - 20 || lh[20 + idx] != 1.toByte()) return null
        return lh.copyOfRange(20 + idx + 1, lh.size)
    }

    /** Pulihkan kunci/IV 32 byte dari blob RSA 256 byte di seksi info enkripsi pak. */
    fun pulihkanRsa(blob: ByteArray, versi: Int): ByteArray? {
        val words = if (versi >= 13) RSA_MODULUS_V13P else RSA_MODULUS_V8_12
        val modBytes = ByteArray(words.size * 4)
        for (i in words.indices) {
            val w = words[i]
            modBytes[i * 4] = (w and 0xFF).toByte()
            modBytes[i * 4 + 1] = ((w shr 8) and 0xFF).toByte()
            modBytes[i * 4 + 2] = ((w shr 16) and 0xFF).toByte()
            modBytes[i * 4 + 3] = ((w shr 24) and 0xFF).toByte()
        }
        val n = java.math.BigInteger(1, modBytes)
        val m = java.math.BigInteger(1, blob.reversedArray())
        val r = m.modPow(java.math.BigInteger.valueOf(0x10001), n)
        var rb = r.toByteArray()
        // BigInteger bisa memberi byte tanda di depan; samakan dengan int.to_bytes Python (tanpa tanda, panjang minimal)
        if (rb.size > 1 && rb[0] == 0.toByte()) rb = rb.copyOfRange(1, rb.size)
        return rsaUnpad(rb.reversedArray())
    }

    /** Byte modulus RSA keluarga ini (untuk pemindaian penemuan di biner game). */
    fun modulusBytes(versi: Int): ByteArray {
        val words = if (versi >= 13) RSA_MODULUS_V13P else RSA_MODULUS_V8_12
        val out = ByteArray(words.size * 4)
        for (i in words.indices) {
            val w = words[i]
            out[i * 4] = (w and 0xFF).toByte()
            out[i * 4 + 1] = ((w shr 8) and 0xFF).toByte()
            out[i * 4 + 2] = ((w shr 16) and 0xFF).toByte()
            out[i * 4 + 3] = ((w shr 24) and 0xFF).toByte()
        }
        return out
    }

    /** Info footer sesudah de-obfuskasi ZUC. */
    class InfoFooter(
        val versi: Int, val indeksOffset: Long, val indeksUkuran: Long,
        val indeksTerenkripsi: Boolean, val hashIndeks: ByteArray, val padding: Int,
    )

    fun bacaFooter(data: ByteArray): InfoFooter {
        require(data.size >= 45) { "berkas terlalu kecil untuk footer pak" }
        val hdr = data.copyOfRange(data.size - 45, data.size)
        val c = UeCursor(hdr)
        val bEncRaw = c.u8()
        val magic = c.u32()
        require(magic == UeSniff.MAGIC_PUBGM) { "magic bukan keluarga PUBGM: 0x${magic.toString(16)}" }
        val versi = c.i32()
        val ihash = c.bytes(20)
        var isize = c.i64(); var ioff = c.i64()
        val hk = UeZuc.headerKeys()
        ioff = ioff xor ((hk[0] shl 32) or hk[1])
        isize = isize xor ((hk[10] shl 32) or hk[11])
        var benc = bEncRaw
        if (versi > 4) benc = benc xor (hk[3] and 0xFF).toInt()
        if (versi >= 6) {
            val cc = UeCursor(ihash)
            val kata = LongArray(5) { cc.u32() xor hk[4 + it] }
            val out = java.io.ByteArrayOutputStream()
            for (w in kata) for (i in 0..3) out.write(((w shr (8 * i)) and 0xFF).toInt())
            System.arraycopy(out.toByteArray(), 0, ihash, 0, 20)
        }
        val padding = if (versi <= 8) 0 else if (versi < 12) 8 else 28
        return InfoFooter(versi, ioff, isize, benc == 1, ihash, padding)
    }

    /** Buka pak keluarga PUBGM: pulihkan kunci dari pak sendiri, gerbang SHA-1, parse indeks + nama. */
    fun buka(data: ByteArray): UePakHasil {
        val f = bacaFooter(data)
        val catatan = ArrayList<String>()
        var kunciHex: String? = null
        var indeks = data.copyOfRange(f.indeksOffset.toInt(), (f.indeksOffset + f.indeksUkuran).toInt())
        if (f.indeksTerenkripsi) {
            if (f.versi >= 8) {
                val offInfo = data.size - (45 + f.padding + 0x300)
                val kb = data.copyOfRange(offInfo, offInfo + 256)
                val ib = data.copyOfRange(offInfo + 256, offInfo + 512)
                val key = pulihkanRsa(kb, f.versi) ?: throw IllegalStateException("pemulihan RSA kunci indeks gagal")
                val iv = pulihkanRsa(ib, f.versi) ?: throw IllegalStateException("pemulihan RSA IV indeks gagal")
                require(key.size == 32 && iv.size == 32) { "kunci/IV indeks bukan 32 byte" }
                kunciHex = key.hexUe()
                var dec = aesCbcDekripsi(key, iv.copyOfRange(0, 16), indeks)
                val pad = dec[dec.size - 1].toInt() and 0xFF
                if (pad in 1..16 && dec.copyOfRange(dec.size - pad, dec.size).all { (it.toInt() and 0xFF) == pad }) {
                    dec = dec.copyOfRange(0, dec.size - pad)
                }
                indeks = dec
            } else {
                indeks = ByteArray(indeks.size) { (indeks[it].toInt() xor 0x79).toByte() }
            }
        }
        if (!sha1Ue(indeks).contentEquals(f.hashIndeks)) {
            throw IllegalStateException("SHA-1 indeks tidak cocok dengan footer — dekripsi indeks gagal")
        }
        catatan.add("Gerbang SHA-1 indeks: LOLOS")

        // Parse indeks: mount + cacah + entri mentah.
        val c = UeCursor(indeks)
        val mpl = c.i32()
        val mountRaw = c.bytes(mpl)
        val isMini = mpl > 10
        val mount = if (isMini) mountRaw.copyOfRange(9, mountRaw.size) else mountRaw
        val mountStr = String(mount, Charsets.UTF_8)
        val jumlah = c.i32()
        val mentah = ArrayList<Mentah>(jumlah)
        repeat(jumlah) {
            val hash = c.bytes(20)
            val offset = c.i64(); val ukuran = c.i64()
            val metode = c.i32() and 0x0F
            val ukuranKomp = c.i64()
            c.lewati(1)
            c.lewati(20) // hash isi
            val blok = ArrayList<LongArray>()
            if (metode != COMP_NONE) {
                val nb = c.i32()
                repeat(nb) { val s = c.i64(); val e = c.i64(); blok.add(longArrayOf(s, e)) }
            }
            var ukuranBlok = 0L; var terenkripsi = false
            if (f.versi >= 3) { ukuranBlok = c.u32(); terenkripsi = c.u8() == 1 }
            var flag = 0; if (f.versi >= 12) flag = c.i32()
            var idKunci = -1; if (f.versi >= 14) idKunci = c.i32()
            mentah.add(Mentah(hash, offset, ukuran, metode, ukuranKomp, blok, ukuranBlok, terenkripsi, flag, idKunci))
        }
        val akhirEntri = c.pos

        // Seksi teks direktori -> nama penuh per entri.
        val nama = arrayOfNulls<String>(jumlah)
        var ts: ByteArray
        if (akhirEntri < indeks.size) {
            ts = indeks.copyOfRange(akhirEntri, indeks.size)
        } else {
            val off = (f.indeksOffset + akhirEntri).toInt()
            val sz = UeCursor(data, off).i64().toInt()
            ts = data.copyOfRange(off + 8, off + 8 + sz)
        }
        run {
            val t = UeCursor(ts)
            val totalDir = t.i64()
            val mountPrefix = if (isMini) mountStr else ""
            var d = 0L
            while (d < totalDir) {
                val nl = t.i32(); val dname = t.bytes(nl)
                val fcount = t.i64()
                var k = 0L
                while (k < fcount) {
                    val fnl = t.i32()
                    val fn: String
                    if (fnl < 0) {
                        val n = -fnl; fn = String(t.bytes(n * 2), Charsets.UTF_16LE)
                    } else {
                        fn = String(t.bytes(fnl), Charsets.UTF_8)
                    }
                    var didx = t.i32(); if (didx < 0) didx = didx.inv()
                    val bersih = { s: String -> s.replace("\u0000", "").trimEnd('\r', '\n') }
                    val full = bersih(mountPrefix + String(dname, Charsets.UTF_8)) + bersih(fn)
                    if (didx in 0 until jumlah) nama[didx] = full
                    k++
                }
                d++
            }
        }

        // Entri kamus ZSTD (metode 8) di ekor dibuang dari daftar, persis referensi.
        var daftarMentah = mentah
        var daftarNama = nama
        if (mentah.any { it.metode == COMP_ZSTDDICT }) {
            val last = mentah.last()
            if (last.ukuranKomp == last.ukuran && last.ukuran >= 8 && last.offset > 0) {
                catatan.add("Entri terakhir adalah kamus ZSTD — dikeluarkan dari daftar entri")
                daftarMentah = ArrayList(mentah.dropLast(1))
                daftarNama = nama.copyOf(nama.size - 1)
            }
        }

        val namaMetode = mapOf(0 to "None", 1 to "Zlib", 6 to "Zstd", 7 to "Oodle", 8 to "ZstdDict")
        val entri = daftarMentah.mapIndexed { i, m ->
            UeEntriPak(i, daftarNama.getOrNull(i), m.offset, m.ukuran, m.ukuranKomp, m.metode,
                namaMetode[m.metode] ?: "Metode${m.metode}", m.terenkripsi, m.flag, m.idKunci, m.blok, m.ukuranBlok)
        }
        val isiOffset = if (f.versi > 10) 0L else 0x4AL
        return UePakHasil(UeKeluargaPak.PUBGM, f.versi, mountStr, f.indeksTerenkripsi, kunciHex, entri, catatan) { e ->
            ekstrakEntri(data, f.versi, isiOffset, e)
        }
    }

    private fun metodeBlok(versi: Int, e: UeEntriPak): String {
        if (versi < 10 || e.flagEnkripsi == 1 || (e.flagEnkripsi == 0 && e.metodeKompresi == COMP_NONE)) return "XOR"
        if (versi in 10..11 || e.flagEnkripsi == 2 || e.flagEnkripsi == 4 || (e.flagEnkripsi and 32) == 32) return "SM4"
        if (e.flagEnkripsi == 16 && versi >= 13) return "SP"
        if (versi >= 14 && (e.flagEnkripsi - 17) in 0..2) return "DYN"
        return "UNKNOWN"
    }

    private fun kunciSm4(e: UeEntriPak): ByteArray {
        val flag = e.flagEnkripsi
        val salt: String = when (flag) {
            0, 2 -> SM4_SALTS[0]
            4 -> SM4_SALTS[1]
            else -> {
                val kidx = flag - 31
                require(kidx >= 0 && kidx < SM4_SALTS.size - 2) { "indeks salt SM4 di luar jangkauan untuk flag $flag" }
                SM4_SALTS[2 + kidx] + flag.toString()
            }
        }
        var base = (e.nama ?: "").substringAfterLast('/')
        val titik = base.lastIndexOf('.')
        if (titik >= 0) base = base.substring(0, titik)
        val md = MessageDigest.getInstance("SHA-1")
        md.update(base.lowercase().toByteArray(Charsets.UTF_8))
        md.update(salt.toByteArray(Charsets.UTF_8))
        return md.digest().copyOfRange(0, 16)
    }

    private fun kunciDyn(e: UeEntriPak): ByteArray {
        val idx = e.idKunciEnkripsi and 0xFFFFFF
        require(idx < DYN_SALTS.size) { "indeks kunci dinamis $idx di luar jangkauan" }
        return sha1Ue(DYN_SALTS[idx].toByteArray(Charsets.UTF_8)).copyOfRange(0, 16)
    }

    private fun dekripsiBlok(versi: Int, e: UeEntriPak, buf: ByteArray): ByteArray {
        return when (val m = metodeBlok(versi, e)) {
            "XOR" -> ByteArray(buf.size) { (buf[it].toInt() xor 0x79).toByte() }
            "SP" -> dekripsiSp(buf)
            "SM4" -> UeSm4Pubgm.dekripsi(buf, kunciSm4(e))
            "DYN" -> {
                require(e.flagEnkripsi == 17) { "flag dinamis ${e.flagEnkripsi} belum diterapkan" }
                UeSm4Pubgm.dekripsi(buf, kunciDyn(e))
            }
            else -> throw IllegalStateException("metode enkripsi blok tidak dikenal untuk flag ${e.flagEnkripsi} ($m)")
        }
    }

    private fun dekripsiSp(bufIn: ByteArray): ByteArray {
        val b = bufIn.copyOf()
        val size = b.size
        if (size < 8) return b
        val kunci = intArrayOf(0xE5, 0x5B, 0x4E, 0xD1)
        b[0] = (b[0].toInt() xor kunci[(size + 0) and 3]).toByte()
        b[1] = (b[1].toInt() xor kunci[(size + 1) and 3]).toByte()
        b[2] = (b[2].toInt() xor kunci[(size + 2) and 3]).toByte()
        b[3] = (b[3].toInt() xor kunci[(size - 1) and 3]).toByte()
        val kata = size / 4
        fun kataDi(i: Int): Int {
            var v = 0; for (j in 0..3) v = v or ((b[i * 4 + j].toInt() and 0xFF) shl (8 * j)); return v
        }
        fun tulisKata(i: Int, v: Int) { for (j in 0..3) b[i * 4 + j] = ((v shr (8 * j)) and 0xFF).toByte() }
        var prev = kataDi(0)
        for (i in 1 until kata) {
            val w = kataDi(i) xor prev
            tulisKata(i, w)
            prev = w
        }
        return b
    }

    /** Urutan baca blok: permutasi LCG ala C++ int32 untuk blok SM4/DYN terenkripsi (persis referensi). */
    private fun urutanBlok(versi: Int, e: UeEntriPak): List<Int> {
        val n = e.blok.size
        val identitas = (0 until n).toList()
        if (n < 2 || !e.terenkripsi) return identitas
        val m = metodeBlok(versi, e)
        if (m != "SM4" && !(m == "DYN" && e.flagEnkripsi == 17)) return identitas
        val indices = ArrayList<Int>()
        var seed = n // int32
        while (indices.size < n) {
            seed = 0x41C64E6D * seed + 12345 // overflow Int = semantik int32 C++
            val q = seed / 65536 // pembagian Int Kotlin memotong ke nol, sama seperti C++
            val idx = (((q.toLong() and 0xFFFFFFFFL) % 0x7FFF) % n).toInt()
            if (idx !in indices) indices.add(idx)
        }
        val inv = IntArray(n)
        for (i in 0 until n) inv[i] = indices.indexOf(i)
        return inv.toList()
    }

    private fun ekstrakEntri(data: ByteArray, versi: Int, isiOffset: Long, e: UeEntriPak): ByteArray {
        if (e.metodeKompresi == COMP_NONE) {
            val mulai = (e.offset + isiOffset).toInt()
            var buf = data.copyOfRange(mulai, mulai + e.ukuran.toInt())
            if (e.terenkripsi) buf = dekripsiBlok(versi, e, buf)
            return buf
        }
        val out = ByteArrayOutputStream()
        val urutan = urutanBlok(versi, e)
        for (posKeluar in e.blok.indices) {
            val (s, en) = e.blok[urutan[posKeluar]]
            val bsz = en - s
            val baca = if (e.terenkripsi) ((bsz + 15) and -16L) else bsz
            var buf = data.copyOfRange(s.toInt(), (s + baca).toInt())
            if (e.terenkripsi) buf = dekripsiBlok(versi, e, buf)
            buf = buf.copyOfRange(0, bsz.toInt())
            val harap = minOf(e.ukuran - out.size(), e.ukuranBlok).toInt()
            out.write(dekompresi(e, buf, harap))
        }
        return out.toByteArray()
    }

    private fun dekompresi(e: UeEntriPak, chunk: ByteArray, harap: Int): ByteArray {
        return when (e.metodeKompresi) {
            COMP_ZLIB -> zlibTiup(chunk, harap)
            COMP_ZSTD, COMP_ZSTDDICT -> throw IllegalStateException(
                "kompresi ZSTD: indeks terbaca penuh, tetapi dekompresi ZSTD tidak ada di modul murni ini " +
                    "(di aplikasi, jalur PUBG lama memakainya lewat Rust) — entri '${e.nama}' tidak diekstrak di sini")
            COMP_OODLE -> throw IllegalStateException("kompresi Oodle tidak didukung")
            else -> throw IllegalStateException("metode kompresi ${e.metodeKompresi} tidak dikenal")
        }
    }
}


/**
 * Pembaca pak STANDAR Epic (UE4/UE5 umum, bukan PUBG):
 * footer FPakInfo (magic 0x5A6F12E1), indeks klasik
 * (versi <= 9: peta nama -> FPakEntry) dan indeks modern
 * (versi 10/11: entri terkode + FullDirectoryIndex).
 * Indeks terenkripsi dibuka dengan kunci AES-256 yang
 * DIBUKTIKAN pemanggil lewat hash SHA-1 indeks di footer
 * (lihat [UeDiscovery.buktikanKunci]) — tanpa bukti, indeks
 * terenkripsi tidak dibuka dan alasannya dinyatakan.
 */
object UeStdPak {
    class InfoFooter(
        val versi: Int, val indeksOffset: Long, val indeksUkuran: Long,
        val indeksTerenkripsi: Boolean, val hashIndeks: ByteArray,
        val guidKunci: ByteArray, val metodeKompresi: List<String>,
    )

    fun bacaFooter(data: ByteArray): InfoFooter {
        val pos = UeSniff.posisiMagicStandar(data)
        require(pos >= 17) { "footer pak standar tidak ditemukan dari isi berkas" }
        // FPakInfo: guid kunci 16 byte + bEncryptedIndex 1 byte tepat
        // sebelum magic; versi/offset/ukuran/hash sesudahnya.
        val c = UeCursor(data, pos - 17)
        val guid = c.bytes(16)
        val benc = c.u8() == 1
        require(c.u32() == UeSniff.MAGIC_STANDAR) { "magic footer tidak cocok" }
        val versi = c.i32()
        val off = c.i64(); val size = c.i64()
        val hash = c.bytes(20)
        val metode = ArrayList<String>()
        if (versi >= 8) {
            // 5 nama metode tetap 32 byte sesudah hash indeks.
            repeat(5) {
                val mentah = c.bytes(32)
                val s = String(mentah, Charsets.UTF_8).trimEnd('\u0000').trim()
                metode.add(s)
            }
        }
        return InfoFooter(versi, off, size, benc, hash, guid, metode)
    }

    /** Dekripsi indeks mentah dengan kunci kandidat (AES-256-CBC, IV nol — skema FPakFile). */
    fun dekripsiIndeksMentah(data: ByteArray, f: InfoFooter, kunci: ByteArray): ByteArray {
        val mentah = data.copyOfRange(f.indeksOffset.toInt(), (f.indeksOffset + f.indeksUkuran).toInt())
        if (!f.indeksTerenkripsi) return mentah
        require(kunci.size == 32) { "kunci indeks harus 32 byte" }
        val selaras = (mentah.size / 16) * 16
        var dec = aesCbcDekripsi(kunci, ByteArray(16), mentah.copyOfRange(0, selaras))
        if (dec.isNotEmpty()) {
            val pad = dec[dec.size - 1].toInt() and 0xFF
            if (pad in 1..16 && dec.copyOfRange(dec.size - pad, dec.size).all { (it.toInt() and 0xFF) == pad }) {
                dec = dec.copyOfRange(0, dec.size - pad)
            }
        }
        return dec
    }

    /** Bukti kunci: SHA-1 indeks terdekripsi == hash footer. */
    fun kunciTerbukti(data: ByteArray, f: InfoFooter, kunci: ByteArray): Boolean {
        if (!f.indeksTerenkripsi) return true
        return try {
            sha1Ue(dekripsiIndeksMentah(data, f, kunci)).contentEquals(f.hashIndeks)
        } catch (e: Exception) { false }
    }

    private fun namaMetode(f: InfoFooter, indeksMetode: Int): String {
        if (indeksMetode == 0) return "None"
        val dariFooter = f.metodeKompresi.getOrNull(indeksMetode - 1)
        if (!dariFooter.isNullOrEmpty()) return dariFooter
        return when (indeksMetode) {
            1 -> "Zlib"; 2 -> "Gzip"; 3 -> "Oodle"; 4 -> "Zstd"; 5 -> "LZ4"
            else -> "Metode$indeksMetode"
        }
    }

    /** Parse satu FPakEntry klasik (tata letak indeks <= 9 dan larik Files di 10/11). */
    private fun parseEntriKlasik(c: UeCursor, versi: Int, idx: Int, nama: String?, f: InfoFooter): UeEntriPak {
        val offset = c.i64()
        val ukuranKomp = c.i64()
        val ukuran = c.i64()
        val metodeIdx = c.i32()
        if (versi < 2) c.i64() // timestamp lama
        c.lewati(20) // hash SHA-1 isi
        val blok = ArrayList<LongArray>()
        var ukuranBlok = 0L
        var terenkripsi = false
        if (versi >= 3) {
            if (metodeIdx != 0) {
                val nb = c.i32()
                repeat(nb) { val s = c.i64(); val e = c.i64(); blok.add(longArrayOf(s, e)) }
            }
            ukuranBlok = c.u32()
            terenkripsi = c.u8() == 1
        }
        return UeEntriPak(idx, nama, offset, ukuran, if (metodeIdx == 0) ukuran else ukuranKomp,
            metodeIdx, namaMetode(f, metodeIdx), terenkripsi, 0, -1, blok, ukuranBlok)
    }

    /** Dekode satu entri terkode (EncodedPakEntries, versi 10/11) mengikuti FPakEntry::DecodePakEntry. */
    private fun dekodeEntriTerkode(c: UeCursor, idx: Int, f: InfoFooter): UeEntriPak {
        val v0 = c.u32()
        val metodeIdx = ((v0 shr 23) and 0x3F).toInt()
        val offset32 = (v0 and (1L shl 31)) != 0L
        val ukuran32 = (v0 and (1L shl 30)) != 0L
        val ukuranKomp32 = (v0 and (1L shl 29)) != 0L
        val terenkripsi = (v0 and (1L shl 22)) != 0L
        val jumlahBlok = (v0 and 0x3FFFFFL).toInt()
        val offset = if (offset32) c.u32() else c.i64()
        val ukuran = if (ukuran32) c.u32() else c.i64()
        var ukuranKomp = ukuran
        if (metodeIdx != 0) ukuranKomp = if (ukuranKomp32) c.u32() else c.i64()
        var ukuranBlok = 0L
        if (jumlahBlok > 1) ukuranBlok = c.u32()
        else if (jumlahBlok == 1) ukuranBlok = if (terenkripsi) ((ukuran + 15) / 16) * 16 else ukuran
        // Susun rentang blok dari offset + ukuran terkompresi.
        val blok = ArrayList<LongArray>()
        if (metodeIdx != 0 && jumlahBlok > 0) {
            var sisaKomp = ukuranKomp
            var sisaMentah = ukuran
            var awal = offset
            for (i in 0 until jumlahBlok) {
                val mentahBlok = minOf(ukuranBlok.takeIf { it > 0 } ?: sisaMentah, sisaMentah)
                var kompBlok = minOf(mentahBlok, sisaKomp)
                if (terenkripsi) kompBlok = ((kompBlok + 15) / 16) * 16
                if (i == jumlahBlok - 1) kompBlok = sisaKomp
                blok.add(longArrayOf(awal, awal + kompBlok))
                awal += kompBlok
                sisaKomp -= kompBlok
                sisaMentah -= mentahBlok
            }
        }
        return UeEntriPak(idx, null, offset, ukuran, ukuranKomp, metodeIdx,
            namaMetode(f, metodeIdx), terenkripsi, 0, -1, blok, ukuranBlok)
    }

    /**
     * Buka pak standar. [kunci] wajib sudah terbukti (atau null
     * bila indeks tidak terenkripsi). Mengembalikan hasil parse;
     * melempar dengan alasan jujur bila indeks tidak bisa dibuka.
     */
    fun buka(data: ByteArray, kunci: ByteArray?): UePakHasil {
        val f = bacaFooter(data)
        val catatan = ArrayList<String>()
        val indeks: ByteArray
        if (f.indeksTerenkripsi) {
            require(kunci != null) { "indeks terenkripsi dan belum ada kunci yang terbukti" }
            require(kunciTerbukti(data, f, kunci)) { "kunci tidak terbukti (SHA-1 indeks tidak cocok)" }
            indeks = dekripsiIndeksMentah(data, f, kunci)
            catatan.add("Indeks terenkripsi AES-256 — kunci TERBUKTI lewat SHA-1 footer")
        } else {
            indeks = data.copyOfRange(f.indeksOffset.toInt(), (f.indeksOffset + f.indeksUkuran).toInt())
            if (!sha1Ue(indeks).contentEquals(f.hashIndeks)) {
                catatan.add("PERINGATAN: SHA-1 indeks polos tidak cocok dengan footer (pak tidak baku?) — parse tetap dicoba")
            } else catatan.add("Gerbang SHA-1 indeks: LOLOS")
        }
        if (f.versi > 11) {
            catatan.add(
                "Versi pak ${f.versi} asing (>11): dicoba tata " +
                    "letak indeks modern terakhir; diterima " +
                    "hanya sejauh bukti struktural indeks ini",
            )
        }
        val c = UeCursor(indeks)
        val mount = c.fstring()
        val jumlah = c.i32()
        val entri = ArrayList<UeEntriPak>()
        if (f.versi <= 9) {
            repeat(jumlah) { i ->
                val nama = c.fstring()
                entri.add(parseEntriKlasik(c, f.versi, i, nama, f))
            }
        } else {
            c.i64() // PathHashSeed
            var fdi: ByteArray? = null
            if (c.u8() == 1) { c.i64(); c.i64(); c.lewati(20) } // PathHashIndex (dilewati; nama dari FDI)
            if (c.u8() == 1) {
                val o = c.i64(); val s = c.i64(); c.lewati(20)
                fdi = data.copyOfRange(o.toInt(), (o + s).toInt())
            }
            val ukuranTerkode = c.i32()
            val terkode = c.bytes(ukuranTerkode)
            val tc = UeCursor(terkode)
            val terbaca = ArrayList<UeEntriPak>()
            var guard = 0
            while (tc.sisa() > 0 && guard < 5_000_000) {
                terbaca.add(dekodeEntriTerkode(tc, terbaca.size, f))
                guard++
            }
            val jumlahFiles = c.i32()
            val filesKlasik = ArrayList<UeEntriPak>()
            repeat(jumlahFiles) { i -> filesKlasik.add(parseEntriKlasik(c, f.versi, i, null, f)) }
            val sumber = if (terbaca.isNotEmpty()) terbaca else filesKlasik
            // Nama dari FullDirectoryIndex.
            val namaPerIdx = HashMap<Int, String>()
            if (fdi != null) {
                val d = UeCursor(fdi)
                val nDir = d.i32()
                repeat(nDir) {
                    val dir = d.fstring()
                    val nFile = d.i32()
                    repeat(nFile) {
                        val fn = d.fstring()
                        val ei = d.i32()
                        namaPerIdx[ei] = dir + fn
                    }
                }
                catatan.add("Nama entri dari FullDirectoryIndex (${namaPerIdx.size} nama)")
            } else {
                catatan.add("Tidak ada FullDirectoryIndex — nama entri tidak tersedia dari indeks modern ini")
            }
            for (e in sumber) entri.add(e.copy(nama = namaPerIdx[e.idx]))
            if (entri.size != jumlah) catatan.add("Cacah indeks menyatakan $jumlah entri; terdekode ${entri.size}")
        }
        return UePakHasil(UeKeluargaPak.STANDAR, f.versi, mount, f.indeksTerenkripsi,
            kunci?.hexUe(), entri, catatan) { e -> ekstrakEntri(data, f, kunci, e) }
    }

    private fun ekstrakEntri(data: ByteArray, f: InfoFooter, kunci: ByteArray?, e: UeEntriPak): ByteArray {
        if (e.metodeKompresi == 0) {
            var buf = data.copyOfRange(e.offset.toInt(), (e.offset + e.ukuran).toInt())
            if (e.terenkripsi) {
                require(kunci != null) { "entri terenkripsi tetapi kunci tidak tersedia" }
                val selaras = (buf.size / 16) * 16
                buf = aesEcbDekripsi(kunci, buf.copyOfRange(0, selaras)) + buf.copyOfRange(selaras, buf.size)
                buf = buf.copyOfRange(0, e.ukuran.toInt())
            }
            return buf
        }
        val out = ByteArrayOutputStream()
        for ((s, en) in e.blok) {
            var buf = data.copyOfRange(s.toInt(), en.toInt())
            if (e.terenkripsi) {
                require(kunci != null) { "entri terenkripsi tetapi kunci tidak tersedia" }
                val selaras = (buf.size / 16) * 16
                buf = aesEcbDekripsi(kunci, buf.copyOfRange(0, selaras)) + buf.copyOfRange(selaras, buf.size)
                buf = buf.copyOfRange(0, minOf(buf.size.toLong(), en - s).toInt())
            }
            val harap = minOf(e.ukuran - out.size(), if (e.ukuranBlok > 0) e.ukuranBlok else e.ukuran).toInt()
            out.write(
                when (e.namaMetodeKompresi.lowercase()) {
                    "zlib" -> zlibTiup(buf, harap)
                    "none" -> buf
                    else -> throw IllegalStateException("kompresi '${e.namaMetodeKompresi}' belum didukung modul murni ini")
                },
            )
        }
        return out.toByteArray()
    }
}

/** Fasad satu pintu: deteksi keluarga dari isi lalu buka. */
object UePak {
    fun buka(data: ByteArray, kunciStandar: ByteArray? = null): UePakHasil {
        return when (val k = UeSniff.deteksi(data)) {
            UeKeluargaPak.PUBGM -> UePubgmPak.buka(data)
            UeKeluargaPak.STANDAR -> UeStdPak.buka(data, kunciStandar)
            UeKeluargaPak.TIDAK_DIKENAL -> throw IllegalArgumentException(
                "isi berkas tidak dikenali sebagai pak Unreal (footer standar maupun keluarga PUBGM tidak ditemukan)")
        }
    }
}
