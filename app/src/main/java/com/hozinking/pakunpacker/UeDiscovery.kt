package com.hozinking.pakunpacker

import java.io.File
import java.io.InputStream
import java.util.Base64

/**
 * Penemuan kunci pak dengan fail-closed proof SHA-1. Kandidat AES tidak pernah
 * dikembalikan sebagai terbukti kecuali dekripsi indeksnya cocok dengan hash footer.
 */
object UeDiscovery {
    data class Kandidat(val kunci: ByteArray, val sumber: String)
    data class Hasil(val keluarga: UeKeluargaPak, val kunci: ByteArray?, val sumberKunci: String?, val terbukti: Boolean, val pesan: String, val jumlahKandidatDiuji: Int)

    private val HEX64 = Regex("(?i)(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")
    private val HEX_SPASI = Regex("(?i)(?:0x)?[0-9a-f]{2}(?:[ ,:;-](?:0x)?[0-9a-f]{2}){31}")
    private val B64_32 = Regex("(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])")

    fun ekstensiLibrary(nama: String): Boolean {
        val n = nama.substringBefore('?').lowercase()
        return n.endsWith(".so") || n.endsWith(".dll") || n.endsWith(".dylib")
    }

    fun hexKeBytes(s: String): ByteArray? {
        val t = s.trim().removePrefix("0x").removePrefix("0X")
        if (t.length % 2 != 0) return null
        return try { ByteArray(t.length / 2) { i -> t.substring(i * 2, i * 2 + 2).toInt(16).toByte() } } catch (_: Exception) { null }
    }

    fun kandidatDariTeks(teks: String, sumber: String): List<Kandidat> {
        val hasil = ArrayList<Kandidat>(); val terlihat = HashSet<String>()
        fun tambah(b: ByteArray?, label: String) { if (b != null && b.size == 32 && terlihat.add(b.hexUe())) hasil.add(Kandidat(b, "$sumber ($label)")) }
        for (m in HEX64.findAll(teks)) tambah(hexKeBytes(m.value), "hex")
        for (m in HEX_SPASI.findAll(teks)) {
            val bersih = m.value.replace(Regex("(?i)0x"), "").replace(Regex("[^0-9a-fA-F]"), "")
            if (bersih.length == 64) tambah(hexKeBytes(bersih), "hex berpisah")
        }
        for (m in B64_32.findAll(teks)) try { tambah(Base64.getDecoder().decode(m.value), "base64") } catch (_: Exception) { }
        return hasil
    }

    fun stringTerbaca(b: ByteArray, minPanjang: Int = 16): List<String> {
        val hasil = ArrayList<String>(); var mulai = -1
        for (i in 0..b.size) {
            val c = if (i < b.size) b[i].toInt() and 0xff else 0
            val terbaca = c in 0x20..0x7e
            if (terbaca && mulai < 0) mulai = i
            if (!terbaca && mulai >= 0) {
                if (i - mulai >= minPanjang) hasil.add(String(b, mulai, i - mulai, Charsets.US_ASCII))
                mulai = -1
            }
        }
        return hasil
    }

    fun kandidatDariBerkas(f: File, batasByte: Long = 64L * 1024 * 1024): List<Kandidat> {
        if (!f.isFile || f.length() > batasByte) return emptyList()
        val bytes = try { f.readBytes() } catch (_: Exception) { return emptyList() }
        val nama = f.name.lowercase()
        val teks = nama.endsWith(".ini") || nama.endsWith(".json") || nama.endsWith(".txt") || nama.endsWith(".xml") || nama.endsWith(".cfg") || nama.endsWith(".usmap")
        val semua = ArrayList<Kandidat>()
        if (teks) semua.addAll(kandidatDariTeks(String(bytes, Charsets.UTF_8), f.name))
        semua.addAll(kandidatDariTeks(stringTerbaca(bytes).joinToString("\n"), f.name))
        return semua.distinctBy { it.kunci.hexUe() }
    }

    fun parseKunciManual(teks: String): ByteArray? {
        kandidatDariTeks(teks, "manual").firstOrNull()?.let { return it.kunci }
        val bersih = teks.trim().replace(Regex("\\\\s"), "")
        if (bersih.length == 64) return hexKeBytes(bersih)
        return null
    }

    fun sniffBerkas(f: File): UeKeluargaPak {
        if (!f.isFile || f.length() < 45) return UeKeluargaPak.TIDAK_DIKENAL
        val raf = try { java.io.RandomAccessFile(f, "r") } catch (_: Exception) { return UeKeluargaPak.TIDAK_DIKENAL }
        raf.use {
            val tailSize = minOf(f.length(), 4096L).toInt(); val tail = ByteArray(tailSize)
            it.seek(f.length() - tailSize); it.readFully(tail)
            return UeSniff.deteksi(tail)
        }
    }

    fun temukanKunci(
        pak: ByteArray,
        sumberKandidat: List<File>,
        kandidatPraPindai: List<NativeKeyScanner.Candidate> = emptyList(),
        streamLibrary: (() -> InputStream)? = null,
        onProof: ((NativeKeyScanner.Candidate, Int, Boolean) -> Unit)? = null,
        onScanProgress: NativeKeyScanner.ProgressListener? = null,
    ): Hasil {
        val keluarga = UeSniff.deteksi(pak)
        return when (keluarga) {
            UeKeluargaPak.PUBGM -> try {
                val hasil = UePubgmPak.buka(pak)
                Hasil(keluarga, hasil.kunciIndeksHex?.let { hexKeBytes(it) }, "di dalam pak itu sendiri (seksi info enkripsi, terbungkus RSA)", true, "Kunci indeks dipulihkan dari pak dan TERBUKTI (SHA-1 indeks cocok)", 0)
            } catch (e: Exception) { Hasil(keluarga, null, null, false, "Pemulihan kunci dari pak gagal: ${e.message}", 0) }
            UeKeluargaPak.STANDAR -> {
                val footer = try { UeStdPak.bacaFooter(pak) } catch (e: Exception) { return Hasil(keluarga, null, null, false, "Footer standar tidak terbaca: ${e.message}", 0) }
                if (!footer.indeksTerenkripsi) Hasil(keluarga, null, null, true, "Indeks tidak terenkripsi — kunci tidak diperlukan", 0)
                else {
                    var diuji = 0; val seen = LinkedHashSet<String>()
                    fun tryKey(key: ByteArray, source: String): Boolean {
                        if (key.size != 32 || !seen.add(key.hexUe())) return false
                        diuji++
                        val proven = UeStdPak.kunciTerbukti(pak, footer, key)
                        onProof?.invoke(NativeKeyScanner.Candidate(key.copyOf(), NativeKeyScanner.Cipher.AES_256, source), diuji, proven)
                        return proven
                    }
                    for (candidate in kandidatPraPindai) if (candidate.cipher == NativeKeyScanner.Cipher.AES_256 && tryKey(candidate.key, candidate.source))
                        return Hasil(keluarga, candidate.key.copyOf(), candidate.source, true, "Kunci ditemukan dan TERBUKTI (SHA-1 indeks cocok)", diuji)
                    for (file in sumberKandidat) {
                        if (ekstensiLibrary(file.name)) {
                            val proven = file.inputStream().use { input -> NativeKeyScanner.scanUntilVerified(input, file.name, onScanProgress) { c -> c.cipher == NativeKeyScanner.Cipher.AES_256 && tryKey(c.key, c.source) } }
                            proven?.let { return Hasil(keluarga, it.key, it.source, true, "Kunci ditemukan dan TERBUKTI (SHA-1 indeks cocok)", diuji) }
                        } else for (candidate in kandidatDariBerkas(file)) if (tryKey(candidate.kunci, candidate.sumber))
                            return Hasil(keluarga, candidate.kunci, candidate.sumber, true, "Kunci ditemukan dan TERBUKTI (SHA-1 indeks cocok)", diuji)
                    }
                    if (streamLibrary != null) {
                        val proven = streamLibrary().use { input -> NativeKeyScanner.scanUntilVerified(input, "selected library", onScanProgress) { c -> c.cipher == NativeKeyScanner.Cipher.AES_256 && tryKey(c.key, c.source) } }
                        proven?.let { return Hasil(keluarga, it.key, it.source, true, "Kunci ditemukan dan TERBUKTI (SHA-1 indeks cocok)", diuji) }
                    }
                    Hasil(keluarga, null, null, false, "Tidak ditemukan: seluruh $diuji kandidat AES-256 dari sumber terpilih diuji; tidak ada yang lolos SHA-1 index. Jalur manual tersedia dan tetap diverifikasi.", diuji)
                }
            }
            UeKeluargaPak.TIDAK_DIKENAL -> Hasil(keluarga, null, null, false, "Isi berkas tidak dikenali sebagai pak Unreal", 0)
        }
    }

    data class HasilBukaPak(val hasil: UePakHasil?, val pesanKunci: String, val dariSimpanan: Boolean, val penemuanDijalankan: Boolean, val simpananDiinvalidasi: Boolean)

    fun bukaPakSimpananDulu(
        pak: ByteArray,
        kunciSimpanan: ByteArray?,
        sumberKandidat: List<File>,
        hapusSimpanan: () -> Unit,
        simpanTerbukti: (ByteArray, String) -> Unit,
        temukan: () -> Hasil = { temukanKunci(pak, sumberKandidat) },
        keyTerbukti: ((ByteArray, String) -> Unit)? = null,
    ): HasilBukaPak {
        var invalidated = false
        fun invalidate() { if (!invalidated) { invalidated = true; try { hapusSimpanan() } catch (_: Exception) { } } }
        fun save(key: ByteArray, message: String) { try { simpanTerbukti(key, message) } catch (_: Exception) { } }
        fun open(key: ByteArray?): UePakHasil? = try { UePak.buka(pak, key) } catch (_: Exception) { null }
        if (kunciSimpanan != null) {
            if (kunciSimpanan.size != 32) invalidate() else if (UeSniff.deteksi(pak) == UeKeluargaPak.STANDAR) {
                val footer = try { UeStdPak.bacaFooter(pak) } catch (_: Exception) { null }
                if (footer != null && !footer.indeksTerenkripsi) {
                    val result = open(kunciSimpanan)
                    if (result != null) return HasilBukaPak(result, "Indeks tidak terenkripsi — kunci simpanan diteruskan untuk entri terenkripsi", true, false, false)
                    invalidate()
                } else if (footer != null && UeStdPak.kunciTerbukti(pak, footer, kunciSimpanan)) {
                    val result = open(kunciSimpanan)
                    val msg = "Kunci simpanan TERBUKTI ulang (SHA-1 indeks cocok) — penemuan ulang dilewati"
                    save(kunciSimpanan, msg); keyTerbukti?.invoke(kunciSimpanan.copyOf(), msg)
                    return HasilBukaPak(result, msg, true, false, false)
                } else invalidate()
            } else if (UeSniff.deteksi(pak) == UeKeluargaPak.PUBGM) {
                val result = open(null)
                val restored = result?.kunciIndeksHex?.let { hexKeBytes(it) }
                if (result != null && restored?.contentEquals(kunciSimpanan) == true) {
                    val msg = "Kunci simpanan terbukti ulang dengan kunci pulihan pak — SHA-1 index cocok"
                    save(kunciSimpanan, msg); keyTerbukti?.invoke(kunciSimpanan.copyOf(), msg)
                    return HasilBukaPak(result, msg, true, false, false)
                }
                if (result == null) invalidate() else if (restored != null) {
                    invalidate(); save(restored, "Kunci dipulihkan dari pak dan terbukti")
                    keyTerbukti?.invoke(restored.copyOf(), "Kunci dipulihkan dari pak dan terbukti")
                    return HasilBukaPak(result, "Kunci simpanan lama dihapus; kunci pulihan pak terbukti disimpan", false, false, true)
                }
            } else invalidate()
        }
        val found = temukan()
        if (found.terbukti && found.kunci != null) { save(found.kunci, found.pesan); keyTerbukti?.invoke(found.kunci.copyOf(), found.pesan) }
        val result = open(found.kunci)
        if (result != null) {
            val restored = result.kunciIndeksHex?.let { hexKeBytes(it) }
            if (restored != null && (found.kunci == null || !restored.contentEquals(found.kunci))) {
                val message = "Kunci dipulihkan dari pak dan TERBUKTI (SHA-1 indeks cocok)"
                save(restored, message); keyTerbukti?.invoke(restored.copyOf(), message)
                return HasilBukaPak(result, message, false, true, invalidated)
            }
        }
        val prefix = if (invalidated) "Simpanan key gagal bukti dan dihapus. " else ""
        return HasilBukaPak(result, prefix + found.pesan, false, true, invalidated)
    }
}
