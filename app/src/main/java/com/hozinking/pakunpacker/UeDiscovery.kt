package com.hozinking.pakunpacker

import java.io.File
import java.io.RandomAccessFile
import java.util.Base64

/**
 * push132 — AUTO-DISCOVERY Unreal (murni): aplikasi mencari
 * dan MEMBUKTIKAN sendiri bahan kunci dari berkas game,
 * tidak diberi tahu per game (aturan Kas 5 Des 2026).
 *
 * Jalur penemuan, berurutan:
 * 1. Keluarga PUBGM: kunci indeks terbungkus RSA DI DALAM
 *    pak itu sendiri — dipulihkan dari pak, dibuktikan
 *    gerbang SHA-1 indeks (di [UePubgmPak.buka]).
 * 2. Pak standar terenkripsi: kandidat kunci AES-256 digali
 *    dari berkas game sendiri (teks konfigurasi .ini/.json/
 *    .txt dan string terbaca di biner .so) — tiap kandidat
 *    DIBUKTIKAN ke pak-nya (SHA-1 indeks terdekripsi ==
 *    hash footer). Tanpa bukti = tidak dipakai, titik.
 * 3. Tidak ketemu: dinyatakan jujur + jalur manual
 *    (pengguna menempel kunci hex/base64) sebagai cadangan
 *    terakhir — kunci manual pun tetap dibuktikan dulu.
 *
 * Pemindaian folder bersifat ISI: berkas dianggap pak bila
 * ekornya lolos [UeSniff], apa pun nama/ekstensinya.
 */
object UeDiscovery {

    data class Kandidat(val kunci: ByteArray, val sumber: String)

    data class Hasil(
        val keluarga: UeKeluargaPak,
        val kunci: ByteArray?,
        val sumberKunci: String?,
        val terbukti: Boolean,
        val pesan: String,
        val jumlahKandidatDiuji: Int,
    )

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
        return try {
            ByteArray(t.length / 2) { i -> t.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        } catch (e: Exception) { null }
    }

    /** Ekstrak kandidat kunci 32 byte dari sepotong teks (konfigurasi / string biner). */
    fun kandidatDariTeks(teks: String, sumber: String): List<Kandidat> {
        val hasil = ArrayList<Kandidat>()
        val terlihat = HashSet<String>()
        fun tambah(b: ByteArray?, label: String) {
            if (b != null && b.size == 32) {
                val h = b.hexUe()
                if (terlihat.add(h)) hasil.add(Kandidat(b, "$sumber ($label)"))
            }
        }
        for (m in HEX64.findAll(teks)) tambah(hexKeBytes(m.value), "hex")
        for (m in HEX_SPASI.findAll(teks)) {
            val bersih = m.value.replace(Regex("(?i)0x"), "").replace(Regex("[^0-9a-fA-F]"), "")
            if (bersih.length == 64) tambah(hexKeBytes(bersih), "hex berpisah")
        }
        for (m in B64_32.findAll(teks)) {
            try {
                tambah(Base64.getDecoder().decode(m.value), "base64")
            } catch (e: Exception) { /* bukan base64 sah */ }
        }
        return hasil
    }

    /** String ASCII terbaca (panjang >= 16) dari biner — bahan galian kandidat ala FModel. */
    fun stringTerbaca(b: ByteArray, minPanjang: Int = 16): List<String> {
        val hasil = ArrayList<String>()
        var mulai = -1
        for (i in b.indices + (b.size)) {
            val c = if (i < b.size) b[i].toInt() and 0xFF else 0
            val terbaca = c in 0x20..0x7E
            if (terbaca && mulai < 0) mulai = i
            if (!terbaca && mulai >= 0) {
                if (i - mulai >= minPanjang) hasil.add(String(b, mulai, i - mulai, Charsets.US_ASCII))
                mulai = -1
            }
        }
        return hasil
    }

    /** Kandidat dari satu berkas: teks dibaca sebagai teks; biner digali string-nya. */
    fun kandidatDariBerkas(f: File, batasByte: Long = 64L * 1024 * 1024): List<Kandidat> {
        if (!f.isFile || f.length() > batasByte) return emptyList()
        val bytes = try { f.readBytes() } catch (e: Exception) { return emptyList() }
        val nama = f.name.lowercase()
        val teksLangsung = nama.endsWith(".ini") || nama.endsWith(".json") || nama.endsWith(".txt") ||
            nama.endsWith(".xml") || nama.endsWith(".cfg") || nama.endsWith(".usmap")
        val semua = ArrayList<Kandidat>()
        if (teksLangsung) {
            semua.addAll(kandidatDariTeks(String(bytes, Charsets.UTF_8), f.name))
        }
        // Biner maupun teks: gali juga lewat string terbaca (kunci sering tertanam sebagai string di .so).
        val gabungan = stringTerbaca(bytes).joinToString("\n")
        semua.addAll(kandidatDariTeks(gabungan, f.name))
        return semua.distinctBy { it.kunci.hexUe() }
    }

    /** Kunci manual dari tempelan pengguna (hex 64 / hex berpisah / base64) — tetap wajib bukti. */
    fun parseKunciManual(teks: String): ByteArray? {
        val t = teks.trim()
        kandidatDariTeks(t, "manual").firstOrNull()?.let { return it.kunci }
        val bersih = t.replace(Regex("\\s"), "")
        if (bersih.length == 64) return hexKeBytes(bersih)
        return null
    }

    /** Sniff keluarga dari ekor berkas di cakram (tanpa memuat seluruh berkas). */
    fun sniffBerkas(f: File): UeKeluargaPak {
        if (!f.isFile || f.length() < 45) return UeKeluargaPak.TIDAK_DIKENAL
        return try {
            RandomAccessFile(f, "r").use { raf ->
                val ambil = minOf(f.length(), 8192L).toInt()
                val buf = ByteArray(ambil)
                raf.seek(f.length() - ambil)
                raf.readFully(buf)
                // Deteksi PUBGM butuh 45 byte terakhir; standar memindai 4096 terakhir — keduanya di dalam buf.
                val ekor = if (ambil > 4096) buf.copyOfRange(ambil - 4096, ambil) else buf
                when {
                    UeSniff.deteksi(buf) == UeKeluargaPak.PUBGM -> UeKeluargaPak.PUBGM
                    UeSniff.posisiMagicStandar(ekor) >= 0 -> UeKeluargaPak.STANDAR
                    else -> UeKeluargaPak.TIDAK_DIKENAL
                }
            }
        } catch (e: Exception) { UeKeluargaPak.TIDAK_DIKENAL }
    }

    /** Semua berkas yang ISINYA pak Unreal di bawah folder (rekursif). */
    fun pindaiFolderPak(akar: File, maksHasil: Int = 512): List<File> {
        val hasil = ArrayList<File>()
        if (!akar.exists()) return hasil
        akar.walkTopDown().maxDepth(24).forEach { f ->
            if (hasil.size >= maksHasil) return@forEach
            if (f.isFile && sniffBerkas(f) != UeKeluargaPak.TIDAK_DIKENAL) hasil.add(f)
        }
        return hasil
    }

    /** Cari modulus RSA keluarga PUBGM di dalam biner (bukti penemuan dari berkas game). */
    fun cariModulusDiBiner(b: ByteArray): Map<Int, Int> {
        val hasil = HashMap<Int, Int>()
        for (versi in intArrayOf(12, 14)) {
            val pola = UePubgmPak.modulusBytes(versi)
            var dari = 0
            while (true) {
                val idx = indeksDari(b, pola, dari)
                if (idx < 0) break
                hasil[versi] = idx
                break
            }
        }
        return hasil
    }

    private fun indeksDari(hay: ByteArray, needle: ByteArray, dari: Int): Int {
        if (needle.isEmpty() || hay.size < needle.size) return -1
        val last = hay.size - needle.size
        var i = maxOf(0, dari)
        while (i <= last) {
            if (hay[i] == needle[0]) {
                var cocok = true
                for (j in 1 until needle.size) if (hay[i + j] != needle[j]) { cocok = false; break }
                if (cocok) return i
            }
            i++
        }
        return -1
    }

    /**
     * Mesin penemuan utama untuk satu pak (byte sudah dimuat):
     * keluarga dideteksi dari isi; kunci dicari + dibuktikan.
     * [sumberKandidat] = berkas-berkas game (konfigurasi, biner)
     * yang digali untuk kandidat kunci standar.
     */
    fun temukanKunci(
        pak: ByteArray,
        sumberKandidat: List<File>,
        kandidatPraPindai: List<NativeKeyScanner.Candidate> = emptyList(),
    ): Hasil {
        val keluarga = UeSniff.deteksi(pak)
        return when (keluarga) {
            UeKeluargaPak.PUBGM -> try {
                val hasil = UePubgmPak.buka(pak)
                Hasil(keluarga, hasil.kunciIndeksHex?.let { hexKeBytes(it) },
                    "di dalam pak itu sendiri (seksi info enkripsi, terbungkus RSA)",
                    true, "Kunci indeks dipulihkan dari pak dan TERBUKTI (SHA-1 indeks cocok)", 0)
            } catch (e: Exception) {
                Hasil(keluarga, null, null, false, "Pemulihan kunci dari pak gagal: ${e.message}", 0)
            }
            UeKeluargaPak.STANDAR -> {
                val f = try { UeStdPak.bacaFooter(pak) } catch (e: Exception) {
                    return Hasil(keluarga, null, null, false, "Footer standar tidak terbaca: ${e.message}", 0)
                }
                if (!f.indeksTerenkripsi) {
                    Hasil(keluarga, null, null, true, "Indeks tidak terenkripsi — kunci tidak diperlukan", 0)
                } else {
                    var diuji = 0
                    val seen = LinkedHashSet<String>()
                    fun tryKey(key: ByteArray, source: String): Boolean {
                        if (key.size != 32) return false // AES-256 only; no proven SM4 validation path.
                        @Suppress("UNUSED_VARIABLE") val candidateSource = source
                        val id = key.hexUe()
                        if (!seen.add(id)) return false
                        diuji++
                        return UeStdPak.kunciTerbukti(pak, f, key)
                    }
                    for (candidate in kandidatPraPindai) {
                        if (candidate.cipher == NativeKeyScanner.Cipher.AES_256 && tryKey(candidate.key, candidate.source)) {
                            return Hasil(keluarga, candidate.key.copyOf(), candidate.source, true,
                                "Kunci ditemukan dan TERBUKTI (SHA-1 indeks cocok)", diuji)
                        }
                    }
                    for (berkas in sumberKandidat) {
                        if (ekstensiLibrary(berkas.name)) {
                            var proof: Kandidat? = null
                            NativeKeyScanner.scan(berkas) { candidate ->
                                if (candidate.cipher != NativeKeyScanner.Cipher.AES_256) true
                                else if (tryKey(candidate.key, candidate.source)) { proof = Kandidat(candidate.key.copyOf(), candidate.source); false }
                                else true
                            }
                            if (proof != null) {
                                val k = proof!!
                                return Hasil(keluarga, k.kunci, k.sumber, true,
                                    "Kunci ditemukan dan TERBUKTI (SHA-1 indeks cocok)", diuji)
                            }
                        } else {
                            for (k in kandidatDariBerkas(berkas)) if (tryKey(k.kunci, k.sumber)) {
                                return Hasil(keluarga, k.kunci, k.sumber, true,
                                    "Kunci ditemukan dan TERBUKTI (SHA-1 indeks cocok)", diuji)
                            }
                        }
                    }
                    Hasil(keluarga, null, null, false,
                        "Tidak ditemukan: $diuji kandidat AES-256 dari sumber terpilih tidak ada yang terbukti. " +
                            "Jalur manual tersedia (tempel kunci AES-256 hex/base64) — tetap dibuktikan sebelum dipakai.",
                        diuji)
                }
            }
            UeKeluargaPak.TIDAK_DIKENAL -> Hasil(keluarga, null, null, false,
                "Isi berkas tidak dikenali sebagai pak Unreal", 0)
        }
    }

    /** Hasil [bukaPakSimpananDulu]: pak terbuka (atau null) +
     * jejak jalur kunci yang dipakai, untuk pesan jujur UI. */
    data class HasilBukaPak(
        val hasil: UePakHasil?,
        val pesanKunci: String,
        val dariSimpanan: Boolean,
        val penemuanDijalankan: Boolean,
        val simpananDiinvalidasi: Boolean,
    )

    /**
     * (push156, celah audit #6) Buka pak dengan kunci SIMPANAN
     * dicoba DULU dan DIBUKTIKAN ke pak ini; penemuan ulang
     * ([temukan]) hanya berjalan bila simpanan tidak ada atau
     * gagal bukti. Urutan lama terbalik (penemuan tiap buka,
     * simpanan hanya cadangan) dan fakta basi tidak pernah
     * dihapus.
     *
     * Bukti per keluarga:
     * - STANDAR indeks terenkripsi: SHA-1 indeks terdekripsi
     *   cocok hash footer ([UeStdPak.kunciTerbukti]), lalu
     *   [UePak.buka] berhasil. Bukti SHA lolos tetapi parse
     *   indeks gagal = kunci terbukti, TIDAK diinvalidasi dan
     *   penemuan tidak dijalankan (kunci lain tidak menolong
     *   parse).
     * - STANDAR indeks polos: bukti kunci ke indeks tidak
     *   berlaku (vacuous) — pak dibuka, kunci simpanan tetap
     *   diteruskan untuk entri terenkripsi bila ada, tidak
     *   diklaim terbukti dan tidak diinvalidasi. Buka gagal
     *   walau indeks polos = pak berubah/rusak -> invalidasi
     *   + penemuan.
     * - PUBGM: kunci pulihan dari pak sendiri (gerbang SHA-1
     *   di [UePubgmPak.buka]) dibandingkan dengan simpanan;
     *   sama = terbukti, beda = basi diinvalidasi dan kunci
     *   pulihan yang terbukti disimpan, tanpa penemuan folder.
     *   Indeks PUBGM polos: simpanan tidak diklaim terbukti
     *   dan tidak diinvalidasi.
     * - Simpanan rusak (bukan 32 byte), keluarga tidak dikenal,
     *   footer tidak terbaca, atau SHA tidak cocok: fakta basi
     *   dihapus lewat [hapusSimpanan], penemuan ulang jalan,
     *   kunci baru yang terbukti disimpan lewat
     *   [simpanTerbukti]. Temuan tanpa bukti tidak pernah
     *   diteruskan ke [simpanTerbukti].
     *
     * Kegagalan callback simpan/hapus tidak menggagalkan buka
     * (basis data temuan adalah cache jalur terbukti, bukan
     * syarat membuka pak).
     */
    fun bukaPakSimpananDulu(
        pak: ByteArray,
        kunciSimpanan: ByteArray?,
        sumberKandidat: List<File>,
        hapusSimpanan: () -> Unit,
        simpanTerbukti: (ByteArray, String) -> Unit,
        temukan: () -> Hasil = { temukanKunci(pak, sumberKandidat) },
    ): HasilBukaPak {
        var diinvalidasi = false
        fun invalidasi() {
            if (diinvalidasi) return
            diinvalidasi = true
            try {
                hapusSimpanan()
            } catch (e: Exception) {
                // penghapusan fakta basi gagal: penemuan tetap jalan
            }
        }
        fun simpan(kunci: ByteArray, pesan: String) {
            try {
                simpanTerbukti(kunci, pesan)
            } catch (e: Exception) {
                // penyimpanan temuan gagal: tidak fatal
            }
        }
        fun cobaBuka(kunci: ByteArray?): UePakHasil? = try {
            UePak.buka(pak, kunci)
        } catch (e: Exception) {
            null
        }

        if (kunciSimpanan != null) {
            if (kunciSimpanan.size != 32) {
                invalidasi()
            } else when (UeSniff.deteksi(pak)) {
                UeKeluargaPak.STANDAR -> {
                    val footer = try {
                        UeStdPak.bacaFooter(pak)
                    } catch (e: Exception) {
                        null
                    }
                    when {
                        footer == null -> invalidasi()
                        !footer.indeksTerenkripsi -> {
                            val hasil = cobaBuka(kunciSimpanan)
                            if (hasil != null) {
                                return HasilBukaPak(
                                    hasil,
                                    "Indeks tidak terenkripsi — " +
                                        "kunci simpanan tidak " +
                                        "perlu dibuktikan ke " +
                                        "indeks (tetap diteruskan " +
                                        "untuk entri terenkripsi " +
                                        "bila ada); penemuan " +
                                        "ulang dilewati",
                                    dariSimpanan = true,
                                    penemuanDijalankan = false,
                                    simpananDiinvalidasi = false,
                                )
                            }
                            invalidasi()
                        }
                        UeStdPak.kunciTerbukti(
                            pak, footer, kunciSimpanan,
                        ) -> {
                            val pesan = "Kunci simpanan " +
                                "TERBUKTI ulang (SHA-1 indeks " +
                                "cocok) — penemuan ulang " +
                                "dilewati"
                            // Bukti lolos: segarkan ikatan
                            // fakta (ukuran+mtime) ke wujud
                            // pak sekarang.
                            simpan(kunciSimpanan, pesan)
                            val hasil = cobaBuka(kunciSimpanan)
                            return HasilBukaPak(
                                hasil,
                                if (hasil != null) {
                                    pesan
                                } else {
                                    pesan + ", tetapi indeks " +
                                        "pak gagal diurai — " +
                                        "kunci tidak " +
                                        "diinvalidasi"
                                },
                                dariSimpanan = true,
                                penemuanDijalankan = false,
                                simpananDiinvalidasi = false,
                            )
                        }
                        else -> invalidasi()
                    }
                }
                UeKeluargaPak.PUBGM -> {
                    val hasil = cobaBuka(null)
                    if (hasil == null) {
                        invalidasi()
                    } else {
                        val pulih = hasil.kunciIndeksHex
                            ?.let { hexKeBytes(it) }
                        when {
                            pulih != null &&
                                pulih.contentEquals(
                                    kunciSimpanan,
                                ) -> {
                                val pesan = "Kunci simpanan " +
                                    "TERBUKTI ulang (sama " +
                                    "dengan kunci pulihan " +
                                    "pak, SHA-1 indeks cocok) " +
                                    "— penemuan ulang dilewati"
                                simpan(kunciSimpanan, pesan)
                                return HasilBukaPak(
                                    hasil, pesan,
                                    dariSimpanan = true,
                                    penemuanDijalankan = false,
                                    simpananDiinvalidasi = false,
                                )
                            }
                            pulih == null &&
                                !hasil.indeksTerenkripsi -> {
                                return HasilBukaPak(
                                    hasil,
                                    "Indeks tidak " +
                                        "terenkripsi — kunci " +
                                        "simpanan tidak perlu " +
                                        "dibuktikan ke indeks; " +
                                        "penemuan ulang dilewati",
                                    dariSimpanan = true,
                                    penemuanDijalankan = false,
                                    simpananDiinvalidasi = false,
                                )
                            }
                            else -> {
                                // Basi: kunci pulihan terbukti
                                // berbeda (atau skema indeks
                                // bukan AES lagi).
                                invalidasi()
                                val pesan = if (pulih != null) {
                                    simpan(
                                        pulih,
                                        "Kunci pulihan dari " +
                                            "pak TERBUKTI " +
                                            "(SHA-1 indeks cocok)",
                                    )
                                    "Kunci simpanan basi — " +
                                        "fakta lama dihapus, " +
                                        "kunci pulihan pak yang " +
                                        "TERBUKTI disimpan"
                                } else {
                                    "Kunci simpanan basi — " +
                                        "fakta lama dihapus"
                                }
                                return HasilBukaPak(
                                    hasil, pesan,
                                    dariSimpanan = false,
                                    penemuanDijalankan = false,
                                    simpananDiinvalidasi = true,
                                )
                            }
                        }
                    }
                }
                UeKeluargaPak.TIDAK_DIKENAL -> invalidasi()
            }
        }

        // Simpanan tidak ada / gagal bukti: penemuan ulang.
        val temuan = temukan()
        if (temuan.terbukti && temuan.kunci != null) {
            simpan(temuan.kunci, temuan.pesan)
        }
        val hasil = cobaBuka(temuan.kunci)
        val awalan = if (diinvalidasi) {
            "Kunci simpanan gagal bukti — fakta basi dihapus, " +
                "penemuan ulang dijalankan. "
        } else {
            ""
        }
        if (hasil != null) {
            // Keluarga PUBGM memulihkan kuncinya di dalam buka;
            // bila penemuan melewatkannya, kunci pulihan yang
            // lolos gerbang SHA-1 tetap terbukti dan disimpan.
            val pulih = hasil.kunciIndeksHex?.let { hexKeBytes(it) }
            if (pulih != null &&
                (temuan.kunci == null ||
                    !pulih.contentEquals(temuan.kunci))
            ) {
                val pesan = "Kunci dipulihkan dari pak dan " +
                    "TERBUKTI (SHA-1 indeks cocok)"
                simpan(pulih, pesan)
                return HasilBukaPak(
                    hasil, awalan + pesan,
                    dariSimpanan = false,
                    penemuanDijalankan = true,
                    simpananDiinvalidasi = diinvalidasi,
                )
            }
        }
        return HasilBukaPak(
            hasil, awalan + temuan.pesan,
            dariSimpanan = false,
            penemuanDijalankan = true,
            simpananDiinvalidasi = diinvalidasi,
        )
    }
}
