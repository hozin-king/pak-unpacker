package com.hozinking.pakunpacker

import java.io.RandomAccessFile
import java.util.Locale

/**
 * Logika murni penampil PUBG baca-saja (push99): semua
 * yang bisa diputuskan dari NAMA + angka indeks berkas
 *.pak PUBG Mobile tanpa menyentuh Android dan tanpa
 * membaca isi pak — kategori berkas untuk saringan
 * tampil, saringan daftar (kueri + kategori), cache
 * indeks di cakram, jalur tujuan ekstrak yang aman,
 * README folder hasil ekstrak, pemeriksaan magic
 * footer pak, dan daftar pak di dalam berkas.obb
 * (ZIP) lewat direktori pusatnya.
 *
 * Kelas ini SENGAJA murni (hanya kotlin stdlib +
 * java.io) supaya gerbang JVM bisa mengujinya langsung:
 * pembaca indeks pak yang sebenarnya (dekripsi indeks
 * AES + dekompresi blok) hidup di sisi Android dan
 * memakai hasil logika di sini apa adanya.
 *
 * Penampil ini BACA-SAJA: tidak ada fungsi di sini
 * yang menulis ke berkas pak/obb asal; keluaran tulis
 * hanya cache indeks, salinan cadangan root di cache
 * aplikasi (push100, untuk pak yang proses aplikasi
 * tidak bisa buka langsung), dan hasil ekstrak salinan
 * (dekripsi + dekompresi) ke folder Pak TOOL.
 *
 * push101 menambah logika murni ronde-2: mode urutan
 * daftar entri ([urutkan]), kelayakan thumbnail
 * sebaris ([layakThumbnail]), dan catatan jujur
 * pratinjau untuk isi yang bukan teks polos
 * ([catatanPratinjau]: bytecode Lua terkompilasi dan
 * bank suara Wwise).
 */

/** Satu entri indeks pak: nama + angka mentah dari indeks. */
data class PakEntryInfo(
    val idx: Int,
    val name: String,
    val size: Long,
    val compSize: Long,
    val compMethod: Int,
    val encFlag: Int,
    val offset: Long,
    val encrypted: Boolean,
)

/** Kategori tampil entri pak untuk saringan daftar. */
enum class PubgCategory(val label: String) {
    SEMUA("Semua"),
    GAMBAR("Gambar"),
    SUARA("Suara"),
    VIDEO("Video"),
    LUA("Lua"),
    TEKS("Teks & Config"),
    MODEL3D("3D"),
    DATA_UE("Data UE"),
    LAINNYA("Lainnya"),
}

/**
 * Mode urutan daftar entri penampil (push101,
 * perintah Kas 4 Des 13:05 WIB): BAWAAN = urutan
 * indeks pak apa adanya (perilaku sebelum push101);
 * ABJAD = nama A–Z tanpa peduli huruf besar/kecil;
 * TERBESAR/TERKECIL = ukuran berkas menurun/naik.
 * Labelnya persis teks tombol di dialog daftar.
 */
enum class PubgSortMode(val label: String) {
    BAWAAN("Bawaan"),
    ABJAD("Abjad A–Z"),
    TERBESAR("Terbesar dulu"),
    TERKECIL("Terkecil dulu"),
}

/** Satu entri.pak di dalam berkas.obb (ZIP). */
data class ObbPakEntry(
    val name: String,
    /** Offset byte data entri di dalam obb (sesudah header lokal ZIP). */
    val dataOffset: Long,
    /** Ukuran entri sebagaimana tersimpan di obb (ukuran terkompresi ZIP). */
    val size: Long,
    /** Metode ZIP: 0 = STORED (bisa dibaca jendela offset), selain itu terkompresi. */
    val method: Int,
)

object PubgPak {

    // ===== Kategori =====

    private val GAMBAR_EXT = setOf(
        "png", "jpg", "jpeg", "tga", "dds", "bmp", "gif", "webp", "psd", "exr", "hdr",
    )
    private val SUARA_EXT = setOf("wav", "mp3", "ogg", "wma", "bnk", "pck", "wem")
    /** Keluarga ftyp (MP4/MOV) yang bisa diputar MediaPlayer Android. */
    private val VIDEO_EXT = setOf("mp4", "m4v", "mov")
    private val TEKS_EXT = setOf(
        "ini", "cfg", "config", "json", "xml", "txt", "csv", "locres", "md", "log",
    )
    private val DATA_UE_EXT = setOf(
        "uasset", "uexp", "umap", "ubulk", "uptnl", "ushaderbytecode",
    )

    /**
     * Segmen jalur (huruf kecil) yang menandakan aset 3D.
     * "meshs" ikut dimasukkan: folder PUBG memakai ejaan
     * itu (mis. Content/.../Meshs), bukan hanya "meshes".
     */
    private val MODEL3D_SEGMENTS = setOf(
        "mesh", "meshes", "meshs",
        "model", "models",
        "character", "characters",
        "weapon", "weapons",
        "vehicle", "vehicles",
    )

    /** Awalan nama berkas mesh UE yang baku. */
    private val MODEL3D_PREFIXES = listOf("M_PROXY", "SK_", "SM_")

    /** Ekstensi berkas (huruf kecil, tanpa titik); "" bila tidak ada. */
    private fun extensionOf(entryName: String): String {
        val fileName = entryName.substringAfterLast('/')
        val dot = fileName.lastIndexOf('.')
        if (dot < 0 || dot == fileName.length - 1) return ""
        return fileName.substring(dot + 1).lowercase()
    }

    /**
     * Kategori satu entri dari nama/jalurnya. Urutan
     * pemeriksaan (sesuai kesepakatan push99):
     * 1. ekstensi gambar/suara/lua/teks;
     * 2. jalur/nama 3D — SEBELUM Data UE, karena aset
     *  mesh UE berakhiran.uexp/.uasset juga (mis.
     *  M_PROXY_*.uexp di folder Meshs adalah 3D, bukan
     *  Data UE polos);
     * 3. ekstensi Data UE;
     * 4. selainnya LAINNYA.
     */
    fun categoryOf(entryName: String): PubgCategory {
        val ext = extensionOf(entryName)
        when (ext) {
            in GAMBAR_EXT -> return PubgCategory.GAMBAR
            in SUARA_EXT -> return PubgCategory.SUARA
            in VIDEO_EXT -> return PubgCategory.VIDEO
            "lua" -> return PubgCategory.LUA
            in TEKS_EXT -> return PubgCategory.TEKS
        }
        val lower = entryName.lowercase()
        val segments = lower.split('/', '\\')
        if (segments.any { it in MODEL3D_SEGMENTS }) return PubgCategory.MODEL3D
        val fileNameUpper = entryName.substringAfterLast('/').uppercase()
        if (MODEL3D_PREFIXES.any { fileNameUpper.startsWith(it) }) {
            return PubgCategory.MODEL3D
        }
        if (ext in DATA_UE_EXT) return PubgCategory.DATA_UE
        return PubgCategory.LAINNYA
    }

    // ===== Saringan daftar =====

    /**
     * Saring daftar entri: [query] = substring nama
     * tanpa peduli huruf besar/kecil (kosong = semua
     * lolos), [category] SEMUA = semua lolos; keduanya
     * digabung AND. Urutan daftar asal dipertahankan.
     */
    fun filter(
        entries: List<PakEntryInfo>,
        query: String,
        category: PubgCategory,
    ): List<PakEntryInfo> {
        val q = query.lowercase()
        return entries.filter { e ->
            (category == PubgCategory.SEMUA || categoryOf(e.name) == category) &&
                (q.isEmpty() || e.name.lowercase().contains(q))
        }
    }

    // ===== Urutan daftar (push101) =====

    /**
     * Urutkan daftar entri menurut [mode]. Daftar
     * masukan TIDAK diubah; BAWAAN mengembalikan
     * daftar apa adanya (urutan indeks pak). ABJAD
     * membandingkan nama tanpa peduli huruf besar/
     * kecil; nama yang sama persis (atau beda huruf
     * saja) mempertahankan urutan asalnya (pengurutan
     * Kotlin stabil). TERBESAR/TERKECIL mengurutkan
     * menurut ukuran; ukuran yang SAMA dipecahkan
     * menurut indeks pak menaik ([PakEntryInfo.idx])
     * supaya hasilnya deterministik dan tidak
     * bergantung pada urutan masukan.
     *
     * Pemanggil menerapkan ini pada hasil [filter]
     * SEBELUM batas tampil 300, jadi "Terbesar dulu"
     * menampilkan entri terbesar dari hasil saringan,
     * bukan dari potongan tampilan.
     */
    fun urutkan(
        entries: List<PakEntryInfo>,
        mode: PubgSortMode,
    ): List<PakEntryInfo> =
        when (mode) {
            PubgSortMode.BAWAAN -> entries
            PubgSortMode.ABJAD -> entries.sortedWith(
                compareBy(String.CASE_INSENSITIVE_ORDER) { it.name },
            )
            PubgSortMode.TERBESAR -> entries.sortedWith(
                compareByDescending<PakEntryInfo> { it.size }
                    .thenBy { it.idx },
            )
            PubgSortMode.TERKECIL -> entries.sortedWith(
                compareBy<PakEntryInfo> { it.size }
                    .thenBy { it.idx },
            )
        }

    /**
     * (push121) Dahulukan kecocokan PERSIS kueri cari
     * ke paling atas daftar (perintah Kas 5 Des
     * 11:12 WIB — cari entri lewat id): entri yang
     * NAMA BERKASNYA (segmen terakhir jalur) sama
     * persis dengan [query] — dengan atau tanpa
     * ekstensinya, tanpa peduli huruf — dipindah ke
     * depan, urutan relatif semua entri lain tidak
     * berubah (stabil). Dipakai pemanggil SESUDAH
     * [urutkan] dan SEBELUM batas tampil 300, supaya
     * entri ber-id persis tidak tenggelam di batas
     * tampil. Kueri kosong / tanpa kecocokan persis
     * -> daftar dikembalikan apa adanya.
     */
    fun dahulukanPersis(
        entries: List<PakEntryInfo>,
        query: String,
    ): List<PakEntryInfo> {
        val q = query.trim().lowercase()
        if (q.isEmpty()) return entries
        val persis = ArrayList<PakEntryInfo>()
        val lain = ArrayList<PakEntryInfo>(entries.size)
        for (e in entries) {
            val berkas = e.name.substringAfterLast('/')
                .substringAfterLast('\\').lowercase()
            val tanpaEkstensi = berkas.substringBeforeLast(
                '.', berkas,
            )
            if (berkas == q || tanpaEkstensi == q) {
                persis.add(e)
            } else {
                lain.add(e)
            }
        }
        if (persis.isEmpty()) return entries
        return persis + lain
    }

    /**
     * (push121) Jalur relatif hasil ekspor WAV untuk
     * satu entri pak: sama dengan jalur relatif
     * ekstrak mentahnya ([destRelativePath]) tetapi
     * ekstensi segmen terakhir diganti ".wav"
     * ("Content/WwiseAudio/123.wem" ->
     * "Content/WwiseAudio/123.wav"). Segmen tanpa
     * ekstensi mendapat imbuhan ".wav".
     */
    fun jalurWavDariRel(rel: String): String {
        val seg = rel.substringAfterLast('/')
        val induk = rel.substringBeforeLast('/', "")
        val titik = seg.lastIndexOf('.')
        val stem = if (titik > 0) seg.substring(0, titik) else seg
        val nama = "$stem.wav"
        return if (induk.isEmpty()) nama else "$induk/$nama"
    }

    // ===== Cache indeks =====

    /**
     * Isi cache indeks yang berhasil dibaca kembali.
     * Didefinisikan di dalam object supaya jelas milik
     * jalur cache PubgPak; alias tingkat atas di bawah
     * object membuat nama pendek CacheData ikut bisa
     * dipakai pemanggil.
     */
    data class CacheData(
        val pakSize: Long,
        val pakMtime: Long,
        val version: Int,
        val mount: String,
        val entries: List<PakEntryInfo>,
    )

    private const val CACHE_MAGIC = "PUBGPAK-CACHE"
    private const val CACHE_FORMAT = "1"

    /**
     * Serialisasi indeks ke teks cache: baris pertama
     * header TSV "PUBGPAK-CACHE\t1\t<pakSize>\t<pakMtime>
     * \t<version>\t<mount>", lalu satu baris TSV per
     * entri persis urutan field [PakEntryInfo] dengan
     * encrypted sebagai 1/0 (8 field per baris entri).
     * Nama entri ditulis apa adanya — nama yang memuat
     * '\t'/'\n' akan membuat cache-nya sendiri tidak
     * bisa dibaca kembali (parse gagal-aman), bukan
     * merusak cache lain.
     */
    fun serializeCache(
        pakSize: Long,
        pakMtime: Long,
        version: Int,
        mount: String,
        entries: List<PakEntryInfo>,
    ): String {
        val sb = StringBuilder()
        sb.append(CACHE_MAGIC).append('\t').append(CACHE_FORMAT)
            .append('\t').append(pakSize)
            .append('\t').append(pakMtime)
            .append('\t').append(version)
            .append('\t').append(mount)
            .append('\n')
        for (e in entries) {
            sb.append(e.idx).append('\t')
                .append(e.name).append('\t')
                .append(e.size).append('\t')
                .append(e.compSize).append('\t')
                .append(e.compMethod).append('\t')
                .append(e.encFlag).append('\t')
                .append(e.offset).append('\t')
                .append(if (e.encrypted) '1' else '0')
                .append('\n')
        }
        return sb.toString()
    }

    /**
     * Baca kembali teks cache dari [serializeCache].
     * Fail-closed: header salah, jumlah field satu
     * baris entri tidak persis 8 (jumlah field
     * [PakEntryInfo]), angka tidak terbaca, atau nilai
     * encrypted bukan 0/1 → SELURUH cache null, tidak
     * pernah melempar. Baris kosong di ekor (dari '\n'
     * penutup) ditoleransi.
     *
     * CATATAN keputusan: naskah tugas push99 menyebut
     * "jumlah field != 9", tetapi [PakEntryInfo] hanya
     * mempunyai 8 field dan baris serialisasi ditulis
     * persis urutan field itu — supaya round-trip
     * serialize→parse identik, pemeriksaan di sini
     * memakai 8. Bila format kelak ditambah satu field,
     * naikkan CACHE_FORMAT dan angka ini bersama-sama.
     */
    fun parseCache(text: String): CacheData? {
        try {
            val lines = text.split('\n')
                .map { it.trimEnd('\r') }
                .dropLastWhile { it.isEmpty() }
            if (lines.isEmpty()) return null
            val head = lines[0].split('\t')
            if (head.size != 6) return null
            if (head[0] != CACHE_MAGIC || head[1] != CACHE_FORMAT) return null
            val pakSize = head[2].toLongOrNull() ?: return null
            val pakMtime = head[3].toLongOrNull() ?: return null
            val version = head[4].toIntOrNull() ?: return null
            val mount = head[5]
            val entries = ArrayList<PakEntryInfo>(lines.size - 1)
            for (i in 1 until lines.size) {
                val f = lines[i].split('\t')
                if (f.size != 8) return null
                val encrypted = when (f[7]) {
                    "0" -> false
                    "1" -> true
                    else -> return null
                }
                entries += PakEntryInfo(
                    idx = f[0].toIntOrNull() ?: return null,
                    name = f[1],
                    size = f[2].toLongOrNull() ?: return null,
                    compSize = f[3].toLongOrNull() ?: return null,
                    compMethod = f[4].toIntOrNull() ?: return null,
                    encFlag = f[5].toIntOrNull() ?: return null,
                    offset = f[6].toLongOrNull() ?: return null,
                    encrypted = encrypted,
                )
            }
            return CacheData(pakSize, pakMtime, version, mount, entries)
        } catch (e: Exception) {
            return null
        }
    }

    /** Karakter nama berkas yang aman; selainnya diganti '_'. */
    private val UNSAFE_NAME_CHARS = Regex("[^A-Za-z0-9._-]")

    /**
     * Nama berkas cache untuk satu pak: [pakId] dibuat
     * aman (karakter di luar [A-Za-z0-9._-] → '_') lalu
     * "__" + ukuran + "_" + mtime + ".txt", supaya cache
     * pak yang berubah ukuran/mtime tidak tertukar.
     */
    fun cacheFileName(pakId: String, size: Long, mtime: Long): String =
        pakId.replace(UNSAFE_NAME_CHARS, "_") + "__" + size + "_" + mtime + ".txt"

    // ===== Cadangan buka lewat root (push100) =====
    //
    // Pak di folder Saved/Paks game lain (Android/data/...)
    // bisa DIDAFTAR lewat root tetapi TIDAK bisa dibuka
    // langsung oleh proses aplikasi (kejadian perangkat
    // Kas 4 Des 12:04 WIB: map_formallivik_4.6.0.21525.pak
    // terdaftar, gagal dibuka; pak di dalam OBB — yang
    // prosesnya bisa membuka berkas OBB-nya — normal).
    // Cadangannya: salin berkas ke cache aplikasi LEWAT
    // ROOT per rentang (dd), lalu buka salinannya dengan
    // jalur fd biasa. Logika keputusan + mesin salinnya
    // murni di sini supaya teruji gerbang JVM; pembaca
    // rentang sebenarnya (RootHelper.readRange) dan
    // penyaluran fd-nya hidup di sisi Android.

    /**
     * Batas ukuran salinan cadangan root: 512 MiB. Pak
     * folder Saved/Paks teratestasi jauh di bawah ini
     * (terbesar 198 MB); di atas batas, cadangan DITOLAK
     * (fail-closed) — menyalin berkas raksasa memperlambat
     * buka dan menghabiskan cache. Pak 805 MB yang dikenal
     * hidup di dalam OBB dan TIDAK lewat jalur ini (OBB
     * dibuka langsung sebagai jendela offset).
     */
    const val BATAS_SALIN_ROOT: Long = 512L * 1024 * 1024

    /**
     * Ukuran satu rentang baca root: 4 MiB — satu proses
     * dd per rentang (198 MB ≈ 50 panggilan), memori yang
     * hidup pada satu saat hanya satu rentang.
     */
    const val UKURAN_RENTANG_ROOT: Int = 4 * 1024 * 1024

    /** Keputusan jalur cadangan sesudah buka langsung gagal. */
    enum class KeputusanCadangan {
        /** Salin lewat root lalu buka salinannya. */
        SALIN_ROOT,

        /** Root tidak tersedia — tidak ada cadangan. */
        TANPA_ROOT,

        /** Berkas melewati BATAS_SALIN_ROOT — ditolak. */
        TERLALU_BESAR,
    }

    /**
     * Keputusan cadangan murni: tanpa root tidak ada
     * cadangan; di atas batas salinan ditolak; selain itu
     * salin lewat root.
     */
    fun keputusanCadangan(rootTersedia: Boolean, ukuran: Long): KeputusanCadangan =
        when {
            !rootTersedia -> KeputusanCadangan.TANPA_ROOT
            ukuran > BATAS_SALIN_ROOT -> KeputusanCadangan.TERLALU_BESAR
            else -> KeputusanCadangan.SALIN_ROOT
        }

    /**
     * Nama berkas salinan lokal satu pak di folder
     * cache aplikasi: pola kunci yang sama dengan
     * [cacheFileName] (id aman + ukuran + mtime) supaya
     * salinan pak yang berubah tidak tertukar.
     */
    fun copyFileName(pakId: String, size: Long, mtime: Long): String =
        pakId.replace(UNSAFE_NAME_CHARS, "_") + "__" + size + "_" + mtime + ".pak"

    /**
     * Mesin salin rentang: salin tepat [totalSize] byte
     * dari [bacaRentang] ke [tulis], rentang demi rentang
     * berurutan selebar [ukuranRentang] (rentang terakhir
     * bisa lebih pendek). False — dan salinan HARUS
     * dibuang pemanggil — bila: ukuran/panjang tidak sah,
     * satu rentang gagal dibaca (null), atau satu rentang
     * mengembalikan jumlah byte yang tidak persis diminta
     * (berkas berubah di tengah salin / baca pendek).
     * Tidak ada byte yang ditulis untuk rentang yang
     * gagal, dan tidak ada rentang sesudah kegagalan yang
     * diminta. (push113) [batal] diperiksa di SETIAP
     * rentang: bila menyala, salin berhenti di rentang
     * itu dan mengembalikan false — titik aman terdekat
     * untuk pembatalan penyalinan berkas raksasa (dulu
     * loop ini tidak punya periksa batal sama sekali,
     * jadi Batalkan pada popup "Menyalin pak lewat
     * root…" menunggu seluruh salinan selesai).
     */
    fun salinRentang(
        totalSize: Long,
        ukuranRentang: Int,
        bacaRentang: (offset: Long, panjang: Int) -> ByteArray?,
        tulis: (ByteArray) -> Unit,
        batal: () -> Boolean = { false },
    ): Boolean {
        if (totalSize < 0 || ukuranRentang <= 0) return false
        var offset = 0L
        while (offset < totalSize) {
            if (batal()) return false
            val ingin = minOf(ukuranRentang.toLong(), totalSize - offset).toInt()
            val data = bacaRentang(offset, ingin) ?: return false
            if (data.size != ingin) return false
            tulis(data)
            offset += ingin
        }
        return true
    }

    // ===== Thumbnail sebaris + catatan pratinjau (push101) =====

    /**
     * Batas ukuran entri untuk thumbnail sebaris
     * daftar entri: 32 MiB. Di atas ini biaya ekstrak
     * + dekode per baris tidak sebanding dengan
     * gambar kecil yang dihasilkan, jadi barisnya
     * cukup memakai ikon umum (perintah Kas: penampil
     * tidak boleh lag/berat). Batas ini menakar ukuran
     * entri TERDEKOMPRESI dari indeks (field size),
     * bukan ukuran di dalam pak.
     */
    const val BATAS_THUMBNAIL: Long = 32L * 1024 * 1024

    /**
     * Ekstensi gambar yang benar-benar bisa didekode
     * pemirsa gambar Android (BitmapFactory) — himpunan
     * bagian dari kategori GAMBAR: tga/dds/psd/exr/hdr
     * memang berkategori Gambar tetapi BitmapFactory
     * tidak bisa membacanya (pratinjau penuhnya pun
     * melaporkan "format tidak didukung"), jadi mereka
     * tidak layak thumbnail.
     */
    private val THUMBNAIL_EXT = setOf(
        "png", "jpg", "jpeg", "gif", "bmp", "webp",
    )

    /**
     * Apakah baris daftar entri ini layak dimuati
     * thumbnail langsung: kategorinya GAMBAR,
     * ekstensinya bisa didekode BitmapFactory, dan
     * ukurannya di dalam (0, [BATAS_THUMBNAIL]].
     * Aset UE mentah (.uasset/.uexp/.ubulk) tidak
     * pernah layak: mereka berkategori Data UE/3D dan
     * ekstensinya bukan gambar dekode.
     */
    fun layakThumbnail(entry: PakEntryInfo): Boolean =
        categoryOf(entry.name) == PubgCategory.GAMBAR &&
            extensionOf(entry.name) in THUMBNAIL_EXT &&
            entry.size > 0L && entry.size <= BATAS_THUMBNAIL

    /** Kepala bytecode Lua 5.3 terkompilasi: ESC "LuaS". */
    private val LUA_BYTECODE_MAGIC =
        byteArrayOf(0x1B, 'L'.code.toByte(), 'u'.code.toByte(),
            'a'.code.toByte(), 'S'.code.toByte())

    /**
     * Ekstensi yang walau lolos ke pratinjau teks tetap
     * selalu biner: "res" = berkas sumber daya ICU
     * (data lokalisasi mesin, mis. berkas lang/zh.res
     * di folder icudt) — tidak pernah teks polos.
     */
    private val EKSTENSI_SELALU_BINER = setOf("res")

    /**
     * Apakah isi yang diarahkan ke pratinjau teks ini
     * sebenarnya BINER (push101, kejadian perangkat
     * Kas 4 Des 13:11 WIB: zh.res ICU tertuang sebagai
     * teks sampah). Pemeriksaan murah atas [awalan]
     * (potongan pertama berkas saja):
     * - ekstensi selalu-biner ([EKSTENSI_SELALU_BINER])
     *  → biner, isi tidak perlu diperiksa;
     * - byte NUL di mana pun → biner (teks polos tidak
     *  memuat NUL);
     * - sekuens UTF-8 tidak sah (awal rune di luar
     *  jangkauan, lanjutan hilang/rusak, overlong,
     *  surogat) → biner; rune multibyte yang TERPOTONG
     *  persis di ujung potongan dianggap netral (bisa
     *  jadi teks yang kebetulan terbelah di batas
     *  baca), bukan bukti biner;
     * - karakter kontrol mentah (di luar \t \n \r)
     *  lebih dari 30% dari total rune pada sampel
     *  ≥ 10 rune → biner.
     * Teks UTF-8 sah — termasuk aksara multibyte
     * (CJK dan sebagainya) — tidak pernah terdeteksi
     * biner oleh aturan ini.
     */
    fun tampaknyaBiner(entryName: String, awalan: ByteArray): Boolean {
        if (extensionOf(entryName) in EKSTENSI_SELALU_BINER) return true
        var i = 0
        var total = 0
        var kontrol = 0
        while (i < awalan.size) {
            val b = awalan[i].toInt() and 0xFF
            when {
                b == 0x00 -> return true
                b < 0x80 -> {
                    if ((b < 0x20 && b != 0x09 && b != 0x0A && b != 0x0D) ||
                        b == 0x7F
                    ) {
                        kontrol++
                    }
                    total++
                    i++
                }
                b in 0xC2..0xDF -> {
                    // Rune 2 byte: satu lanjutan wajib.
                    if (i + 1 >= awalan.size) break
                    val b2 = awalan[i + 1].toInt() and 0xFF
                    if (b2 !in 0x80..0xBF) return true
                    total++
                    i += 2
                }
                b in 0xE0..0xEF -> {
                    // Rune 3 byte: dua lanjutan wajib; byte
                    // kedua dibatasi untuk E0 (anti-overlong)
                    // dan ED (anti-surogat).
                    if (i + 2 >= awalan.size) break
                    val b2 = awalan[i + 1].toInt() and 0xFF
                    val b3 = awalan[i + 2].toInt() and 0xFF
                    val b2ok = when (b) {
                        0xE0 -> b2 in 0xA0..0xBF
                        0xED -> b2 in 0x80..0x9F
                        else -> b2 in 0x80..0xBF
                    }
                    if (!b2ok || b3 !in 0x80..0xBF) return true
                    total++
                    i += 3
                }
                b in 0xF0..0xF4 -> {
                    // Rune 4 byte: tiga lanjutan wajib; byte
                    // kedua dibatasi untuk F0 (anti-overlong)
                    // dan F4 (batas Unicode).
                    if (i + 3 >= awalan.size) break
                    val b2 = awalan[i + 1].toInt() and 0xFF
                    val b3 = awalan[i + 2].toInt() and 0xFF
                    val b4 = awalan[i + 3].toInt() and 0xFF
                    val b2ok = when (b) {
                        0xF0 -> b2 in 0x90..0xBF
                        0xF4 -> b2 in 0x80..0x8F
                        else -> b2 in 0x80..0xBF
                    }
                    if (!b2ok || b3 !in 0x80..0xBF || b4 !in 0x80..0xBF) {
                        return true
                    }
                    total++
                    i += 4
                }
                // 0x80..0xC1 (lanjutan yatim / overlong) dan
                // 0xF5..0xFF tidak pernah sah sebagai awal rune.
                else -> return true
            }
        }
        return total >= 10 && kontrol * 10 > total * 3
    }

    /**
     * Apakah [awalan] berkepala bytecode Lua 5.3
     * terkompilasi ([LUA_BYTECODE_MAGIC]). Pemanggil
     * pratinjau memakai ini untuk membedakan catatan
     * yang mendahului tuangan teks (bytecode Lua)
     * dari catatan yang menggantikannya (biner murni).
     */
    fun adalahBytecodeLua(awalan: ByteArray?): Boolean =
        awalan != null && awalan.size >= LUA_BYTECODE_MAGIC.size &&
            LUA_BYTECODE_MAGIC.indices.all { awalan[it] == LUA_BYTECODE_MAGIC[it] }

    /**
     * Apakah [awalan] berkepala video MP4 (kotak ftyp
     * pada offset 4). Didelegasikan ke modul media umum
     * [VideoMp4] — push110: entri .mp4 (mis. MoviesPak)
     * sebelumnya tertukar dengan data ICU oleh detektor
     * biner umum karena tidak ada pemeriksaan ini.
     */
    fun adalahVideoMp4(awalan: ByteArray?): Boolean =
        VideoMp4.adalahMp4(awalan)

    /** Video menurut nama (ekstensi keluarga ftyp) ATAU tanda tangan isi. */
    fun adalahVideo(entryName: String, awalan: ByteArray?): Boolean =
        extensionOf(entryName) in VIDEO_EXT || adalahVideoMp4(awalan)

    /**
     * Catatan jujur untuk pratinjau satu entri, atau
     * null bila isinya polos dan tidak perlu catatan:
     * - berkas.bnk = bank suara Wwise — wadah berisi
     *  banyak klip di dalamnya, bukan satu berkas
     *  audio yang bisa diputar langsung (cukup dari
     *  nama; [awalan] tidak dipakai);
     * - berkas.wem = klip audio Wwise — satu klip
     *  berkodek Wwise (Vorbis/ADPCM) yang belum bisa
     *  diputar di aplikasi (juga cukup dari nama);
     * - video MP4 (ekstensi keluarga ftyp ATAU kotak
     *  ftyp di [awalan]) — pemeriksaan push110 yang
     *  mendahului detektor biner, supaya .mp4 tidak
     *  lagi tertukar dengan data ICU;
     * - isi berkepala [LUA_BYTECODE_MAGIC] = bytecode
     *  Lua 5.3 yang sudah dikompilasi, bukan teks
     *  sumber — tampilannya memang biner (dari
     *  [awalan], berapa pun nama berkasnya);
     * - isi yang terdeteksi biner oleh [tampaknyaBiner]
     *  (data terstruktur mesin, mis. sumber daya ICU)
     *  — catatan ini yang ditampilkan MENGGANTIKAN
     *  tuangan teksnya oleh pemanggil.
     * Urutan pemeriksaan penting: bank dari nama dulu,
     * lalu magic Lua (bytecode Lua sendiri memuat NUL
     * dan akan tertangkap detektor biner), terakhir
     * detektor biner umum.
     * Teksnya penjelasan saja; pemanggil yang
     * memutuskan cara menampilkannya.
     */
    fun catatanPratinjau(entryName: String, awalan: ByteArray?): String? {
        if (extensionOf(entryName) == "bnk") {
            // (push110) Bank kini punya penampil sendiri
            // (daftar klip + ekstrak per klip); catatan ini
            // hanya jalan pintas bila rute itu tidak tercapai.
            return "Berkas ini bank suara Wwise (.bnk): wadah yang " +
                "berisi banyak klip suara di dalamnya, bukan satu " +
                "berkas audio utuh. Buka pratinjaunya untuk " +
                "melihat daftar klip dan mengekstraknya satu " +
                "per satu."
        }
        if (adalahVideo(entryName, awalan)) {
            // (push110) Video MP4 dikenali dari ekstensi
            // ATAU kotak ftyp-nya — pemeriksaan ini WAJIB
            // mendahului detektor biner di bawah, yang
            // sebelumnya salah melabeli .mp4 sebagai
            // "data lokalisasi ICU".
            return "Berkas ini video MP4 — isinya data video, " +
                "bukan teks, jadi tidak ditampilkan sebagai " +
                "teks. Putar lewat pratinjau video di aplikasi, " +
                "atau ekstrak berkasnya untuk memutar di " +
                "pemutar lain."
        }
        if (extensionOf(entryName) == "wem") {
            return "Berkas ini klip audio Wwise (.wem) — bisa " +
                "diputar di aplikasi lewat modul decoder " +
                "audio. Ekstrak berkasnya bila ingin memutar " +
                "juga di PC (mis. vgmstream)."
        }
        if (adalahBytecodeLua(awalan)) {
            return "Catatan: berkas ini bytecode Lua 5.3 yang sudah " +
                "dikompilasi, bukan teks sumber Lua — isinya memang " +
                "tampil sebagai biner seperti ini, bukan gagal " +
                "dibaca. Ekstrak berkasnya lalu dekompilasi di PC " +
                "bila ingin membaca kodenya."
        }
        if (tampaknyaBiner(entryName, awalan ?: ByteArray(0))) {
            return "Berkas ini berkas biner (data lokalisasi ICU atau " +
                "data terstruktur mesin sejenis) — bukan teks, jadi " +
                "isinya tidak ditampilkan sebagai teks. Ekstrak " +
                "berkasnya untuk membuka dengan alat yang sesuai " +
                "di PC."
        }
        return null
    }

    // ===== Tampil ukuran =====

    /**
     * Ukuran tampil gaya ringkas: <1024 → "X B", lalu
     * KB/MB/GB/TB dengan satu desimal bertitik
     * (Locale.US — titik desimal, bukan koma, supaya
     * sama di semua locale perangkat). Aplikasi belum
     * mempunyai formatSize bersama (tidak ada di
     * MainActivity), jadi pola wajar ini yang dipakai.
     */
    fun formatSize(bytes: Long): String {
        if (bytes < 1024) return "$bytes B"
        val units = listOf("KB", "MB", "GB", "TB")
        var value = bytes.toDouble()
        var unit = -1
        while (value >= 1024.0 && unit < units.size - 1) {
            value /= 1024.0
            unit++
        }
        return String.format(Locale.US, "%.1f", value) + " " + units[unit]
    }

    // ===== Jalur tujuan ekstrak =====

    /**
     * Jalur relatif aman untuk tujuan ekstrak satu
     * entri, atau null bila tidak aman:
     * - segmen kosong dan segmen "." dibuang;
     * - segmen ".." yang MEMIMPIN dibuang (pola mount
     *  sah berkas mini PUBG: nama indeks diawali
     *  "../../../" sebelum mount point-nya);
     * - ".." di TENGAH → null (keluar dari folder
     *  tujuan tidak pernah diizinkan);
     * - jalur absolut ('/' di depan atau pola drive
     *  "C:") → null;
     * - hasil akhir kosong → null.
     */
    fun destRelativePath(entryName: String): String? {
        if (entryName.isBlank()) return null
        val normalized = entryName.replace('\\', '/')
        if (normalized.startsWith('/')) return null
        if (normalized.length >= 2 && normalized[1] == ':' &&
            normalized[0].isLetter()
        ) return null
        val out = ArrayList<String>()
        var leading = true
        for (seg in normalized.split('/')) {
            when {
                seg.isEmpty() || seg == "." -> Unit
                seg == ".." -> {
                    if (!leading) return null
                    // ".." memimpin = pola mount mini, buang.
                }
                else -> {
                    leading = false
                    out += seg
                }
            }
        }
        if (out.isEmpty()) return null
        return out.joinToString("/")
    }

    // ===== README + nama subfolder =====

    /**
     * Teks README.txt untuk akar folder "Pak TOOL":
     * susunan folder hasil ekstrak + daftar pak dan
     * jumlah entrinya + catatan baca-saja. [paks] =
     * pasangan (nama subfolder/nama pak, jumlah entri).
     */
    fun buildReadme(paks: List<Pair<String, Int>>): String {
        val sb = StringBuilder()
        sb.append("Pak TOOL — Hasil Ekstrak Penampil PUBG (Baca-Saja)\n")
        sb.append("==================================================\n\n")
        sb.append(
            "Folder ini berisi hasil ekstrak berkas .pak PUBG Mobile " +
                "dari penampil baca-saja Save Data Editor.\n\n",
        )
        sb.append("Susunan folder:\n")
        sb.append(
            "- Satu subfolder per berkas pak, dinamai dari nama berkas " +
                "pak-nya (tanpa akhiran .pak).\n",
        )
        sb.append(
            "- Di dalam tiap subfolder, susunan jalur berkas mengikuti " +
                "jalur aslinya di dalam pak.\n\n",
        )
        sb.append("Daftar pak yang diekstrak (${paks.size}):\n")
        if (paks.isEmpty()) {
            sb.append("- (belum ada)\n")
        } else {
            for ((name, count) in paks) {
                sb.append("- ").append(name).append(": ")
                    .append(count).append(" entri\n")
            }
        }
        sb.append("\nCatatan baca-saja:\n")
        sb.append(
            "- Berkas .pak asli TIDAK diubah sama sekali; penampil " +
                "hanya membaca indeks dan isi entri.\n",
        )
        sb.append(
            "- Berkas di folder ini adalah SALINAN hasil dekripsi dan " +
                "dekompresi dari isi pak — mengubahnya tidak memengaruhi " +
                "game.\n",
        )
        return sb.toString()
    }

    /**
     * Nama subfolder tujuan ekstrak untuk satu berkas
     * pak: nama berkas tanpa akhiran.pak (tanpa peduli
     * huruf besar/kecil), karakter tak aman → '_'.
     */
    fun pakStem(pakFileName: String): String {
        var name = pakFileName.substringAfterLast('/')
        if (name.lowercase().endsWith(".pak")) {
            name = name.dropLast(4)
        }
        val safe = name.replace(UNSAFE_NAME_CHARS, "_")
        return safe.ifEmpty { "_" }
    }

    // ===== Footer pak =====

    /**
     * Pemeriksaan cepat magic footer pak: footer
     * minimal 45 byte dan u32 little-endian di offset 1
     * == 0x506E0406 (magic indeks terenkripsi UE untuk
     * keluarga pak PUBG). Footer lebih pendek atau
     * magic meleset → false.
     */
    fun footerMagicOk(footer: ByteArray): Boolean {
        if (footer.size < 45) return false
        val v = (footer[1].toLong() and 0xFF) or
            ((footer[2].toLong() and 0xFF) shl 8) or
            ((footer[3].toLong() and 0xFF) shl 16) or
            ((footer[4].toLong() and 0xFF) shl 24)
        return v == 0x506E0406L
    }
}

/** Nama pendek untuk [PubgPak.CacheData] bagi pemanggil. */
typealias CacheData = PubgPak.CacheData

/**
 * Daftar entri.pak di dalam satu berkas.obb lewat
 * direktori pusat ZIP-nya — TANPA mengekstrak apa pun:
 * cukup membaca EOCD di ekor berkas, direktori pusat,
 * dan header lokal tiap entri.pak untuk menghitung
 * offset datanya. Berkas obb PUBG bisa bergiga-giga,
 * jadi semua baca dilakukan per jendela [RandomAccessFile].
 *
 * Fail-closed: parse gagal → [listPaks] mengembalikan
 * daftar kosong dan [error] terisi pesan penyebabnya
 * (bukan melempar), supaya pemanggil cukup memeriksa
 * keduanya. Sukses → [error] null.
 */
class ObbIndex(private val raf: RandomAccessFile) {

    /** Pesan kegagalan parse terakhir; null bila belum/sudah sukses. */
    var error: String? = null
        private set

    /** (push113) true bila listPaks berhenti karena bendera batal pemanggil. */
    var terbatalkan: Boolean = false
        private set

    private fun u16le(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xFF) or ((b[off + 1].toInt() and 0xFF) shl 8)

    private fun u32le(b: ByteArray, off: Int): Long =
        (b[off].toLong() and 0xFF) or
            ((b[off + 1].toLong() and 0xFF) shl 8) or
            ((b[off + 2].toLong() and 0xFF) shl 16) or
            ((b[off + 3].toLong() and 0xFF) shl 24)

    /**
     * Semua entri bernama *.pak (tanpa peduli huruf)
     * di obb ini, urutan direktori pusat. Hanya entri
     *.pak yang dikembalikan; metode ZIP-nya ikut
     * dilaporkan supaya pemanggil memutuskan sendiri
     * (0/STORED = bisa dibaca per jendela offset).
     */
    fun listPaks(batal: () -> Boolean = { false }): List<ObbPakEntry> {
        error = null
        terbatalkan = false
        try {
            val fileLen = raf.length()
            if (fileLen < 22) {
                error = "Berkas terlalu kecil untuk ZIP/OBB ($fileLen byte)"
                return emptyList()
            }
            // --- Cari EOCD dari ekor: pindai maks 64 KiB + komentar. ---
            val tailSize = minOf(fileLen, 22L + 65535L).toInt()
            val tailStart = fileLen - tailSize
            val tail = ByteArray(tailSize)
            raf.seek(tailStart)
            raf.readFully(tail)
            var eocdPos = -1 // posisi relatif terhadap tailStart
            var i = tailSize - 22
            while (i >= 0) {
                if (u32le(tail, i) == 0x06054b50L) {
                    // Panjang komentar harus persis sisa berkas
                    // sesudah EOCD — membedakan EOCD asli dari
                    // pola byte kebetulan di dalam komentar/data.
                    val commentLen = u16le(tail, i + 20)
                    if (tailStart + i + 22 + commentLen == fileLen) {
                        eocdPos = i
                        break
                    }
                }
                i--
            }
            if (eocdPos < 0) {
                error = "EOCD ZIP tidak ditemukan di ekor berkas"
                return emptyList()
            }
            val totalEntries = u16le(tail, eocdPos + 10)
            val cdSize = u32le(tail, eocdPos + 12)
            val cdOffset = u32le(tail, eocdPos + 16)
            if (totalEntries == 0xFFFF || cdSize == 0xFFFFFFFFL ||
                cdOffset == 0xFFFFFFFFL
            ) {
                error = "ZIP64 belum didukung penampil OBB"
                return emptyList()
            }
            if (cdOffset + cdSize > fileLen) {
                error = "Direktori pusat ZIP di luar berkas"
                return emptyList()
            }
            // --- Baca direktori pusat. ---
            val cd = ByteArray(cdSize.toInt())
            raf.seek(cdOffset)
            raf.readFully(cd)
            val out = ArrayList<ObbPakEntry>()
            var pos = 0
            var seen = 0
            while (pos + 46 <= cd.size && seen < totalEntries) {
                // (push113) Periksa batal per entri
                // direktori pusat: OBB raksasa bisa punya
                // ribuan entri + satu seek per entri .pak;
                // tanpa ini Batalkan menunggu seluruh
                // jalan direktori selesai.
                if (batal()) {
                    terbatalkan = true
                    return out
                }
                if (u32le(cd, pos) != 0x02014b50L) {
                    error = "Tanda tangan entri direktori pusat rusak di $pos"
                    return emptyList()
                }
                val method = u16le(cd, pos + 10)
                val compSize = u32le(cd, pos + 20)
                val nameLen = u16le(cd, pos + 28)
                val extraLen = u16le(cd, pos + 30)
                val commentLen = u16le(cd, pos + 32)
                val localOffset = u32le(cd, pos + 42)
                if (pos + 46 + nameLen > cd.size) {
                    error = "Nama entri direktori pusat terpotong"
                    return emptyList()
                }
                val name = String(cd, pos + 46, nameLen, Charsets.UTF_8)
                if (name.lowercase().endsWith(".pak")) {
                    // Header lokal menentukan panjang nama/ekstra
                    // SEBENARNYA (bisa beda dari direktori pusat).
                    val localHead = ByteArray(30)
                    raf.seek(localOffset)
                    raf.readFully(localHead)
                    if (u32le(localHead, 0) != 0x04034b50L) {
                        error = "Header lokal ZIP rusak untuk $name"
                        return emptyList()
                    }
                    val localNameLen = u16le(localHead, 26)
                    val localExtraLen = u16le(localHead, 28)
                    val dataOffset =
                        localOffset + 30L + localNameLen + localExtraLen
                    out += ObbPakEntry(name, dataOffset, compSize, method)
                }
                pos += 46 + nameLen + extraLen + commentLen
                seen++
            }
            return out
        } catch (e: Exception) {
            error = "Gagal membaca OBB: ${e.message ?: e.javaClass.simpleName}"
            return emptyList()
        }
    }
}
