package com.hozinking.pakunpacker

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.RandomAccessFile
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Tes logika murni penampil PUBG (push99): kategori
 * dari nama/jalur nyata PUBG, saringan gabungan,
 * round-trip cache indeks + cache rusak gagal-aman,
 * nama berkas cache, jalur tujuan ekstrak, magic
 * footer, format ukuran, dan daftar pak dalam obb
 * (ZIP) contoh yang dibangun di tempat.
 */
class PubgPakTest {

    private fun entry(idx: Int, name: String) = PakEntryInfo(
        idx = idx, name = name, size = 100L + idx, compSize = 50L + idx,
        compMethod = 1, encFlag = 0, offset = 1000L + idx, encrypted = idx % 2 == 0,
    )

    // ===== categoryOf =====

    @Test
    fun categoryOfKnownExamples() {
        // Ikon .uexp di folder Res biasa = Data UE.
        assertEquals(
            PubgCategory.DATA_UE,
            PubgPak.categoryOf("ShadowTrackerExtra/Content/Res/UI/Icon/item_icon.uexp"),
        )
        // M_PROXY .uexp di folder Meshs = 3D (jalur + awalan
        // nama mesh menang SEBELUM Data UE).
        assertEquals(
            PubgCategory.MODEL3D,
            PubgPak.categoryOf("ShadowTrackerExtra/Content/Assets/Meshs/M_PROXY_Rifle.uexp"),
        )
        assertEquals(
            PubgCategory.GAMBAR,
            PubgPak.categoryOf("ShadowTrackerExtra/Content/Res/Texture/logo.png"),
        )
        assertEquals(
            PubgCategory.LUA,
            PubgPak.categoryOf("ShadowTrackerExtra/Content/Script/GameLogic.lua"),
        )
        assertEquals(
            PubgCategory.TEKS,
            PubgPak.categoryOf("ShadowTrackerExtra/Config/DefaultEngine.ini"),
        )
        assertEquals(
            PubgCategory.LAINNYA,
            PubgPak.categoryOf("ShadowTrackerExtra/Content/Data/table.bin"),
        )
        assertEquals(
            PubgCategory.DATA_UE,
            PubgPak.categoryOf("ShadowTrackerExtra/Content/Maps/Erangel.uasset"),
        )
    }

    @Test
    fun categoryOfMoreBranches() {
        assertEquals(
            PubgCategory.SUARA,
            PubgPak.categoryOf("Content/WwiseAudio/event.bnk"),
        )
        // Ekstensi teks menang atas jalur 3D (urutan periksa).
        assertEquals(
            PubgCategory.TEKS,
            PubgPak.categoryOf("Content/Weapon/notes.txt"),
        )
        // Awalan SK_/SM_ tanpa folder 3D pun tetap 3D.
        assertEquals(
            PubgCategory.MODEL3D,
            PubgPak.categoryOf("Content/Props/SK_Chair.uexp"),
        )
        assertEquals(
            PubgCategory.MODEL3D,
            PubgPak.categoryOf("Content/Vehicles/Buggy/body.uasset"),
        )
        // Tanpa ekstensi dan tanpa petunjuk jalur = Lainnya.
        assertEquals(
            PubgCategory.LAINNYA,
            PubgPak.categoryOf("Content/Data/README"),
        )
    }

    @Test
    fun categoryOfWemSuaraDanBukanAudio() {
        // push101-EXT: .wem = klip audio Wwise — keluarga
        // SUARA (sebelumnya jatuh ke LAINNYA, jadi filter
        // SUARA Kas tidak menampilkannya).
        assertEquals(
            PubgCategory.SUARA,
            PubgPak.categoryOf(
                "ShadowTrackerExtra/Content/WwiseAudio/Android/812896654.wem",
            ),
        )
        // .bnk tetap SUARA seperti sebelumnya.
        assertEquals(
            PubgCategory.SUARA,
            PubgPak.categoryOf("Content/WwiseAudio/Android/Cake.bnk"),
        )
        // Ekstensi mirip-suara dari data game BUKAN audio.
        assertEquals(
            PubgCategory.LAINNYA,
            PubgPak.categoryOf("Content/Data/voice.udic"),
        )
        assertEquals(
            PubgCategory.LAINNYA,
            PubgPak.categoryOf("Content/Data/occlusion.occ"),
        )
        assertEquals(
            PubgCategory.LAINNYA,
            PubgPak.categoryOf("Content/Data/spot.Spot"),
        )
        // Filter SUARA memuat .wem + .bnk, membuang sisanya.
        val entries = listOf(
            entry(0, "Content/WwiseAudio/812896654.wem"),
            entry(1, "Content/WwiseAudio/Cake.bnk"),
            entry(2, "Content/Data/voice.udic"),
            entry(3, "Content/Res/logo.png"),
        )
        assertEquals(
            listOf(0, 1),
            PubgPak.filter(entries, "", PubgCategory.SUARA).map { it.idx },
        )
        // Catatan pratinjau .wem tersedia dari nama saja.
        assertTrue(
            PubgPak.catatanPratinjau("Content/WwiseAudio/812896654.wem", null)
                ?.contains(".wem") == true,
        )
    }

    // ===== filter =====

    @Test
    fun filterCombinesQueryAndCategory() {
        val entries = listOf(
            entry(0, "Content/Res/logo.png"),
            entry(1, "Content/Res/LOGO_big.uasset"),
            entry(2, "Content/Script/logo.lua"),
            entry(3, "Content/Data/other.bin"),
        )
        // Kueri saja (tanpa peduli huruf) lintas kategori.
        assertEquals(
            listOf(0, 1, 2),
            PubgPak.filter(entries, "logo", PubgCategory.SEMUA).map { it.idx },
        )
        // Kueri + kategori = AND.
        assertEquals(
            listOf(0),
            PubgPak.filter(entries, "logo", PubgCategory.GAMBAR).map { it.idx },
        )
        assertEquals(
            listOf(2),
            PubgPak.filter(entries, "LOGO", PubgCategory.LUA).map { it.idx },
        )
        // Kategori saja, kueri kosong.
        assertEquals(
            listOf(1),
            PubgPak.filter(entries, "", PubgCategory.DATA_UE).map { it.idx },
        )
        // Tidak ada yang cocok.
        assertTrue(PubgPak.filter(entries, "tidakada", PubgCategory.SEMUA).isEmpty())
    }

    // ===== Cache indeks =====

    @Test
    fun cacheRoundTripIdentical() {
        val entries = listOf(
            entry(0, "ShadowTrackerExtra/Content/a.png"),
            entry(1, "nama aneh dengan spasi & tanda (kurung).uexp"),
            entry(2, "x/y/z.uasset"),
        )
        val text = PubgPak.serializeCache(
            pakSize = 123456789L, pakMtime = 987654321L,
            version = 14, mount = "ShadowTrackerExtra", entries = entries,
        )
        assertTrue(text.startsWith("PUBGPAK-CACHE\t1\t123456789\t987654321\t14\tShadowTrackerExtra\n"))
        val parsed = PubgPak.parseCache(text)
        assertNotNull(parsed)
        assertEquals(
            PubgPak.CacheData(123456789L, 987654321L, 14, "ShadowTrackerExtra", entries),
            parsed,
        )
        // Alias tingkat atas menunjuk tipe yang sama.
        val asAlias: CacheData? = parsed
        assertEquals(parsed, asAlias)
    }

    @Test
    fun cacheCorruptReturnsNull() {
        val good = PubgPak.serializeCache(1L, 2L, 3, "M", listOf(entry(0, "a.png")))
        assertNotNull(PubgPak.parseCache(good))
        // Header rusak / magic salah / versi format lain.
        assertNull(PubgPak.parseCache(""))
        assertNull(PubgPak.parseCache("BUKAN-CACHE\t1\t1\t2\t3\tM\n"))
        assertNull(PubgPak.parseCache(good.replace("PUBGPAK-CACHE", "PUBGPAK-CACHX")))
        assertNull(PubgPak.parseCache(good.replaceFirst("\t1\t", "\t2\t")))
        // Baris entri dengan jumlah field salah → seluruh cache null.
        assertNull(PubgPak.parseCache(good + "1\t2\t3\n"))
        assertNull(PubgPak.parseCache(good.replace("\t100\t", "\t100\t9\t")))
        // Angka rusak dan nilai encrypted di luar 0/1.
        assertNull(PubgPak.parseCache(good.replace("\t100\t", "\tabc\t")))
        assertNull(PubgPak.parseCache(good.dropLast(2) + "7\n"))
    }

    @Test
    fun cacheFileNameIsSafe() {
        assertEquals(
            "game_patch_1_2__123_456.txt",
            PubgPak.cacheFileName("game patch:1/2", 123L, 456L),
        )
        val name = PubgPak.cacheFileName("a/b\\c:d*e?f\"g<h>i|j", 0L, 0L)
        assertFalse(name.contains('/'))
        assertFalse(name.contains('\\'))
        assertFalse(name.contains(':'))
        assertTrue(name.endsWith("__0_0.txt"))
    }

    // ===== destRelativePath =====

    @Test
    fun destRelativePathCases() {
        // Mount normal lolos apa adanya.
        assertEquals(
            "ShadowTrackerExtra/Content/a.png",
            PubgPak.destRelativePath("ShadowTrackerExtra/Content/a.png"),
        )
        // Pola mount mini: ".." memimpin dibuang.
        assertEquals(
            "ShadowTrackerExtra/Content/a.png",
            PubgPak.destRelativePath("../../../ShadowTrackerExtra/Content/a.png"),
        )
        // ".." di tengah ditolak.
        assertNull(PubgPak.destRelativePath("ShadowTrackerExtra/../secret"))
        assertNull(PubgPak.destRelativePath("a/b/../../c"))
        // Absolut dan kosong ditolak; "." dan segmen kosong dibuang.
        assertNull(PubgPak.destRelativePath("/storage/emulated/0/x"))
        assertNull(PubgPak.destRelativePath(""))
        assertNull(PubgPak.destRelativePath("../../../"))
        assertEquals("a/b/c", PubgPak.destRelativePath("a/./b//c"))
    }

    // ===== footerMagicOk =====

    @Test
    fun footerMagicOkPositiveAndNegative() {
        val ok = ByteArray(64)
        // u32 LE 0x506E0406 di offset 1: 06 04 6E 50.
        ok[1] = 0x06; ok[2] = 0x04; ok[3] = 0x6E; ok[4] = 0x50
        assertTrue(PubgPak.footerMagicOk(ok))
        // Tepat 45 byte pun lolos.
        assertTrue(PubgPak.footerMagicOk(ok.copyOf(45)))
        // Magic meleset satu byte → gagal.
        val bad = ok.copyOf()
        bad[4] = 0x51
        assertFalse(PubgPak.footerMagicOk(bad))
        // Terlalu pendek walau awal byte-nya benar → gagal.
        assertFalse(PubgPak.footerMagicOk(ok.copyOf(44)))
        assertFalse(PubgPak.footerMagicOk(ByteArray(0)))
    }

    // ===== formatSize =====

    @Test
    fun formatSizeExamples() {
        assertEquals("0 B", PubgPak.formatSize(0))
        assertEquals("512 B", PubgPak.formatSize(512))
        assertEquals("1023 B", PubgPak.formatSize(1023))
        assertEquals("1.0 KB", PubgPak.formatSize(1024))
        assertEquals("1.5 KB", PubgPak.formatSize(1536))
        assertEquals("1.0 MB", PubgPak.formatSize(1024L * 1024))
        assertEquals("2.5 GB", PubgPak.formatSize((2.5 * 1024 * 1024 * 1024).toLong()))
    }

    // ===== pakStem + buildReadme =====

    @Test
    fun pakStemAndReadme() {
        assertEquals("game_patch_2.5", PubgPak.pakStem("game_patch_2.5.PAK"))
        assertEquals("game_patch_1", PubgPak.pakStem("/Saved/Paks/game patch 1.pak"))
        val readme = PubgPak.buildReadme(listOf("game_patch_1" to 42, "core_patch" to 7))
        assertTrue(readme.contains("game_patch_1"))
        assertTrue(readme.contains("42 entri"))
        assertTrue(readme.contains("core_patch"))
        assertTrue(readme.contains("TIDAK diubah"))
        assertTrue(readme.contains("SALINAN"))
    }

    // ===== ObbIndex =====

    @Test
    fun obbIndexListsOnlyPaksWithDataOffset() {
        val pakBytes = "ISI-PAK-PALSU".toByteArray(Charsets.UTF_8)
        val tmp = File.createTempFile("pubg-obb-test", ".obb")
        try {
            ZipOutputStream(tmp.outputStream().buffered()).use { zip ->
                val e = ZipEntry("main.obb-data/game_patch_1.pak")
                e.method = ZipEntry.STORED
                e.size = pakBytes.size.toLong()
                val crc = CRC32(); crc.update(pakBytes)
                e.crc = crc.value
                zip.putNextEntry(e)
                zip.write(pakBytes)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("catatan.txt"))
                zip.write("bukan pak".toByteArray(Charsets.UTF_8))
                zip.closeEntry()
            }
            RandomAccessFile(tmp, "r").use { raf ->
                val index = ObbIndex(raf)
                val paks = index.listPaks()
                assertNull(index.error)
                assertEquals(1, paks.size)
                assertEquals("main.obb-data/game_patch_1.pak", paks[0].name)
                assertEquals(ZipEntry.STORED, paks[0].method)
                assertEquals(pakBytes.size.toLong(), paks[0].size)
                // dataOffset menunjuk persis ke isi entri (STORED).
                val buf = ByteArray(pakBytes.size)
                raf.seek(paks[0].dataOffset)
                raf.readFully(buf)
                assertEquals("ISI-PAK-PALSU", String(buf, Charsets.UTF_8))
            }
            // Berkas bukan ZIP → daftar kosong + error terisi.
            val junk = File.createTempFile("pubg-obb-junk", ".obb")
            try {
                junk.writeBytes(ByteArray(100) { 0x55 })
                RandomAccessFile(junk, "r").use { raf ->
                    val index = ObbIndex(raf)
                    assertTrue(index.listPaks().isEmpty())
                    assertNotNull(index.error)
                }
            } finally {
                junk.delete()
            }
        } finally {
            tmp.delete()
        }
    }

    // ===== Cadangan buka lewat root (push100) =====

    @Test
    fun keputusanCadanganMatrix() {
        // Tanpa root tidak ada cadangan, berapa pun ukurannya.
        assertEquals(
            PubgPak.KeputusanCadangan.TANPA_ROOT,
            PubgPak.keputusanCadangan(false, 1L),
        )
        assertEquals(
            PubgPak.KeputusanCadangan.TANPA_ROOT,
            PubgPak.keputusanCadangan(false, PubgPak.BATAS_SALIN_ROOT + 1),
        )
        // Di atas batas → ditolak walau root ada.
        assertEquals(
            PubgPak.KeputusanCadangan.TERLALU_BESAR,
            PubgPak.keputusanCadangan(true, PubgPak.BATAS_SALIN_ROOT + 1),
        )
        // Tepat di batas dan ukuran pak folder teratestasi
        // (map_formallivik 197.845.945 byte) → salin root.
        assertEquals(
            PubgPak.KeputusanCadangan.SALIN_ROOT,
            PubgPak.keputusanCadangan(true, PubgPak.BATAS_SALIN_ROOT),
        )
        assertEquals(
            PubgPak.KeputusanCadangan.SALIN_ROOT,
            PubgPak.keputusanCadangan(true, 197_845_945L),
        )
        assertEquals(
            PubgPak.KeputusanCadangan.SALIN_ROOT,
            PubgPak.keputusanCadangan(true, 0L),
        )
    }

    @Test
    fun copyFileNameKeyedBySizeAndMtime() {
        val a = PubgPak.copyFileName("/x/y/map a.pak", 100L, 7L)
        assertEquals(a, PubgPak.copyFileName("/x/y/map a.pak", 100L, 7L))
        assertTrue(a.endsWith(".pak"))
        assertTrue(a.contains("__100_7"))
        // Ukuran / mtime / id berbeda → nama berbeda.
        assertTrue(a != PubgPak.copyFileName("/x/y/map a.pak", 101L, 7L))
        assertTrue(a != PubgPak.copyFileName("/x/y/map a.pak", 100L, 8L))
        assertTrue(a != PubgPak.copyFileName("/x/y/map b.pak", 100L, 7L))
        // Karakter tidak aman dari jalur asli dibersihkan.
        assertFalse(a.contains("/"))
        assertFalse(a.contains(" "))
    }

    /**
     * Fikstur "berkas yang tidak bisa dibuka langsung":
     * byte sumber hanya bisa dijangkau lewat pembaca
     * rentang (peran RootHelper.readRange di perangkat).
     * Mesin salin harus menghasilkan salinan byte-identik,
     * meminta rentang BERURUTAN dari 0 selebar potongan
     * (terakhir lebih pendek), dan tidak meminta apa pun
     * sesudah akhir berkas.
     */
    @Test
    fun salinRentangByteIdentikDanBerurutan() {
        val ukuran = 10L * 1024 * 1024 + 12345L
        val sumber = ByteArray(ukuran.toInt()) { (it * 31 + 7).toByte() }
        // Pembaca rentang di atas larik sumber.
        val diminta = ArrayList<Pair<Long, Int>>()
        val baca: (Long, Int) -> ByteArray? = { off, len ->
            diminta.add(off to len)
            sumber.copyOfRange(off.toInt(), (off + len).toInt())
        }
        val keluar = java.io.ByteArrayOutputStream()
        val ok = PubgPak.salinRentang(
            ukuran, 4 * 1024 * 1024, baca,
            { data -> keluar.write(data) },
        )
        assertTrue(ok)
        assertTrue(sumber.contentEquals(keluar.toByteArray()))
        // 10 MiB + sisa: rentang diminta berurutan selebar
        // potongan; sisa akhir (2 MiB + 12.345 byte) menjadi
        // SATU rentang terakhir yang lebih pendek.
        assertEquals(3, diminta.size)
        assertEquals(0L to (4 * 1024 * 1024), diminta[0])
        assertEquals((4L * 1024 * 1024) to (4 * 1024 * 1024), diminta[1])
        assertEquals((8L * 1024 * 1024) to (2 * 1024 * 1024 + 12345), diminta[2])
    }

    @Test
    fun salinRentangGagalAman() {
        val sumber = ByteArray(1000) { it.toByte() }
        val bacaOk: (Long, Int) -> ByteArray? = { off, len ->
            sumber.copyOfRange(off.toInt(), (off + len).toInt())
        }
        // Rentang kedua gagal (null) → false, dan tidak ada
        // rentang ketiga yang diminta.
        var panggilan = 0
        val bacaGagal: (Long, Int) -> ByteArray? = { off, len ->
            panggilan++
            if (panggilan == 2) null else bacaOk(off, len)
        }
        val keluar = java.io.ByteArrayOutputStream()
        assertFalse(
            PubgPak.salinRentang(1000L, 400, bacaGagal, { data -> keluar.write(data) }),
        )
        assertEquals(2, panggilan)
        // Hanya rentang pertama yang tertulis (400 byte).
        assertEquals(400, keluar.size())
        // Baca pendek di tengah (bukan EOF) → false.
        val bacaPendek: (Long, Int) -> ByteArray? = { off, len ->
            val d = bacaOk(off, len)!!
            if (off == 0L) d else d.copyOf(d.size - 1)
        }
        assertFalse(
            PubgPak.salinRentang(1000L, 400, bacaPendek, { }),
        )
        // Argumen tidak sah → false tanpa memanggil pembaca.
        assertFalse(PubgPak.salinRentang(-1L, 400, bacaOk, { }))
        assertFalse(PubgPak.salinRentang(100L, 0, bacaOk, { }))
        // Ukuran 0 → sukses trivial, pembaca tidak dipanggil.
        var dipanggil = false
        assertTrue(
            PubgPak.salinRentang(0L, 400, { _, _ -> dipanggil = true; null }, { }),
        )
        assertFalse(dipanggil)
    }

    /**
     * Ujung-ke-ujung mesin salin di atas berkas fikstur
     * nyata: sumber ditulis ke cakram, "jalur langsung"
     * disimulasikan tidak tersedia, salinan dibangun hanya
     * dari baca rentang (RandomAccessFile di sini; di
     * perangkat RootHelper.readRange/dd) dan hasilnya
     * harus byte-identik dengan sumber.
     */
    @Test
    fun salinRentangDariBerkasFikstur() {
        val ukuran = 5L * 1024 * 1024 + 999L
        val isi = ByteArray(ukuran.toInt()) { (it * 17 + 3).toByte() }
        val src = File.createTempFile("pubg-fallback-src", ".pak")
        val dst = File.createTempFile("pubg-fallback-dst", ".pak")
        try {
            src.writeBytes(isi)
            val ok = RandomAccessFile(src, "r").use { raf ->
                val out = java.io.FileOutputStream(dst)
                val hasil = PubgPak.salinRentang(
                    ukuran, PubgPak.UKURAN_RENTANG_ROOT,
                    { off, len ->
                        val buf = ByteArray(len)
                        raf.seek(off)
                        var terbaca = 0
                        while (terbaca < len) {
                            val n = raf.read(buf, terbaca, len - terbaca)
                            if (n < 0) break
                            terbaca += n
                        }
                        if (terbaca == len) buf else null
                    },
                    { data -> out.write(data) },
                )
                out.close()
                hasil
            }
            assertTrue(ok)
            assertEquals(ukuran, dst.length())
            assertTrue(isi.contentEquals(dst.readBytes()))
        } finally {
            src.delete()
            dst.delete()
        }
    }

    // ===== Urutan daftar (push101) =====

    private fun entrySized(idx: Int, name: String, size: Long) = PakEntryInfo(
        idx = idx, name = name, size = size, compSize = size / 2,
        compMethod = 1, encFlag = 0, offset = 0L, encrypted = false,
    )

    @Test
    fun urutkanBawaanDanAbjad() {
        val entries = listOf(
            entrySized(0, "Content/b.lua", 10L),
            entrySized(1, "Content/C.lua", 10L),
            entrySized(2, "Content/a.lua", 10L),
        )
        // BAWAAN = urutan masukan (urutan indeks pak) apa adanya.
        assertEquals(
            listOf(0, 1, 2),
            PubgPak.urutkan(entries, PubgSortMode.BAWAAN).map { it.idx },
        )
        // ABJAD tanpa peduli huruf besar/kecil: a < b < C.
        assertEquals(
            listOf(2, 0, 1),
            PubgPak.urutkan(entries, PubgSortMode.ABJAD).map { it.idx },
        )
        // Daftar kosong dan satu entri aman di semua mode.
        assertTrue(PubgPak.urutkan(emptyList(), PubgSortMode.ABJAD).isEmpty())
        assertEquals(
            listOf(0),
            PubgPak.urutkan(listOf(entries[0]), PubgSortMode.TERBESAR)
                .map { it.idx },
        )
    }

    @Test
    fun urutkanAbjadNamaSeriStabil() {
        // Nama yang hanya berbeda huruf besar/kecil dianggap
        // SAMA oleh pembanding ABJAD; urutan asal dipertahankan
        // (pengurutan stabil) — BUKAN dipecahkan menurut indeks.
        val entries = listOf(
            entrySized(5, "Content/Sama.txt", 1L),
            entrySized(2, "Content/SAMA.txt", 1L),
            entrySized(9, "Content/sama.txt", 1L),
        )
        assertEquals(
            listOf(5, 2, 9),
            PubgPak.urutkan(entries, PubgSortMode.ABJAD).map { it.idx },
        )
    }

    @Test
    fun urutkanUkuranSeriMenurutIndeks() {
        val entries = listOf(
            entrySized(0, "a", 300L),
            entrySized(1, "b", 100L),
            entrySized(2, "c", 300L),
            entrySized(3, "d", 200L),
        )
        // Terbesar dulu; seri 300 dipecahkan idx menaik (0 < 2).
        assertEquals(
            listOf(0, 2, 3, 1),
            PubgPak.urutkan(entries, PubgSortMode.TERBESAR).map { it.idx },
        )
        // Terkecil dulu; seri yang sama, pecahan yang sama.
        assertEquals(
            listOf(1, 3, 0, 2),
            PubgPak.urutkan(entries, PubgSortMode.TERKECIL).map { it.idx },
        )
        // Masukan terbalik untuk ukuran seri: hasil tetap
        // deterministik menurut indeks, bukan urutan masukan.
        val terbalik = listOf(entries[2], entries[0])
        assertEquals(
            listOf(0, 2),
            PubgPak.urutkan(terbalik, PubgSortMode.TERBESAR).map { it.idx },
        )
        assertEquals(
            listOf(0, 2),
            PubgPak.urutkan(terbalik, PubgSortMode.TERKECIL).map { it.idx },
        )
        // Pengurutan tidak mengubah daftar masukan.
        val salinan = entries.toList()
        PubgPak.urutkan(entries, PubgSortMode.TERBESAR)
        assertEquals(salinan, entries)
    }

    // ===== Thumbnail sebaris (push101) =====

    @Test
    fun layakThumbnailMatriks() {
        fun e(name: String, size: Long) = entrySized(0, name, size)
        // Semua format yang bisa didekode BitmapFactory layak.
        for (ext in listOf("png", "jpg", "jpeg", "gif", "bmp", "webp")) {
            assertTrue(
                "ekstensi $ext harus layak",
                PubgPak.layakThumbnail(e("Content/Res/gambar.$ext", 1024L)),
            )
        }
        // Ekstensi huruf besar tetap layak (dibaca huruf kecil).
        assertTrue(PubgPak.layakThumbnail(e("Content/Res/POSTER.PNG", 2048L)))
        // Tepat di batas layak; satu byte di atasnya tidak.
        assertTrue(
            PubgPak.layakThumbnail(e("a.png", PubgPak.BATAS_THUMBNAIL)),
        )
        assertFalse(
            PubgPak.layakThumbnail(e("a.png", PubgPak.BATAS_THUMBNAIL + 1)),
        )
        // Ukuran 0: tidak ada isi untuk didekode.
        assertFalse(PubgPak.layakThumbnail(e("a.png", 0L)))
        // Berkategori Gambar tetapi TIDAK terdekode BitmapFactory.
        assertFalse(PubgPak.layakThumbnail(e("a.tga", 1024L)))
        assertFalse(PubgPak.layakThumbnail(e("a.dds", 1024L)))
        assertFalse(PubgPak.layakThumbnail(e("a.psd", 1024L)))
        // Bukan gambar sama sekali.
        assertFalse(PubgPak.layakThumbnail(e("a.wav", 1024L)))
        assertFalse(PubgPak.layakThumbnail(e("a.lua", 1024L)))
        assertFalse(PubgPak.layakThumbnail(e("a.ini", 1024L)))
        // Aset UE mentah tidak pernah layak walau kecil.
        assertFalse(
            PubgPak.layakThumbnail(e("Content/Maps/Erangel.uasset", 1024L)),
        )
        assertFalse(
            PubgPak.layakThumbnail(e("Content/Res/UI/icon.uexp", 1024L)),
        )
        assertFalse(
            PubgPak.layakThumbnail(e("Content/Res/UI/icon.ubulk", 1024L)),
        )
    }

    // ===== Catatan pratinjau (push101) =====

    @Test
    fun catatanPratinjauBankDanBytecode() {
        // .bnk dikenali dari nama saja (awalan tidak dipakai).
        val bnk = PubgPak.catatanPratinjau(
            "Content/WwiseAudio/Android/AK47.bnk", null,
        )
        assertNotNull(bnk)
        assertTrue(bnk!!.contains("Wwise"))
        assertNotNull(
            PubgPak.catatanPratinjau("x/y.BNK", byteArrayOf(1, 2, 3)),
        )
        // Kepala bytecode Lua 5.3: ESC + "LuaS".
        val magic = byteArrayOf(
            0x1B, 'L'.code.toByte(), 'u'.code.toByte(),
            'a'.code.toByte(), 'S'.code.toByte(), 0x00, 0x53,
        )
        val lua = PubgPak.catatanPratinjau(
            "ShadowTrackerExtra/Content/Lua/class.lua", magic,
        )
        assertNotNull(lua)
        assertTrue(lua!!.contains("bytecode"))
        // Teks Lua polos (komentar) → tanpa catatan.
        assertNull(
            PubgPak.catatanPratinjau(
                "Content/Script/a.lua",
                "-- komentar biasa\n".toByteArray(Charsets.UTF_8),
            ),
        )
        // Awalan terlalu pendek / kosong / null → tanpa catatan.
        assertNull(
            PubgPak.catatanPratinjau(
                "a.lua", byteArrayOf(0x1B, 'L'.code.toByte()),
            ),
        )
        assertNull(PubgPak.catatanPratinjau("a.lua", ByteArray(0)))
        assertNull(PubgPak.catatanPratinjau("a.lua", null))
        // Berkas teks biasa berkepala lain → tanpa catatan.
        assertNull(
            PubgPak.catatanPratinjau(
                "Config/DefaultEngine.ini",
                "[Core.System]".toByteArray(Charsets.UTF_8),
            ),
        )
    }

    // ===== Detektor biner pratinjau teks (push101) =====

    @Test
    fun tampaknyaBinerKlasifikasi() {
        // Teks UTF-8 sah dengan aksara multibyte (CJK) —
        // TIDAK boleh terdeteksi biner.
        val teksCjk = "{\"bahasa\":\"中文测试\",\"satuan\":\"ukuran\"}"
            .toByteArray(Charsets.UTF_8)
        assertFalse(PubgPak.tampaknyaBiner("Config/teks.json", teksCjk))
        // Teks ASCII polos dengan \n dan \t tetap teks.
        val teksAscii = "baris satu\nbaris\tdua\n{\"a\":1}\n"
            .toByteArray(Charsets.UTF_8)
        assertFalse(PubgPak.tampaknyaBiner("Config/a.ini", teksAscii))
        // Rune multibyte terpotong persis di ujung potongan
        // (0xE4 0xB8 = dua byte pertama 中, byte akhir hilang
        // karena batas baca): netral, bukan bukti biner.
        val terpotong = "halo".toByteArray(Charsets.UTF_8) +
            byteArrayOf(0xE4.toByte(), 0xB8.toByte())
        assertFalse(PubgPak.tampaknyaBiner("a.txt", terpotong))
        // Sampel mirip .res ICU: kepala "ResB" + bantalan NUL
        // dan angka biner kecil → biner (aturan NUL).
        val icu = byteArrayOf(
            'R'.code.toByte(), 'e'.code.toByte(), 's'.code.toByte(),
            'B'.code.toByte(), 0, 0, 0, 0,
        ) + ByteArray(64) { (it % 7).toByte() }
        assertTrue(PubgPak.tampaknyaBiner("lang/zh.res", icu))
        // Ekstensi .res: biner dari namanya walau awalannya
        // kebetulan teks (ICU .res tidak pernah teks).
        assertTrue(PubgPak.tampaknyaBiner("lang/zh.res", teksAscii))
        // UTF-8 tidak sah tanpa NUL: 0xFF tidak pernah sah
        // sebagai byte UTF-8.
        assertTrue(
            PubgPak.tampaknyaBiner(
                "data.bin",
                byteArrayOf(0xFF.toByte(), 0xFE.toByte(), 0x41, 0x42),
            ),
        )
        // Byte lanjutan yatim (0x80) di tengah teks → biner.
        assertTrue(
            PubgPak.tampaknyaBiner(
                "data.bin",
                "teks".toByteArray(Charsets.UTF_8) +
                    byteArrayOf(0x80.toByte()) +
                    "lagi".toByteArray(Charsets.UTF_8),
            ),
        )
        // Kontrol mentah mendominasi (>30%) walau semua byte
        // lolos validasi UTF-8 → biner.
        val kontrolBerat = ByteArray(40) { 0x01 } +
            "teks".toByteArray(Charsets.UTF_8)
        assertTrue(PubgPak.tampaknyaBiner("data.bin", kontrolBerat))
        // Satu kontrol sesekali di teks panjang → tetap teks.
        val teksPanjang = "{\"kunci\":\"nilai\",\"lain\":\"isi\"}"
            .repeat(4).toByteArray(Charsets.UTF_8) + byteArrayOf(0x0C)
        assertFalse(PubgPak.tampaknyaBiner("a.json", teksPanjang))
        // Potongan kosong → tidak ada bukti biner.
        assertFalse(PubgPak.tampaknyaBiner("a.txt", ByteArray(0)))
    }

    @Test
    fun catatanPratinjauBinerMenggantikanTuangan() {
        val icu = byteArrayOf(
            'R'.code.toByte(), 'e'.code.toByte(), 's'.code.toByte(),
            'B'.code.toByte(), 0, 0, 0, 0,
        )
        val catatan = PubgPak.catatanPratinjau(
            "Engine/Content/Internationalization/icudt53l/lang/zh.res",
            icu,
        )
        assertNotNull(catatan)
        assertTrue(catatan!!.contains("biner"))
        // Bytecode Lua tetap mendapat catatan Lua, bukan
        // catatan biner (urutan periksa: magic Lua sebelum
        // detektor biner), walau payload-nya memuat NUL.
        val magic = byteArrayOf(
            0x1B, 'L'.code.toByte(), 'u'.code.toByte(),
            'a'.code.toByte(), 'S'.code.toByte(), 0x00, 0x53,
        ) + ByteArray(32) { 0 }
        val lua = PubgPak.catatanPratinjau("Content/Lua/class.lua", magic)
        assertNotNull(lua)
        assertTrue(lua!!.contains("bytecode"))
        // Predikat kepala Lua yang dipakai pemanggil.
        assertTrue(PubgPak.adalahBytecodeLua(magic))
        assertFalse(PubgPak.adalahBytecodeLua(icu))
        assertFalse(PubgPak.adalahBytecodeLua(null))
        assertFalse(PubgPak.adalahBytecodeLua(ByteArray(0)))
    }
}
