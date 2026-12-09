package com.hozinking.pakunpacker

import java.io.File
import java.util.LinkedHashMap
import java.util.LinkedHashSet

object UeDiscovery {
    data class Kandidat(val kunci: ByteArray, val sumber: String)
    data class Hasil(val keluarga: UeKeluargaPak, val kunci: ByteArray?, val sumber: String?, val terbukti: Boolean, val pesan: String, val jumlahDiuji: Int)
    data class HasilBukaPak(val hasil: UePakHasil?, val pesanKunci: String, val dariSimpanan: Boolean, val penemuanDijalankan: Boolean, val simpananDiinvalidasi: Boolean)

    fun ekstensiLibrary(name: String): Boolean = listOf(".so", ".dll", ".dylib").any { name.lowercase().endsWith(it) }
    fun hexKeBytes(value: String): ByteArray? = try { if (value.length % 2 != 0) null else ByteArray(value.length / 2) { i -> value.substring(i * 2, i * 2 + 2).toInt(16).toByte() } } catch (_: Exception) { null }
    fun ByteArray.hexUe(): String = joinToString("") { "%02x".format(it.toInt() and 255) }

    private fun kandidatDariBerkas(file: File): List<Kandidat> {
        if (!file.isFile) return emptyList()
        val result = ArrayList<Kandidat>()
        val text = try { file.readText(Charsets.UTF_8) } catch (_: Exception) { return result }
        val regex = Regex("(?i)(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")
        regex.findAll(text).take(512).forEach { m -> hexKeBytes(m.value)?.let { result.add(Kandidat(it, file.name)) } }
        return result
    }

    fun temukanKunci(pak: ByteArray, sumberKandidat: List<File>, kandidatPraPindai: List<NativeKeyScanner.Candidate> = emptyList()): Hasil {
        val family = UeSniff.deteksi(pak)
        return when (family) {
            UeKeluargaPak.PUBGM -> try {
                val opened = UePubgmPak.buka(pak)
                Hasil(family, opened.kunciIndeksHex?.let { hexKeBytes(it) }, "di dalam pak", true, "Kunci dipulihkan dari pak dan terbukti", 0)
            } catch (e: Exception) { Hasil(family, null, null, false, "Pemulihan kunci gagal: ${e.message}", 0) }
            UeKeluargaPak.STANDAR -> {
                val footer = try { UeStdPak.bacaFooter(pak) } catch (e: Exception) { return Hasil(family, null, null, false, "Footer tidak terbaca: ${e.message}", 0) }
                if (!footer.indeksTerenkripsi) Hasil(family, null, null, true, "Indeks tidak terenkripsi — kunci tidak diperlukan", 0)
                else {
                    var tested = 0
                    val seen = LinkedHashSet<String>()
                    fun proof(key: ByteArray): Boolean {
                        if (key.size != 32 || tested >= NativeKeyScanner.MAX_PROOF_ATTEMPTS) return false
                        val id = key.hexUe()
                        if (!seen.add(id)) return false
                        tested++
                        return UeStdPak.kunciTerbukti(pak, footer, key)
                    }
                    for (candidate in kandidatPraPindai) {
                        if (candidate.cipher == NativeKeyScanner.Cipher.AES_256 && proof(candidate.key))
                            return Hasil(family, candidate.key.copyOf(), candidate.source, true, "Kunci terbukti (SHA-1 index cocok)", tested)
                    }
                    for (file in sumberKandidat) {
                        if (tested >= NativeKeyScanner.MAX_PROOF_ATTEMPTS) break
                        if (ekstensiLibrary(file.name)) {
                            var accepted: NativeKeyScanner.Candidate? = null
                            file.inputStream().use { input ->
                                accepted = NativeKeyScanner.scanUntilVerified(input, file.name) { candidate ->
                                    if (candidate.cipher != NativeKeyScanner.Cipher.AES_256 || tested >= NativeKeyScanner.MAX_PROOF_ATTEMPTS) false
                                    else proof(candidate.key)
                                }
                            }
                            accepted?.let { return Hasil(family, it.key, it.source, true, "Kunci terbukti (SHA-1 index cocok)", tested) }
                        } else {
                            for (candidate in kandidatDariBerkas(file)) {
                                if (proof(candidate.kunci)) return Hasil(family, candidate.kunci, candidate.sumber, true, "Kunci terbukti (SHA-1 index cocok)", tested)
                                if (tested >= NativeKeyScanner.MAX_PROOF_ATTEMPTS) break
                            }
                        }
                    }
                    Hasil(family, null, null, false, "Tidak ditemukan: $tested kandidat AES-256 telah diuji; semuanya harus cocok SHA-1 index. Kunci manual tetap diverifikasi.", tested)
                }
            }
            UeKeluargaPak.TIDAK_DIKENAL -> Hasil(family, null, null, false, "Isi berkas tidak dikenali sebagai pak Unreal", 0)
        }
    }

    fun bukaPakSimpananDulu(pak: ByteArray, kunciSimpanan: ByteArray?, sumberKandidat: List<File>, hapusSimpanan: () -> Unit, simpanTerbukti: (ByteArray, String) -> Unit, temukan: () -> Hasil = { temukanKunci(pak, sumberKandidat) }): HasilBukaPak {
        var invalidated = false
        fun invalidate() { if (!invalidated) { invalidated = true; try { hapusSimpanan() } catch (_: Exception) {} } }
        fun save(key: ByteArray, reason: String) { try { simpanTerbukti(key, reason) } catch (_: Exception) {} }
        fun tryOpen(key: ByteArray?): UePakHasil? = try {
            when (UeSniff.deteksi(pak)) {
                UeKeluargaPak.STANDAR -> UeStdPak.buka(pak, key)
                UeKeluargaPak.PUBGM -> UePubgmPak.buka(pak)
                else -> null
            }
        } catch (_: Exception) { null }
        if (kunciSimpanan != null) {
            val cached = tryOpen(kunciSimpanan)
            if (cached != null) return HasilBukaPak(cached, "Kunci simpanan dipakai", true, false, false)
            invalidate()
        }
        val found = temukan()
        if (found.terbukti && found.kunci != null) save(found.kunci, found.pesan)
        val opened = tryOpen(found.kunci)
        if (opened != null) {
            val recovered = opened.kunciIndeksHex?.let { hexKeBytes(it) }
            if (recovered != null && (found.kunci == null || !recovered.contentEquals(found.kunci))) {
                save(recovered, "Kunci pulihan pak terbukti")
                return HasilBukaPak(opened, "Kunci pulihan pak terbukti", false, true, invalidated)
            }
        }
        return HasilBukaPak(opened, found.pesan, false, true, invalidated)
    }
}
