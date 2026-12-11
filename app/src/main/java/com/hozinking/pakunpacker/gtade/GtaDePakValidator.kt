package com.hozinking.pakunpacker.gtade

import android.content.Context
import android.net.Uri
import com.hozinking.pakunpacker.NativeLib
import com.hozinking.pakunpacker.SafHelper
import org.json.JSONObject
import java.io.File

/**
 * Validasi file .pak untuk GTA DE — JEMBATAN TIPIS KE C++.
 *
 * Semua KEPUTUSAN validasi ada di C++ (gtade_pak.cpp::ValidatePakFd,
 * dipanggil lewat NativeLib.gtaDeValidatePakFd). File ini hanya:
 * ambil nama + ukuran dari SAF, buka fd, teruskan ke native,
 * petakan JSON hasil ke ValidationResult untuk UI.
 *
 * Keputusan desain yang dipertahankan (implementasi di C++):
 * 1. FILENAME-AGNOSTIC — TIDAK ADA whitelist nama file untuk membuka
 *    .pak. Nama seperti "mod lambo.pak", "500-porcheboxster.pak",
 *    "my-mod.pak" diterima persis sama seperti nama resmi. Tidak ada
 *    pengecekan terhadap "pakchunk0-*.pak", "gtasachunk.pak", atau nama
 *    resmi Rockstar lainnya sebagai syarat buka file.
 * 2. Satu-satunya pengecekan berbasis nama hanyalah ekstensi ".pak"
 *    (case-insensitive), karena game-nya sendiri hanya memuat file
 *    berekstensi .pak dari folder paks/.
 * 3. Validasi berdasarkan STRUKTUR pak, bukan nama: magic/footer
 *    Unreal Pak, ukuran + konsistensi index, versi pak, metode
 *    kompresi, dan SHA-1 index (footer vs isi index). Kalau struktur
 *    valid -> buka. Kalau struktur rusak -> tolak dengan pesan jelas.
 * 4. SHA-1 dipakai untuk DUA hal struktural saja, dan keduanya BUKAN
 *    pencocokan dengan daftar resmi Rockstar:
 *    a. SHA-1 index (footer vs index) — bukti internal bahwa index
 *       pak ini utuh. Isi mod .pak memang custom.
 *    b. SHA-1 seluruh file (streaming, di C++) — hanya untuk
 *       membuktikan salinan ter-install identik dengan sumber.
 * 5. File picker di UI memakai mime apa pun (tanpa filter tipe). Filter .pak hanya
 *    diterapkan sesudah user memilih.
 *
 * ANTI-LAG / ANTI-CRASH (implementasi di C++):
 * - Validasi membaca HANYA ekor file (footer, maks 8 KB) + region
 *   index secara streaming (SHA-1 per chunk 64 KB). Payload TIDAK
 *   pernah dimuat ke memori. Tidak ada copy ke cacheDir untuk
 *   validasi standar — baca langsung dari fd SAF.
 * - Copy chunked ke cache HANYA bila engine native butuh path file
 *   (keluarga PUBGM, status NATIVE_REQUIRED), dengan progress +
 *   cek free space dulu.
 * - Parse index penuh (daftar entri) TIDAK dilakukan di validator.
 *   Daftar isi dimuat LAZY, hanya saat user menekan "Lihat isi",
 *   lewat GtaDePakIndex (engine native C++).
 *
 * Batas praktis di bawah ini adalah CERMIN dari batas di C++
 * (gtade_pak.h) — dipakai hanya untuk pesan pre-check di Kotlin.
 * Yang mengikat adalah batas di C++.
 */
object GtaDePakValidator {

    /** Cermin batas index C++ (64 MB). */
    const val MAX_INDEX_BYTES: Long = 64L * 1024 * 1024

    /** Cermin batas absolut C++ (4 GiB). */
    const val ABSOLUTE_LIMIT_BYTES: Long = 4L * 1024 * 1024 * 1024

    /** Cermin ambang peringatan C++ (512 MB). */
    const val LARGE_MOD_WARNING_BYTES: Long = 512L * 1024 * 1024

    enum class Method { STREAMING_STD, NATIVE, HEADER_ONLY }

    enum class Status { VALID, VALID_WITH_WARNINGS, NEEDS_KEY, NATIVE_REQUIRED, INVALID }

    data class PakInfo(
        val fileName: String,
        val fileSize: Long,
        val sha1Hex: String,
        val pakVersion: Int?,
        val mountPoint: String?,
        val numEntries: Int?,
        val compressionMethods: List<String>,
        val indexEncrypted: Boolean,
        val method: Method,
        val warnings: List<String>,
    )

    data class ValidationResult(
        val status: Status,
        val info: PakInfo?,
        /** Pesan yang bisa langsung ditampilkan ke user (Bahasa Indonesia). */
        val message: String,
    )

    /** Satu-satunya pengecekan nama di Kotlin: ekstensi .pak. Bukan whitelist isi. */
    fun hasPakExtension(fileName: String): Boolean =
        fileName.lowercase().endsWith(".pak")

    /**
     * Validasi [uri] yang dipilih user lewat SAF — via NATIVE.
     * Mengembalikan hasil + File cache (null kecuali jalur native
     * butuh cache copy — pemanggil wajib hapus bila sudah selesai).
     * @param aesKeyHex kunci AES-256 hex (64 karakter) untuk index
     *   .pak terenkripsi, atau null. Kunci yang diberikan di sini
     *   diasumsikan sudah terbukti / sedang dicoba — C++ menolaknya
     *   bila SHA-1 index tidak cocok, dan pemanggil yang menyimpan
     *   kunci ke KeyStoreDb hanya bila validasi VALID.
     */
    fun validate(context: Context, uri: Uri, aesKeyHex: String? = null): Pair<ValidationResult, File?> {
        val (displayName, size) = SafHelper.queryNameAndSize(context, uri)
        val fileName = displayName ?: uri.lastPathSegment ?: "file.pak"

        if (!hasPakExtension(fileName)) {
            return ValidationResult(
                Status.INVALID, null,
                "Bukan file .pak: nama harus berakhiran .pak (contoh: mod lambo.pak). " +
                    "Nama file bebas, yang penting ekstensinya .pak.",
            ) to null
        }
        if (size <= 0) {
            return ValidationResult(
                Status.INVALID, null,
                "File kosong (ukuran 0). Pilih file .pak yang valid.",
            ) to null
        }
        if (size >= ABSOLUTE_LIMIT_BYTES) {
            return ValidationResult(
                Status.INVALID, null,
                "File terlalu besar (>= 4 GB). Batas praktis ZIP/SAF Android.",
            ) to null
        }

        // Guard diulang sebelum operasi (C++ — gagal = crash total).
        NativeLib.engineGuardEnforceForOp(NativeLib.OP_OPEN)

        val fd = GtaDePakStream.openReadFd(context, uri)
        try {
            val json = JSONObject(NativeLib.engineValidatePakFd(fd, size, fileName, aesKeyHex))
            val status = when (json.optString("status")) {
                "VALID" -> Status.VALID
                "VALID_WITH_WARNINGS" -> Status.VALID_WITH_WARNINGS
                "NEEDS_KEY" -> Status.NEEDS_KEY
                "NATIVE_REQUIRED" -> Status.NATIVE_REQUIRED
                else -> Status.INVALID
            }
            val message = json.optString("message", "Validasi gagal.")
            if (status == Status.INVALID) {
                return ValidationResult(Status.INVALID, null, message) to null
            }
            val warnings = ArrayList<String>()
            json.optJSONArray("warnings")?.let { arr ->
                for (i in 0 until arr.length()) warnings += arr.optString(i)
            }
            val methods = ArrayList<String>()
            json.optJSONArray("compressionMethods")?.let { arr ->
                for (i in 0 until arr.length()) methods += arr.optString(i)
            }
            val info = PakInfo(
                fileName = json.optString("fileName", fileName),
                fileSize = json.optLong("fileSize", size),
                sha1Hex = json.optString("sha1", ""),
                pakVersion = json.optInt("pakVersion").takeIf { json.has("pakVersion") },
                mountPoint = json.optString("mountPoint").ifEmpty { null },
                numEntries = json.optInt("numEntries", -1).takeIf { it >= 0 },
                compressionMethods = methods,
                indexEncrypted = json.optBoolean("indexEncrypted", false),
                method = if (status == Status.NATIVE_REQUIRED) Method.NATIVE else Method.STREAMING_STD,
                warnings = warnings,
            )
            if (status == Status.NATIVE_REQUIRED) {
                // Keluarga PUBGM: validasi lanjut via engine native.
                return validateViaNative(context, uri, fileName, size, info.sha1Hex, warnings)
            }
            return ValidationResult(status, info, message) to null
        } finally {
            GtaDePakStream.closeFd(fd)
        }
    }

    /**
     * Keluarga PUBGM: engine native butuh path file, jadi copy chunked
     * ke cache HANYA di jalur ini, via NATIVE (fd -> fd, streaming +
     * verifikasi SHA-1 di C++). Pemanggil WAJIB hapus file cache
     * setelah selesai.
     */
    private fun validateViaNative(
        context: Context,
        uri: Uri,
        fileName: String,
        size: Long,
        sha1: String,
        warnings: MutableList<String>,
    ): Pair<ValidationResult, File?> {
        if (!NativeLib.isLoaded) {
            return ValidationResult(
                Status.INVALID, null,
                "Engine native tidak tersedia, jadi pak keluarga ini " +
                    "tidak bisa divalidasi di HP ini.",
            ) to null
        }
        val cached = File(context.cacheDir, "gta_de_input.pak")
        try {
            GtaDePakStream.copyUriToFileViaNative(context, uri, cached, size)
        } catch (t: Throwable) {
            return ValidationResult(
                Status.INVALID, null,
                "Tidak bisa menyiapkan file untuk validasi native: ${t.message}",
            ) to null
        }
        return try {
            val json = JSONObject(NativeLib.listEntries(cached.absolutePath))
            if (!json.optBoolean("ok")) {
                ValidationResult(
                    Status.INVALID, null,
                    "Engine native menolak pak ini (kode ${json.optInt("code")}): " +
                        "struktur index tidak valid.",
                ) to cached
            } else {
                val count = json.optInt("numEntries")
                if (count <= 0) {
                    ValidationResult(
                        Status.INVALID, null,
                        "Struktur pak terbaca, tapi index-nya kosong (0 entri).",
                    ) to cached
                } else {
                    ValidationResult(
                        Status.VALID,
                        PakInfo(
                            fileName, size, sha1, json.optInt("version"),
                            json.optString("mountPoint").ifEmpty { null },
                            count, emptyList(), false, Method.NATIVE, warnings,
                        ),
                        "Struktur .pak valid (engine native): $count file di dalam.",
                    ) to cached
                }
            }
        } catch (t: Throwable) {
            ValidationResult(
                Status.INVALID, null,
                "Validasi native gagal: ${t.message}",
            ) to cached
        }
    }

    fun formatSize(n: Long): String {
        if (n < 0) return "?"
        val units = arrayOf("B", "KB", "MB", "GB")
        var x = n.toDouble()
        var i = 0
        while (x >= 1024 && i < units.lastIndex) { x /= 1024; i++ }
        return "%.1f %s".format(x, units[i])
    }
}
