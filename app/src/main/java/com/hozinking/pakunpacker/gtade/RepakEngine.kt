package com.hozinking.pakunpacker.gtade

import org.json.JSONArray
import org.json.JSONObject

/**
 * Bridge Kotlin -> Rust repak 0.2.3 (librepak_jni.so) — v1.5.0.
 *
 * Engine UTAMA baru untuk alur folder (Unpack Semua -> edit di luar
 * -> Repack dari Folder). C++ Single Engine lama TIDAK dihapus dan
 * tetap jadi fallback + tetap dipakai tab Edit satu file.
 *
 * - Library dimuat MALAS (lazy): `isAvailable` false bila .so tidak
 *   ada / gagal dimuat — UI harus memeriksa sebelum memanggil, dan
 *   memberi pesan jujur (bukan crash).
 * - Semua operasi mengembalikan JSON string dari Rust; di-parse di
 *   sini jadi data class. Rust TIDAK PERNAH melempar exception ke
 *   JVM (catch_unwind di sisi Rust).
 * - Progres: Rust memanggil balik static `onNativeProgress`
 *   (dipakai extractAll & pack). Listener dipasang pemanggil dan
 *   HARUS mem-post ke UI thread sendiri (callback datang dari
 *   thread worker).
 * - Nama fungsi native WAJIB sama persis dengan ekspor JNI di
 *   `app/src/main/rust/repak_jni/src/lib.rs`
 *   (Java_com_hozinking_pakunpacker_gtade_RepakEngine_*).
 * - Repak butuh PATH FILESYSTEM biasa (bukan Uri SAF) — pemanggil
 *   men-staging dulu ke cacheDir (lihat RepakSaf.kt).
 */
object RepakEngine {

    // ---------- Hasil operasi ----------

    data class FailedEntry(val path: String, val reason: String)

    data class ExtractResult(
        val ok: Boolean,
        val cancelled: Boolean = false,
        val total: Long = 0,
        val written: Long = 0,
        val failed: List<FailedEntry> = emptyList(),
        val manifest: Boolean = false,
        val pakVersion: Int = 0,
        val mountPoint: String = "",
        val compression: List<String> = emptyList(),
        val aesEncrypted: Boolean = false,
        val error: String = "",
    )

    data class PackResult(
        val ok: Boolean,
        val cancelled: Boolean = false,
        /** true bila pack ditolak karena ada entri gagal yang hilang — pemanggil boleh konfirmasi lalu ulang dengan allowIncomplete=true. */
        val incomplete: Boolean = false,
        val written: Int = 0,
        val outSize: Long = 0,
        val version: Int = 0,
        val mountPoint: String = "",
        val compression: String = "",
        val verified: Boolean = false,
        val warnings: List<String> = emptyList(),
        val missingOk: List<String> = emptyList(),
        val missingFailed: List<String> = emptyList(),
        val error: String = "",
    )

    data class InfoResult(
        val version: Int,
        val mountPoint: String,
        val numEntries: Int,
        val fileSize: Long,
        val compression: List<String>,
        val encryptedIndex: Boolean,
    )

    data class TryResult(
        val proven: Boolean,
        val keyHex: String?,
        val tried: Int,
        val truncated: Boolean,
        val reason: String,
    )

    data class VerifyResult(
        val proven: Boolean,
        val reason: String,
        val version: Int,
        val encrypted: Boolean,
    )

    data class FolderCheck(
        val files: Int,
        val hasManifest: Boolean,
        val manifestVersion: Int,
        val manifestMount: String,
        val manifestCompression: List<String>,
        val manifestAesEncrypted: Boolean,
        val missingOk: List<String>,
        val missingFailed: List<String>,
        val complete: Boolean,
    )

    // ---------- Load library (malas) ----------

    private var loadAttempted = false
    private var loadOk = false

    /** true bila librepak_jni.so berhasil dimuat. false = engine repak tidak tersedia (UI harus memberitahu user, bukan crash). */
    val isAvailable: Boolean
        get() {
            if (!loadAttempted) {
                loadAttempted = true
                loadOk = try {
                    System.loadLibrary("repak_jni")
                    true
                } catch (_: Throwable) {
                    false
                }
            }
            return loadOk
        }

    /** Versi repak yang dipakai, mis. "repak 0.2.3" — "tidak tersedia" bila .so gagal dimuat. */
    fun version(): String = if (isAvailable) runCatching { repakVersion() }.getOrNull() ?: "repak ?" else "tidak tersedia"

    // ---------- Progres (callback dari Rust) ----------

    /** Dipasang pemanggil (activity). Dipanggil dari thread worker — post ke Main sendiri. */
    var progressListener: ((done: Long, total: Long, name: String) -> Unit)? = null

    /** Dipanggil Rust (JNI static) per entri. JANGAN panggil dari Kotlin. */
    @JvmStatic
    fun onNativeProgress(done: Long, total: Long, name: String) {
        progressListener?.invoke(done, total, name)
    }

    // ---------- Native ----------

    private external fun repakVersion(): String
    private external fun repakInfo(pakPath: String, keyHex: String): String
    private external fun repakList(pakPath: String, keyHex: String): String
    private external fun repakExtractAll(pakPath: String, outDir: String, keyHex: String): String
    private external fun repakExtractOne(pakPath: String, entryPath: String, outFile: String, keyHex: String): String
    private external fun repakCheckFolder(folder: String): String
    private external fun repakPack(folder: String, outPak: String, version: Int, mountPoint: String, compression: String, allowIncomplete: Boolean): String
    private external fun repakVerifyKey(pakPath: String, keyHex: String): String
    private external fun repakTryKeys(pakPath: String, keysJson: String): String
    private external fun repakCancel()

    /** Minta operasi panjang (extract/pack) berhenti di antara entri. */
    fun cancel() {
        if (isAvailable) runCatching { repakCancel() }
    }

    // ---------- Wrapper ----------

    private fun requireAvailable() {
        check(isAvailable) { "Engine repak (librepak_jni.so) tidak tersedia di perangkat ini." }
    }

    private fun parse(json: String): JSONObject = JSONObject(json)

    private fun checkOk(json: JSONObject): JSONObject {
        if (!json.optBoolean("ok", false)) {
            error(json.optString("error", "Operasi repak gagal tanpa pesan."))
        }
        return json
    }

    private fun keyArg(keyHex: String?): String = keyHex?.trim().orEmpty()

    /** Info .pak: versi, mount point, jumlah entri, kompresi, status enkripsi. */
    fun info(pakPath: String, keyHex: String? = null): InfoResult {
        requireAvailable()
        val j = checkOk(parse(repakInfo(pakPath, keyArg(keyHex))))
        return InfoResult(
            version = j.optInt("version", 0),
            mountPoint = j.optString("mountPoint", ""),
            numEntries = j.optInt("numEntries", 0),
            fileSize = j.optLong("fileSize", 0),
            compression = j.optJSONArray("compression")?.toStringList().orEmpty(),
            encryptedIndex = j.optBoolean("encryptedIndex", false),
        )
    }

    /** Daftar SEMUA path entri (hanya path — repak 0.2.3 tidak menyediakan metadata per entri). */
    fun list(pakPath: String, keyHex: String? = null): List<String> {
        requireAvailable()
        val j = checkOk(parse(repakList(pakPath, keyArg(keyHex))))
        val arr = j.optJSONArray("entries") ?: return emptyList()
        return List(arr.length()) { i -> arr.getJSONObject(i).optString("path", "") }
            .filter { it.isNotEmpty() }
    }

    /**
     * Unpack Semua: ekstrak SEMUA entri ke [outDir] (path filesystem
     * biasa), disusun per path persis seperti di dalam .pak.
     * Entri gagal (mis. Oodle) dilaporkan di [ExtractResult.failed] —
     * TIDAK PERNAH dilewati diam-diam.
     */
    fun extractAll(pakPath: String, outDir: String, keyHex: String? = null): ExtractResult {
        requireAvailable()
        val j = parse(repakExtractAll(pakPath, outDir, keyArg(keyHex)))
        val failed = j.optJSONArray("failed")?.let { arr ->
            List(arr.length()) { i ->
                val o = arr.getJSONObject(i)
                FailedEntry(o.optString("path", ""), o.optString("reason", ""))
            }
        }.orEmpty()
        return ExtractResult(
            ok = j.optBoolean("ok", false),
            cancelled = j.optBoolean("cancelled", false),
            total = j.optLong("total", 0),
            written = j.optLong("written", 0),
            failed = failed,
            manifest = j.optBoolean("manifest", false),
            pakVersion = j.optInt("pakVersion", 0),
            mountPoint = j.optString("mountPoint", ""),
            compression = j.optJSONArray("compression")?.toStringList().orEmpty(),
            aesEncrypted = j.optBoolean("aesEncrypted", false),
            error = j.optString("error", ""),
        )
    }

    /** Ekstrak SATU entri ke file [outFile] (path filesystem biasa). */
    fun extractOne(pakPath: String, entryPath: String, outFile: String, keyHex: String? = null): Long {
        requireAvailable()
        val j = checkOk(parse(repakExtractOne(pakPath, entryPath, outFile, keyArg(keyHex))))
        return j.optLong("size", 0)
    }

    /** Periksa folder sebelum repack: manifest ada? file "ok" lengkap? */
    fun checkFolder(folder: String): FolderCheck {
        requireAvailable()
        val j = checkOk(parse(repakCheckFolder(folder)))
        val m = j.optJSONObject("manifest")
        return FolderCheck(
            files = j.optInt("files", 0),
            hasManifest = m != null && m.optBoolean("present", false),
            manifestVersion = m?.optInt("pakVersion", 0) ?: 0,
            manifestMount = m?.optString("mountPoint", "").orEmpty(),
            manifestCompression = m?.optJSONArray("compression")?.toStringList().orEmpty(),
            manifestAesEncrypted = m?.optBoolean("aesEncrypted", false) ?: false,
            missingOk = j.optJSONArray("missingOk")?.toStringList().orEmpty(),
            missingFailed = j.optJSONArray("missingFailed")?.toStringList().orEmpty(),
            complete = j.optBoolean("complete", false),
        )
    }

    /**
     * Repack dari Folder: kemas SEMUA file di [folder] menjadi .pak baru.
     * [version]=0 dan [mountPoint]="" berarti "ikuti manifest" (bila
     * ada), [compression]="auto" berarti "ikuti manifest, default Zlib".
     * Hasil diverifikasi dengan membaca ulang .pak hasil.
     */
    fun pack(
        folder: String,
        outPak: String,
        version: Int = 0,
        mountPoint: String = "",
        compression: String = "auto",
        allowIncomplete: Boolean = false,
    ): PackResult {
        requireAvailable()
        val j = parse(repakPack(folder, outPak, version, mountPoint, compression, allowIncomplete))
        return PackResult(
            ok = j.optBoolean("ok", false),
            cancelled = j.optBoolean("cancelled", false),
            incomplete = j.optBoolean("incomplete", false),
            written = j.optInt("written", 0),
            outSize = j.optLong("outSize", 0),
            version = j.optInt("version", 0),
            mountPoint = j.optString("mountPoint", ""),
            compression = j.optString("compression", ""),
            verified = j.optBoolean("verified", false),
            warnings = j.optJSONArray("warnings")?.toStringList().orEmpty(),
            missingOk = j.optJSONArray("missingOk")?.toStringList().orEmpty(),
            missingFailed = j.optJSONArray("missingFailed")?.toStringList().orEmpty(),
            error = j.optString("error", ""),
        )
    }

    /** Buktikan SATU kunci AES untuk satu .pak (SHA-1 index + parse index). */
    fun verifyKey(pakPath: String, keyHex: String): VerifyResult {
        requireAvailable()
        val j = checkOk(parse(repakVerifyKey(pakPath, keyHex)))
        return VerifyResult(
            proven = j.optBoolean("proven", false),
            reason = j.optString("reason", ""),
            version = j.optInt("version", 0),
            encrypted = j.optBoolean("encrypted", false),
        )
    }

    /**
     * Coba daftar kunci (hex) satu per satu sampai ada yang terbukti.
     * Maks. 200 kunci per panggilan (batas Rust); bila [keys] lebih
     * banyak, yang dicoba 200 pertama (proven dulu — urutan dari
     * KeyStoreDb.listTryOrder).
     */
    fun tryKeys(pakPath: String, keys: List<String>): TryResult {
        requireAvailable()
        val arr = JSONArray()
        keys.forEach { arr.put(it) }
        val j = checkOk(parse(repakTryKeys(pakPath, arr.toString())))
        return TryResult(
            proven = j.optBoolean("proven", false),
            keyHex = j.optString("keyHex", "").takeIf { it.isNotEmpty() },
            tried = j.optInt("tried", 0),
            truncated = j.optBoolean("truncated", false),
            reason = j.optString("reason", ""),
        )
    }

    private fun JSONArray.toStringList(): List<String> =
        List(length()) { i -> optString(i, "") }.filter { it.isNotEmpty() }
}
