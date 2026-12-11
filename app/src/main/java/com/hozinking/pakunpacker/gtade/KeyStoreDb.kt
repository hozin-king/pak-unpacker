package com.hozinking.pakunpacker.gtade

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import java.security.MessageDigest

/**
 * Penyimpanan kunci enkripsi (SM4 / AES) di SQLite — v1.5.0.
 *
 * KEBIJAKAN KUNCI BARU (user, 2026-12-11 — MENGGANTIKAN aturan v1.4.0
 * "hanya simpan bila terbukti"):
 * - SEMUA kandidat hasil scan LANGSUNG disimpan ke SQL, meskipun
 *   BELUM TERBUKTI (terbukti=0). Jangan tunggu SHA-1 cocok.
 * - Saat membuka .pak terenkripsi, OTOMATIS coba semua kunci tersimpan
 *   (yang terbukti dulu, lalu yang belum terbukti); kunci yang SHA-1-nya
 *   cocok langsung ditandai terbukti=1 dan dipakai — tanpa dialog bila
 *   ada yang cocok. Hanya bila semua gagal, tampilkan dialog input
 *   kunci AES manual. Kunci manual yang terbukti juga tersimpan
 *   (terbukti=1); kunci manual yang gagal DITAWARKAN untuk disimpan
 *   sebagai terbukti=0 (bukan dibuang diam-diam) — keputusan ada di
 *   user lewat dialog konfirmasi di activity.
 * - Hasil scan apa pun (scan library, scan .pak) otomatis sinkron ke
 *   SQL — tidak ada kandidat yang hanya hidup di memori sesi.
 * - Layar Kunci Tersimpan menampilkan keduanya dengan badge jelas
 *   "Terbukti" vs "Belum terbukti", tetap bisa hapus per baris.
 *
 * Keamanan tetap dijaga: kunci hanya dipakai lokal untuk dekripsi
 * .pak user sendiri; jangan kirim kunci ke mana pun; UI hanya
 * menampilkan ekor kunci (bukan nilai penuh).
 *
 * Skema v2 (migrasi dari v1):
 * - Kolom baru `terbukti` (0/1) + `sumber` ("scan" / "input manual" /
 *   "auto"). Baris v1.4.0 yang sudah ada dimigrasikan jadi terbukti=1,
 *   sumber="auto" (dulu hanya kunci terbukti yang disimpan, asal
 *   persisnya tidak dicatat).
 * - Satu baris per (pak_id, cipher). Kandidat scan (belum terikat .pak)
 *   memakai pak_id semu "scan:<16 hex pertama SHA-1 kunci>" supaya
 *   kunci yang sama dari sumber berbeda hanya tersimpan sekali; saat
 *   terbukti untuk satu .pak, barisnya DIPINDAH ke pak_id .pak itu
 *   (markProven).
 */
class KeyStoreDb(context: Context) : SQLiteOpenHelper(context, DATABASE_NAME, null, DATABASE_VERSION) {

    data class SavedKey(
        val pakId: String,
        val pakName: String,
        val cipher: String,
        val keyHex: String,
        val createdAt: Long,
        /** true = SHA-1 cocok saat dibuka .pak / verifikasi manual; false = kandidat scan / input yang belum pernah terbukti. */
        val terbukti: Boolean,
        /** "scan" | "input manual" | "auto" (lihat SUMBER_*). */
        val sumber: String,
    )

    companion object {
        const val DATABASE_NAME = "pak_keys.db"
        const val DATABASE_VERSION = 2
        const val CIPHER_SM4 = "SM4"
        const val CIPHER_AES = "AES"
        private const val TABLE = "keys"

        /** Kandidat dari scan library / scan .pak. */
        const val SUMBER_SCAN = "scan"
        /** Kunci yang diketik user di dialog input manual. */
        const val SUMBER_MANUAL = "input manual"
        /** Kunci yang disimpan otomatis aplikasi tanpa scan/input eksplisit (mis. migrasi baris v1.4.0 yang sudah terbukti). */
        const val SUMBER_AUTO = "auto"

        /** Id pak GTA DE dari SHA-1 file (dari validator). */
        fun gtaDePakId(sha1Hex: String): String = "sha1:${sha1Hex.lowercase()}"

        /** Id semu untuk kandidat scan yang belum terikat .pak — stabil per nilai kunci (dedupe). */
        fun scanPakId(keyHex: String): String {
            val bytes = runCatching {
                ByteArray(keyHex.length / 2) { i ->
                    keyHex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
                }
            }.getOrElse { keyHex.toByteArray() }
            val sha1 = MessageDigest.getInstance("SHA-1").digest(bytes)
                .joinToString("") { "%02x".format(it.toInt() and 0xFF) }
            return "scan:${sha1.take(16)}"
        }

        /** true bila pak_id adalah id semu kandidat scan (belum terikat .pak). */
        fun isScanPakId(pakId: String): Boolean = pakId.startsWith("scan:")

        internal val COLUMNS = arrayOf(
            "pak_id", "pak_name", "cipher", "key_hex", "created_at", "terbukti", "sumber",
        )

        /** Kunci AES-256 harus 64 karakter hex (32 byte). */
        fun isValidAesKeyHex(hex: String?): Boolean {
            if (hex == null) return false
            val h = hex.trim()
            if (h.length != 64) return false
            return h.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
        }

        fun normalizeKeyHex(hex: String): String = hex.trim().lowercase()
    }

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            "CREATE TABLE $TABLE (" +
                "pak_id TEXT NOT NULL, " +
                "pak_name TEXT NOT NULL, " +
                "cipher TEXT NOT NULL, " +
                "key_hex TEXT NOT NULL, " +
                "created_at INTEGER NOT NULL, " +
                "terbukti INTEGER NOT NULL DEFAULT 0, " +
                "sumber TEXT NOT NULL DEFAULT '$SUMBER_SCAN', " +
                "PRIMARY KEY (pak_id, cipher))",
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        if (oldVersion < 2) {
            // v1 -> v2: tambah kolom status. Semua baris v1.4.0 sudah
            // terbukti menurut aturan lama (hanya kunci terbukti yang
            // disimpan); asal persisnya tidak dicatat -> "auto".
            db.execSQL("ALTER TABLE $TABLE ADD COLUMN terbukti INTEGER NOT NULL DEFAULT 0")
            db.execSQL("ALTER TABLE $TABLE ADD COLUMN sumber TEXT NOT NULL DEFAULT '$SUMBER_SCAN'")
            db.execSQL("UPDATE $TABLE SET terbukti = 1, sumber = '$SUMBER_AUTO'")
        }
    }

    /**
     * Simpan / perbarui kunci.
     * [terbukti]=false untuk kandidat scan / input yang belum terbukti;
     * true untuk kunci yang SHA-1-nya sudah cocok. Default true menjaga
     * kompatibilitas pemanggil lama (kunci yang sudah terbukti).
     */
    fun saveKey(
        pakId: String,
        pakName: String,
        cipher: String,
        keyHex: String,
        terbukti: Boolean = true,
        sumber: String = SUMBER_AUTO,
    ): Boolean {
        val values = ContentValues().apply {
            put("pak_id", pakId)
            put("pak_name", pakName)
            put("cipher", cipher)
            put("key_hex", normalizeKeyHex(keyHex))
            put("created_at", System.currentTimeMillis())
            put("terbukti", if (terbukti) 1 else 0)
            put("sumber", sumber)
        }
        return writableDatabase.insertWithOnConflict(
            TABLE, null, values, SQLiteDatabase.CONFLICT_REPLACE,
        ) != -1L
    }

    /**
     * Simpan SATU kandidat hasil scan — LANGSUNG ke SQL dengan
     * terbukti=0 (kebijakan v1.5.0: jangan tunggu SHA-1 cocok).
     * Kunci yang sama tidak disimpan dua kali (INSERT OR IGNORE).
     * [source] mis. "libUE4.so" / "libil2cpp.so" — tampil di layar
     * Kunci Tersimpan sebagai nama baris.
     */
    fun saveScanCandidate(keyHex: String, cipher: String, source: String): Boolean {
        val norm = normalizeKeyHex(keyHex)
        // SM4 = 16 byte (32 hex), AES = 32 byte (64 hex); yang lain ditolak.
        if (norm.length != 32 && norm.length != 64) return false
        if (!norm.all { it in '0'..'9' || it in 'a'..'f' }) return false
        val values = ContentValues().apply {
            put("pak_id", scanPakId(norm))
            put("pak_name", "Kandidat scan — $source")
            put("cipher", cipher)
            put("key_hex", norm)
            put("created_at", System.currentTimeMillis())
            put("terbukti", 0)
            put("sumber", SUMBER_SCAN)
        }
        return writableDatabase.insertWithOnConflict(
            TABLE, null, values, SQLiteDatabase.CONFLICT_IGNORE,
        ) != -1L
    }

    /**
     * Tandai kunci sebagai TERBUKTI untuk satu .pak (SHA-1 cocok).
     * - Baris kandidat scan (pak_id "scan:...") DIPINDAH ke pak_id
     *   .pak target (pak_id + pak_name diganti, terbukti=1).
     * - Baris .pak lain yang sama kuncinya: dibuat baris BARU untuk
     *   .pak target (asosiasi .pak lama tetap utuh).
     * - Baris .pak target itu sendiri: cukup tandai terbukti=1.
     * Mengembalikan true bila ada baris yang ditulis.
     */
    fun markProven(
        pakId: String,
        cipher: String,
        keyHex: String,
        targetPakId: String,
        targetPakName: String,
    ): Boolean {
        val db = writableDatabase
        val norm = normalizeKeyHex(keyHex)
        // Cari baris sumber (pak_id, cipher) — pakai key_hex untuk memastikan kunci sama.
        var sourceRow: SavedKey? = null
        db.query(
            TABLE, COLUMNS, "pak_id = ? AND cipher = ? AND key_hex = ?",
            arrayOf(pakId, cipher, norm), null, null, null,
        ).use { c ->
            if (c.moveToFirst()) sourceRow = rowFromCursor(c)
        }
        val sumber = sourceRow?.sumber ?: SUMBER_AUTO
        return if (sourceRow == null) {
            // Tidak ada baris sumber (mis. kunci dari dialog yang belum
            // tersimpan) — buat baris terbukti baru untuk .pak target.
            saveKey(targetPakId, targetPakName, cipher, norm, terbukti = true, sumber = sumber)
        } else if (isScanPakId(pakId)) {
            // Kandidat scan: pindah ke .pak target.
            db.delete(TABLE, "pak_id = ? AND cipher = ?", arrayOf(pakId, cipher))
            saveKey(targetPakId, targetPakName, cipher, norm, terbukti = true, sumber = sumber)
        } else if (pakId == targetPakId) {
            // Baris .pak target itu sendiri: tandai terbukti.
            val values = ContentValues().apply {
                put("terbukti", 1)
                put("created_at", System.currentTimeMillis())
            }
            db.update(TABLE, values, "pak_id = ? AND cipher = ?", arrayOf(pakId, cipher)) > 0
        } else {
            // Baris .pak lain: tambah baris baru untuk .pak target.
            saveKey(targetPakId, targetPakName, cipher, norm, terbukti = true, sumber = sumber)
        }
    }

    /** Ambil kunci tersimpan untuk satu pak + cipher, atau null. */
    fun getKey(pakId: String, cipher: String): String? {
        readableDatabase.query(
            TABLE, arrayOf("key_hex"), "pak_id = ? AND cipher = ?",
            arrayOf(pakId, cipher), null, null, null,
        ).use { c ->
            if (c.moveToFirst()) return c.getString(0)
        }
        return null
    }

    /** Semua kunci tersimpan, terbaru dulu (untuk layar Kunci Tersimpan). */
    fun listAll(): List<SavedKey> {
        val out = ArrayList<SavedKey>()
        readableDatabase.query(
            TABLE, COLUMNS, null, null, null, null, "created_at DESC",
        ).use { c ->
            while (c.moveToNext()) {
                out += rowFromCursor(c)
            }
        }
        return out
    }

    /**
     * Semua kunci dalam URUTAN COBA saat membuka .pak terenkripsi:
     * yang terbukti dulu, lalu yang belum terbukti; di dalam tiap
     * kelompok, yang paling lama tersimpan dulu. Didup per nilai kunci
     * (kunci yang sama di beberapa baris hanya dicoba sekali).
     */
    fun listTryOrder(): List<SavedKey> {
        val out = ArrayList<SavedKey>()
        val seen = HashSet<String>()
        readableDatabase.query(
            TABLE, COLUMNS, null, null, null, null, "terbukti DESC, created_at ASC",
        ).use { c ->
            while (c.moveToNext()) {
                val row = rowFromCursor(c)
                if (seen.add(row.keyHex)) out += row
            }
        }
        return out
    }

    /** Jumlah kandidat yang belum terbukti (untuk teks status). */
    fun countUnproven(): Int {
        readableDatabase.query(
            TABLE, arrayOf("COUNT(*)"), "terbukti = 0", null, null, null, null,
        ).use { c ->
            if (c.moveToFirst()) return c.getInt(0)
        }
        return 0
    }

    /** Hapus satu kunci tersimpan. */
    fun deleteKey(pakId: String, cipher: String): Boolean {
        return writableDatabase.delete(
            TABLE, "pak_id = ? AND cipher = ?", arrayOf(pakId, cipher),
        ) > 0
    }

    private fun rowFromCursor(c: android.database.Cursor): SavedKey = SavedKey(
        pakId = c.getString(0),
        pakName = c.getString(1),
        cipher = c.getString(2),
        keyHex = c.getString(3),
        createdAt = c.getLong(4),
        terbukti = c.getInt(5) != 0,
        sumber = c.getString(6) ?: SUMBER_SCAN,
    )
}
