package com.hozinking.pakunpacker.gtade

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper

/**
 * Penyimpanan kunci enkripsi (SM4 / AES) di SQLite — v1.4.0.
 *
 * Sebelum v1.4.0 kunci hanya ada di SharedPreferences `pak_keys`
 * (jalur legacy) dan tidak ada penyimpanan untuk kunci AES GTA DE.
 * SQLite dipakai (SQLiteOpenHelper saja, tanpa dependency baru)
 * supaya aplikasi tetap ringan.
 *
 * Aturan simpan (JANGAN dilanggar):
 * - Kunci HANYA disimpan setelah TERBUKTI BENAR: SM4 = kunci berhasil
 *   membuka pak (jalur legacy), AES = SHA-1 index cocok dengan footer
 *   DAN index berhasil di-parse (C++). Kunci yang gagal verifikasi
 *   TIDAK PERNAH disimpan.
 * - Satu baris per (pak, cipher). Simpan ulang = ganti nilai lama.
 *
 * Identitas pak (pak_id):
 * - GTA DE: "sha1:<SHA-1 file .pak>" (stabil walau nama/path berubah).
 * - Legacy (PUBGM): id yang sama dengan SharedPreferences lama
 *   ("pak:<sha256 uri|nama|ukuran>") supaya cocok dengan simpanan lama.
 */
class KeyStoreDb(context: Context) : SQLiteOpenHelper(context, DATABASE_NAME, null, DATABASE_VERSION) {

    data class SavedKey(
        val pakId: String,
        val pakName: String,
        val cipher: String,
        val keyHex: String,
        val createdAt: Long,
    )

    companion object {
        const val DATABASE_NAME = "pak_keys.db"
        const val DATABASE_VERSION = 1
        const val CIPHER_SM4 = "SM4"
        const val CIPHER_AES = "AES"
        private const val TABLE = "keys"

        /** Id pak GTA DE dari SHA-1 file (dari validator). */
        fun gtaDePakId(sha1Hex: String): String = "sha1:${sha1Hex.lowercase()}"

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
                "PRIMARY KEY (pak_id, cipher))",
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        // v1: belum ada migrasi.
    }

    /** Simpan / perbarui kunci. Panggil HANYA setelah kunci terbukti benar. */
    fun saveKey(pakId: String, pakName: String, cipher: String, keyHex: String): Boolean {
        val values = ContentValues().apply {
            put("pak_id", pakId)
            put("pak_name", pakName)
            put("cipher", cipher)
            put("key_hex", normalizeKeyHex(keyHex))
            put("created_at", System.currentTimeMillis())
        }
        return writableDatabase.insertWithOnConflict(
            TABLE, null, values, SQLiteDatabase.CONFLICT_REPLACE,
        ) != -1L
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
            TABLE, arrayOf("pak_id", "pak_name", "cipher", "key_hex", "created_at"),
            null, null, null, null, "created_at DESC",
        ).use { c ->
            while (c.moveToNext()) {
                out += SavedKey(
                    pakId = c.getString(0),
                    pakName = c.getString(1),
                    cipher = c.getString(2),
                    keyHex = c.getString(3),
                    createdAt = c.getLong(4),
                )
            }
        }
        return out
    }

    /** Hapus satu kunci tersimpan. */
    fun deleteKey(pakId: String, cipher: String): Boolean {
        return writableDatabase.delete(
            TABLE, "pak_id = ? AND cipher = ?", arrayOf(pakId, cipher),
        ) > 0
    }
}
