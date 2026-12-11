package com.hozinking.pakunpacker.gtade

import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.hozinking.pakunpacker.R
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Layar "Kunci Tersimpan" (v1.4.0) — UI TIPIS untuk KeyStoreDb (SQLite).
 *
 * Menampilkan semua kunci yang pernah TERBUKTI BENAR dan otomatis
 * tersimpan: nama .pak, jenis enkripsi (SM4 / AES), tanggal simpan,
 * dan kunci (hex, dipotong tampilannya). Satu baris = satu kunci,
 * dengan tombol Hapus. Tanpa RecyclerView/adapter baru — baris dibuat
 * programatik di LinearLayout di dalam ScrollView, cukup untuk
 * daftar kunci yang jumlahnya kecil.
 */
class KeyStoreActivity : AppCompatActivity() {

    private val dateFmt = SimpleDateFormat("dd MMM yyyy HH:mm", Locale("id", "ID"))

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_key_store)
        findViewById<Button>(R.id.btnCloseKeys).setOnClickListener { finish() }
        loadKeys()
    }

    private fun loadKeys() {
        lifecycleScope.launch(Dispatchers.IO) {
            val keys = runCatching {
                KeyStoreDb(this@KeyStoreActivity).use { it.listAll() }
            }.getOrElse { emptyList() }
            withContext(Dispatchers.Main) { renderKeys(keys) }
        }
    }

    private fun renderKeys(keys: List<KeyStoreDb.SavedKey>) {
        val container = findViewById<LinearLayout>(R.id.llKeysContainer)
        val empty = findViewById<TextView>(R.id.tvKeysEmpty)
        container.removeAllViews()
        empty.visibility = if (keys.isEmpty()) View.VISIBLE else View.GONE
        for (k in keys) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(28, 20, 28, 20)
                setBackgroundResource(R.drawable.card_istana)
            }
            val title = TextView(this).apply {
                text = "${k.pakName}  •  ${k.cipher}"
                textSize = 15f
                setTextColor(getColor(R.color.istana_text))
            }
            val date = TextView(this).apply {
                text = "Disimpan: ${dateFmt.format(Date(k.createdAt))}"
                textSize = 12f
                setTextColor(getColor(R.color.istana_secondary))
            }
            val keyHex = TextView(this).apply {
                // Tampilkan ujung kunci saja — cukup untuk mengenali,
                // tidak memajang kunci penuh di layar.
                val h = k.keyHex
                text = if (h.length > 16) "Kunci: …${h.takeLast(12)}" else "Kunci: $h"
                textSize = 12f
                setTypeface(android.graphics.Typeface.MONOSPACE)
                setTextColor(getColor(R.color.istana_muted))
            }
            val del = Button(this).apply {
                text = "Hapus kunci ini"
                setOnClickListener {
                    lifecycleScope.launch(Dispatchers.IO) {
                        runCatching {
                            KeyStoreDb(this@KeyStoreActivity).use { db ->
                                db.deleteKey(k.pakId, k.cipher)
                            }
                        }
                        withContext(Dispatchers.Main) {
                            Toast.makeText(
                                this@KeyStoreActivity,
                                "Kunci ${k.pakName} (${k.cipher}) dihapus.",
                                Toast.LENGTH_SHORT,
                            ).show()
                            loadKeys()
                        }
                    }
                }
            }
            row.addView(title)
            row.addView(date)
            row.addView(keyHex)
            row.addView(del)
            val params = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = 20 }
            container.addView(row, params)
        }
    }
}
