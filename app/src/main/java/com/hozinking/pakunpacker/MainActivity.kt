package com.hozinking.pakunpacker

import android.net.Uri
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.widget.addTextChangedListener
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.hozinking.pakunpacker.databinding.ActivityMainBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File

/**
 * Pak Unpacker — unpack file .pak PUBG Mobile (analisis saja).
 * UNPACK ONLY: tidak ada repack, modding, patching, atau kirim data.
 * Semua file lewat SAF; engine native hanya bekerja di cacheDir.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private val adapter = EntriesAdapter()

    private var pakUri: Uri? = null
    private var pakDisplayName: String? = null
    private var cachedPakFile: File? = null
    private var cachedPakUri: Uri? = null
    private var allEntries: List<PakEntry> = emptyList()
    private var pakVersion: Int = 0
    private var outputTreeUri: Uri? = null
    private var isWorking = false

    private val logLines = ArrayList<String>()

    private val pickPakLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        try {
            contentResolver.takePersistableUriPermission(
                uri, android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION
            )
        } catch (_: SecurityException) {
            // Izin persist gagal — tetap lanjut, Uri masih bisa dibaca sesi ini.
        }
        pakUri = uri
        val (name, size) = SafHelper.queryNameAndSize(this, uri)
        pakDisplayName = name ?: uri.lastPathSegment ?: "file.pak"
        binding.tvPakInfo.text = "File: $pakDisplayName (${formatSize(size)})"
        binding.btnList.isEnabled = true
        binding.btnExtract.isEnabled = false
        allEntries = emptyList()
        adapter.submitList(emptyList())
        binding.tvHeaderInfo.text = ""
        binding.tvResult.text = ""
        appendLog("Dipilih: $pakDisplayName")
    }

    private val pickOutputLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocumentTree()
    ) { uri ->
        if (uri == null) {
            toast("Folder output tidak dipilih")
            return@registerForActivityResult
        }
        try {
            contentResolver.takePersistableUriPermission(
                uri,
                android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION or
                    android.content.Intent.FLAG_GRANT_WRITE_URI_PERMISSION
            )
        } catch (_: SecurityException) {
            // Lanjut tanpa persist — folder masih bisa dipakai sesi ini.
        }
        outputTreeUri = uri
        extractAll()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.tvEngineVersion.text = "Engine: ${safeEngineVersion()}"
        NativeLib.loadError?.let { err ->
            Toast.makeText(this, "Engine native gagal dimuat: ${err.message}", Toast.LENGTH_LONG).show()
        }
        binding.rvEntries.layoutManager = LinearLayoutManager(this)
        binding.rvEntries.adapter = adapter

        binding.btnPickPak.setOnClickListener {
            if (isWorking) return@setOnClickListener
            pickPakLauncher.launch(arrayOf("*/*"))
        }
        binding.btnList.setOnClickListener { if (!isWorking) listEntries() }
        binding.btnExtract.setOnClickListener {
            if (isWorking || allEntries.isEmpty()) return@setOnClickListener
            pickOutputLauncher.launch(null)
        }
        binding.etSearch.addTextChangedListener { text ->
            val q = text?.toString()?.trim()?.lowercase().orEmpty()
            adapter.submitList(
                if (q.isEmpty()) allEntries
                else allEntries.filter { it.name.lowercase().contains(q) }
            )
            binding.tvCount.text = "${adapter.itemCount} dari ${allEntries.size} file"
        }

        NativeLib.logListener = { _, msg -> onNativeLog(msg) }
    }

    override fun onDestroy() {
        NativeLib.logListener = null
        super.onDestroy()
    }

    // ---------- Daftar isi ----------

    private fun listEntries() {
        val uri = pakUri ?: return
        setWorking(true)
        binding.tvResult.text = "Membaca index .pak…"
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val cached = ensureCachedPak(uri)
                val json = JSONObject(NativeLib.listEntries(cached.absolutePath))
                withContext(Dispatchers.Main) {
                    if (json.optBoolean("ok")) {
                        pakVersion = json.optInt("version")
                        allEntries = parseEntries(json)
                        adapter.submitList(allEntries)
                        binding.tvHeaderInfo.text = buildString {
                            append("Versi pak: $pakVersion")
                            append("  •  Game: ${json.optString("gameId")}")
                            append("\nMount: ${json.optString("mountPoint")}")
                            append("  •  Ukuran file: ${formatSize(json.optLong("fileSize"))}")
                        }
                        binding.tvCount.text = "${allEntries.size} file"
                        binding.btnExtract.isEnabled = true
                        binding.tvResult.text =
                            "Berhasil: ${allEntries.size} entri ditemukan."
                        appendLog("Index OK: ${allEntries.size} entri, versi $pakVersion")
                    } else {
                        val code = json.optInt("code")
                        val detail = json.optString("detail")
                        binding.tvResult.text = errorMessage(code)
                        appendLog("Gagal baca index: $detail (kode $code)")
                    }
                }
            } catch (e: Exception) {
                withContext(Dispatchers.Main) {
                    binding.tvResult.text = "Gagal membaca file: ${e.message}"
                    appendLog("Error: ${e.message}")
                }
            } finally {
                withContext(Dispatchers.Main) { setWorking(false) }
            }
        }
    }

    private fun parseEntries(json: JSONObject): List<PakEntry> {
        val arr = json.optJSONArray("entries") ?: return emptyList()
        val list = ArrayList<PakEntry>(arr.length())
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            list.add(
                PakEntry(
                    name = o.optString("name"),
                    size = o.optLong("size"),
                    compressedSize = o.optLong("compressedSize"),
                    hash = o.optString("hash"),
                    compression = o.optInt("compression"),
                    encrypted = o.optInt("encrypted"),
                    flag = o.optInt("flag"),
                    keyId = o.optInt("keyId")
                )
            )
        }
        return list
    }

    // ---------- Extract ----------

    private fun extractAll() {
        val pak = cachedPakFile ?: return
        val treeUri = outputTreeUri ?: return
        setWorking(true)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        binding.progressBar.visibility = View.VISIBLE
        binding.progressBar.max = allEntries.size.coerceAtLeast(1)
        binding.progressBar.progress = 0
        binding.tvProgress.text = "Menyiapkan…"
        binding.tvResult.text = ""
        logLines.clear()
        binding.tvLog.text = ""
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val cacheOut = File(cacheDir, "extract").apply {
                    deleteRecursively()
                    mkdirs()
                }
                val json = JSONObject(NativeLib.extractAll(pak.absolutePath, cacheOut.absolutePath))
                if (!json.optBoolean("ok")) {
                    val code = json.optInt("code")
                    withContext(Dispatchers.Main) {
                        binding.tvResult.text = errorMessage(code)
                        appendLog("Extract gagal: ${json.optString("detail")} (kode $code)")
                    }
                    return@launch
                }
                val extractRoot = File(json.optString("extractRoot"))
                // Hasil verifikasi SHA-1 (stored bytes) dari engine native.
                // PENTING: Hash di index adalah SHA-1 dari data TERSIMPAN
                // (terkompresi/terenkripsi) di dalam .pak — bukan dari isi
                // file hasil extract. Terbukti di file 4.6.0: 456/457 cocok
                // untuk stored bytes, hanya 2/457 untuk isi file.
                val verifyJson = JSONObject(NativeLib.verifyResults())
                val verifyArr = verifyJson.optJSONArray("results")
                val badVerify = ArrayList<String>()
                var verifyOk = 0
                if (verifyArr != null) {
                    for (i in 0 until verifyArr.length()) {
                        val o = verifyArr.getJSONObject(i)
                        if (o.optInt("ok") == 1) verifyOk++ else badVerify.add(o.optString("name"))
                    }
                }
                val files = extractRoot.walkTopDown()
                    .filter { it.isFile }
                    .toList()
                val failures = ArrayList<String>()
                withContext(Dispatchers.Main) {
                    binding.progressBar.max = files.size.coerceAtLeast(1)
                    binding.tvProgress.text = "Menyalin ke folder output… 0/${files.size}"
                }
                files.forEachIndexed { index, file ->
                    val rel = file.relativeTo(extractRoot).path.replace(File.separatorChar, '/')
                    try {
                        SafHelper.copyFileToTree(this@MainActivity, treeUri, rel, file)
                    } catch (e: Exception) {
                        failures.add("$rel (gagal salin: ${e.message})")
                    }
                    withContext(Dispatchers.Main) {
                        binding.progressBar.progress = index + 1
                        binding.tvProgress.text =
                            "Menyalin ke folder output… ${index + 1}/${files.size}"
                    }
                }
                val totalBytes = files.sumOf { it.length() }
                withContext(Dispatchers.Main) {
                    binding.tvProgress.text =
                        "Selesai: ${files.size} file, ${formatSize(totalBytes)}"
                    binding.tvResult.text = buildString {
                        append("Extract selesai: ${files.size} file.\n")
                        append("Verifikasi SHA-1 (data tersimpan): $verifyOk OK")
                        if (badVerify.isNotEmpty()) {
                            append(", ${badVerify.size} tidak cocok:\n")
                            append(badVerify.take(10).joinToString("\n"))
                            if (badVerify.size > 10) append("\n…dan ${badVerify.size - 10} lagi")
                        }
                        if (failures.isNotEmpty()) {
                            append("\nGagal menyalin ${failures.size} file:\n")
                            append(failures.take(10).joinToString("\n"))
                        }
                    }
                    appendLog("Extract selesai: ${files.size} file, SHA-1 $verifyOk OK")
                }
            } catch (e: Exception) {
                withContext(Dispatchers.Main) {
                    binding.tvResult.text = "Extract gagal: ${e.message}"
                    appendLog("Error: ${e.message}")
                }
            } finally {
                withContext(Dispatchers.Main) {
                    window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                    setWorking(false)
                }
            }
        }
    }

    // ---------- Util ----------

    /** Salin .pak yang dipilih ke cacheDir supaya engine native bisa membukanya. */
    private fun ensureCachedPak(uri: Uri): File {
        val dest = File(cacheDir, "pak_input.pak")
        if (cachedPakUri == uri && cachedPakFile?.exists() == true) {
            return dest
        }
        SafHelper.copyUriToFile(this, uri, dest)
        cachedPakFile = dest
        cachedPakUri = uri
        return dest
    }

    private fun onNativeLog(msg: String) {
        // Baris "[0001](12345) FileName: ..." = progres per entri.
        val m = Regex("^\\[(\\d+)\\]\\(\\d+\\) FileName: (.+)$").find(msg.trim())
        runOnUiThread {
            if (m != null) {
                val done = m.groupValues[1].toIntOrNull() ?: 0
                binding.progressBar.progress = done + 1
                binding.tvProgress.text =
                    "Extract: ${done + 1}/${allEntries.size} — ${m.groupValues[2].substringAfterLast('/')}"
            }
            appendLog(msg.trim())
        }
    }

    private fun appendLog(line: String) {
        if (line.isEmpty()) return
        logLines.add(line)
        if (logLines.size > 400) logLines.removeAt(0)
        binding.tvLog.text = logLines.joinToString("\n")
        binding.scrollLog.post { binding.scrollLog.fullScroll(View.FOCUS_DOWN) }
    }

    private fun setWorking(working: Boolean) {
        isWorking = working
        binding.btnPickPak.isEnabled = !working
        binding.btnList.isEnabled = !working && pakUri != null
        binding.btnExtract.isEnabled = !working && allEntries.isNotEmpty()
        binding.progressBar.visibility = if (working) View.VISIBLE else binding.progressBar.visibility
    }

    private fun safeEngineVersion(): String = try {
        NativeLib.engineVersion()
    } catch (t: Throwable) {
        // Gagal load library itu UnsatisfiedLinkError (Error, bukan Exception).
        "tidak bisa dimuat: ${t.message}"
    }

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()

    private fun formatSize(bytes: Long): String = when {
        bytes < 0 -> "?"
        bytes >= 1_048_576 -> "%.2f MB".format(bytes / 1_048_576.0)
        bytes >= 1024 -> "%.1f KB".format(bytes / 1024.0)
        else -> "$bytes B"
    }

    /** Pesan error berbahasa Indonesia untuk kode error native (engine.h). */
    private fun errorMessage(code: Int): String = when (code) {
        -1 -> "File tidak bisa dibuka. Coba pilih ulang file .pak-nya."
        -2 -> "File terlalu kecil, bukan file .pak."
        -3 -> "Bukan file .pak PUBG Mobile (magic tidak dikenal)."
        -4 -> "Index gagal di-decrypt. File bukan .pak PUBG Mobile Global/Lite/CN yang didukung, atau file rusak."
        -5 -> "Hash index tidak cocok — file .pak rusak."
        -6 -> "Jumlah entri tidak valid — file .pak rusak."
        -7 -> "Gagal membaca daftar entri — file .pak rusak."
        -8 -> "Text section tidak ditemukan — versi pak tidak didukung atau file rusak."
        -9 -> "Folder output tidak bisa dibuat."
        -10 -> "Ekstraksi gagal di tengah jalan. Cek log di bawah."
        -11 -> "Gagal membaca footer file .pak."
        else -> "Terjadi kesalahan (kode $code)."
    }
}
