package com.hozinking.pakunpacker

import android.graphics.BitmapFactory
import android.net.Uri
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.view.WindowManager
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.widget.addTextChangedListener
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.google.android.material.chip.Chip
import com.hozinking.pakunpacker.databinding.ActivityMainBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.FilterInputStream
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.util.zip.ZipFile

/**
 * Pak Unpacker — unpack file .pak PUBG Mobile (analisis saja).
 * UNPACK ONLY: tidak ada repack, modding, patching, atau kirim data.
 * Semua file lewat SAF; engine native hanya bekerja di cacheDir.
 *
 * Dua keluarga pak didukung (port subsistem .pak PUBG dari
 * tahubulat-save-tool, baca-saja):
 * - PUBGM Global (Tencent): engine native pr-pak-tool (list/extract,
 *   V7+V11, indeks terenkripsi, verifikasi SHA-1).
 * - Pak standar Epic (UE4/UE5): pembaca Kotlin murni UePak
 *   (indeks polos/terenkripsi AES-256 dengan kunci terbukti;
 *   ZSTD/Oodle tidak didekompresi modul murni ini — dinyatakan
 *   jujur per entri, bukan crash).
 * Keluarga dideteksi dari isi berkas (footer), bukan ekstensi.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private val adapter = EntriesAdapter()

    private var pakUri: Uri? = null
    private var pakDisplayName: String? = null
    private var cachedPakFile: File? = null
    private var cachedPakUri: Uri? = null
    private var selectedLibraryFile: File? = null
    private var selectedLibraryName: String? = null
    private var selectedLibraryUri: Uri? = null
    private var rootLibraryPath: String? = null
    private var selectedLibraryCandidates: List<NativeKeyScanner.Candidate> = emptyList()
    private var pakFileSize: Long = -1
    private var pakMtime: Long = 0
    private var allEntries: List<PakEntry> = emptyList()
    /** Daftar paralel allEntries untuk filter/urut/cache (port PubgPak). */
    private var allInfos: List<PakEntryInfo> = emptyList()
    private var pakVersion: Int = 0
    private var pakMount: String = ""
    private var pakFamily: UeKeluargaPak = UeKeluargaPak.TIDAK_DIKENAL
    /** Hasil buka pak standar (null bila keluarga PUBGM / belum dibuka). */
    private var stdResult: UePakHasil? = null
    private var lastListFromCache = false
    private var outputTreeUri: Uri? = null
    private var pendingSingleEntry: PakEntry? = null
    private var extractRootCache: File? = null
    private var extractDoneFor: String? = null
    private var isWorking = false
    @Volatile private var latestProvenKeyHex: String? = null

    private var currentCategory = PubgCategory.SEMUA
    private var currentSort = PubgSortMode.BAWAAN
    private var currentQuery = ""

    private val logLines = ArrayList<String>()
    private val engineLogLimit = 500

    private val prefs by lazy { getSharedPreferences("pak_keys", MODE_PRIVATE) }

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
        pakFileSize = size
        pakMtime = 0
        cachedPakFile = null
        cachedPakUri = null
        resetPakState()
        binding.tvPakInfo.text = "File: $pakDisplayName (${formatSize(size)})"
        binding.btnList.isEnabled = true
        binding.btnExtract.isEnabled = false
        appendLog("Dipilih: $pakDisplayName")
    }

    private val pickLibraryLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@registerForActivityResult
        try {
            contentResolver.takePersistableUriPermission(uri, android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION)
        } catch (_: SecurityException) { /* streaming scan still works for this session */ }
        val (name, size) = SafHelper.queryNameAndSize(this, uri)
        val libraryName = name ?: uri.lastPathSegment ?: "library.so"
        if (!UeDiscovery.ekstensiLibrary(libraryName)) {
            toast("Pilih library .so, .dll, atau .dylib")
            return@registerForActivityResult
        }
        setWorking(true)
        binding.progressBar.isIndeterminate = size <= 0
        binding.progressBar.max = size.coerceAtMost(Int.MAX_VALUE.toLong()).toInt().coerceAtLeast(1)
        binding.progressBar.progress = 0
        binding.tvProgress.text = "Menyiapkan scan: $libraryName"
        binding.tvResult.text = "Memindai $libraryName… kandidat AES belum dianggap valid sampai cocok dengan SHA-1 index pak."
        logLines.clear()
        binding.tvLog.text = ""
        appendLog("Scan dimulai: $libraryName${if (size >= 0) " · ${formatSize(size)}" else " · ukuran tidak diketahui"}")
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val input = contentResolver.openInputStream(uri) ?: error("File tidak bisa dibaca")
                var lastProgress = 0L
                val scan = NativeKeyScanner.scan(input, libraryName, NativeKeyScanner.ProgressListener { p ->
                    if (p.bytesScanned - lastProgress >= 1024 * 1024 || p.candidate != null) {
                        lastProgress = p.bytesScanned
                        runOnUiThread {
                            if (!isFinishing && !isDestroyed) {
                                if (size > 0) binding.progressBar.progress = p.bytesScanned.coerceAtMost(size).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                                binding.tvProgress.text = "Memindai $libraryName · ${formatSize(p.bytesScanned)}${if (size > 0) " / ${formatSize(size)}" else ""} · ${p.candidatesEmitted} kandidat"
                                if (p.candidate == null) appendLog("Progres scan: ${formatSize(p.bytesScanned)} dibaca, ${p.candidatesEmitted} kandidat")
                                p.candidate?.let { c -> appendLog("Kandidat ${c.cipher} terdeteksi (${c.source}); belum terbukti terhadap pak") }
                            }
                        }
                    }
                }) { true }
                withContext(Dispatchers.Main) {
                    selectedLibraryFile?.delete()
                    selectedLibraryFile = null
                    selectedLibraryName = libraryName
                    selectedLibraryUri = uri
                    rootLibraryPath = null
                    selectedLibraryCandidates = scan.candidates
                    val sizeLabel = if (size >= 0) formatSize(size) else formatSize(scan.bytesScanned)
                    val retainedNote = if (scan.candidatesTruncated) " (maksimal ${NativeKeyScanner.MAX_RETAINED_CANDIDATES} per algoritma disiapkan untuk verifikasi)" else ""
                    val aesCount = scan.candidates.count { it.cipher == NativeKeyScanner.Cipher.AES_256 }
                    val sm4Count = scan.candidates.count { it.cipher == NativeKeyScanner.Cipher.SM4 }
                    binding.progressBar.isIndeterminate = false
                    binding.progressBar.progress = binding.progressBar.max
                    binding.tvProgress.text = "Scan selesai · ${formatSize(scan.bytesScanned)} · AES: $aesCount · SM4 informasional: $sm4Count"
                    binding.tvResult.text = "Scan selesai: $libraryName · $sizeLabel · ${scan.candidatesEmitted} kandidat$retainedNote. Kandidat hanya disimpan sementara untuk pemeriksaan; key AES permanen disimpan per pak setelah SHA-1 index cocok."
                    appendLog("Scan selesai: $libraryName · ${formatSize(scan.bytesScanned)} · total=${scan.candidatesEmitted}, AES tersimpan=${scan.candidates.count { it.cipher == NativeKeyScanner.Cipher.AES_256 }}, SM4 informasional=${scan.candidates.count { it.cipher == NativeKeyScanner.Cipher.SM4 }}, truncated=${scan.candidatesTruncated}")
                    setWorking(false)
                    if (pakFamily == UeKeluargaPak.STANDAR && (pakUri != null || cachedPakFile != null)) listEntries()
                }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    binding.tvResult.text = "Pemindaian gagal: ${t.message ?: t.javaClass.simpleName}"
                    appendLog("Scan gagal: ${t.message ?: t.javaClass.simpleName}")
                    setWorking(false)
                }
            }
        }
    }

    private fun promptRootLibraryPath() {
        val input = EditText(this).apply {
            hint = "/data/app/.../lib/arm64/libUE4.so"
            inputType = InputType.TYPE_CLASS_TEXT
            setSingleLine(true)
        }
        AlertDialog.Builder(this)
            .setTitle("Root scan · Magisk / KernelSU")
            .setMessage("Masukkan path absolut satu file library game. Aplikasi meminta akses su untuk membaca file itu saja; tidak mengubah file atau partisi apa pun.")
            .setView(input)
            .setNegativeButton("Batal", null)
            .setPositiveButton("Scan sekali") { _, _ ->
                val path = input.text.toString().trim()
                val lower = path.lowercase()
                if (!path.startsWith("/") || !(lower.endsWith(".so") || lower.endsWith(".dll") || lower.endsWith(".dylib"))) {
                    toast("Path harus absolut dan menunjuk file .so/.dll/.dylib")
                } else scanRootLibrary(path)
            }
            .show()
    }

    private fun scanRootLibrary(path: String) {
        setWorking(true)
        binding.progressBar.isIndeterminate = true
        binding.tvProgress.text = "Menunggu izin root · $path"
        binding.tvResult.text = "Meminta izin root lalu memindai file secara streaming…"
        logLines.clear()
        binding.tvLog.text = ""
        appendLog("Root scan dimulai, path tunggal read-only: $path")
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val quoted = "'" + path.replace("'", "'\\''") + "'"
                val process = ProcessBuilder("su", "-c", "cat $quoted 2>/dev/null").start()
                var lastProgress = 0L
                val scan = process.inputStream.use { input ->
                    NativeKeyScanner.scan(input, path.substringAfterLast('/'), NativeKeyScanner.ProgressListener { p ->
                        if (p.bytesScanned - lastProgress >= 1024 * 1024 || p.candidate != null) {
                            lastProgress = p.bytesScanned
                            runOnUiThread {
                                if (!isFinishing && !isDestroyed) {
                                    binding.tvProgress.text = "Root scan · ${formatSize(p.bytesScanned)} · ${p.candidatesEmitted} kandidat"
                                    if (p.candidate == null) appendLog("Progres root scan: ${formatSize(p.bytesScanned)} dibaca, ${p.candidatesEmitted} kandidat")
                                    p.candidate?.let { c -> appendLog("Kandidat ${c.cipher} terdeteksi (${c.source}); belum terbukti terhadap pak") }
                                }
                            }
                        }
                    }) { true }
                }
                val exit = process.waitFor()
                if (exit != 0) error("Root read gagal (exit $exit). Pastikan su diizinkan dan path benar.")
                withContext(Dispatchers.Main) {
                    selectedLibraryFile?.delete()
                    selectedLibraryFile = null
                    selectedLibraryName = path.substringAfterLast('/')
                    selectedLibraryUri = null
                    rootLibraryPath = path
                    selectedLibraryCandidates = scan.candidates
                    binding.progressBar.isIndeterminate = false
                    binding.tvProgress.text = "Root scan selesai · ${formatSize(scan.bytesScanned)} · ${scan.candidatesEmitted} kandidat"
                    binding.tvResult.text = "Root scan selesai · ${formatSize(scan.bytesScanned)} · ${scan.candidatesEmitted} kandidat. Kandidat belum valid sampai SHA-1 index pak cocok; key terbukti disimpan per pak."
                    appendLog("Root scan read-only selesai: ${formatSize(scan.bytesScanned)}, total=${scan.candidatesEmitted}, AES=${scan.candidates.count { it.cipher == NativeKeyScanner.Cipher.AES_256 }}, SM4 informasional=${scan.candidates.count { it.cipher == NativeKeyScanner.Cipher.SM4 }}, truncated=${scan.candidatesTruncated}.")
                    setWorking(false)
                    if (pakFamily == UeKeluargaPak.STANDAR && (pakUri != null || cachedPakFile != null)) listEntries()
                }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    binding.tvResult.text = "Root scan gagal: ${t.message ?: t.javaClass.simpleName}"
                    appendLog("Root scan gagal: ${t.message ?: t.javaClass.simpleName}")
                    setWorking(false)
                }
            }
        }
    }

    // ---------- PUBGM: key auto-discovery ----------

    private fun openCachedPak(cached: File) {
        pakFileSize = cached.length()
        pakMtime = cached.lastModified()
        pakFamily = try {
            UeDiscovery.sniffBerkas(cached)
        } catch (t: Throwable) {
            UeKeluargaPak.TIDAK_DIKENAL
        }
        runOnUiThread { appendLog("Keluarga: ${pakFamily.label}") }
        when (pakFamily) {
            UeKeluargaPak.PUBGM -> listEntriesPubgm(cached)
            UeKeluargaPak.STANDAR -> listEntriesStd(cached)
            UeKeluargaPak.TIDAK_DIKENAL -> runOnUiThread {
                binding.tvResult.text = "File ini bukan .pak Unreal yang dikenal (footer standar maupun PUBGM tidak ditemukan)."
                setWorking(false)
            }
        }
    }

    private suspend fun listEntriesStd(cached: File) {
        if (cached.length() > batasStdBytes) {
            withContext(Dispatchers.Main) {
                binding.tvResult.text = "Pak standar ini ${formatSize(cached.length())} — terlalu besar untuk dibaca modul murni (batas ${formatSize(batasStdBytes)} di memori)."
                appendLog("Pak standar ditolak: melebihi batas muat")
                setWorking(false)
            }
            return
        }
        withContext(Dispatchers.Main) {
            binding.tvResult.text = "Membaca index pak standar…"
            binding.tvProgress.text = "Membaca pak ${formatSize(cached.length())} dan memverifikasi key tersimpan/kandidat…"
            binding.progressBar.isIndeterminate = true
            binding.progressBar.visibility = View.VISIBLE
        }
        val bytes = try { cached.readBytes() } catch (t: Throwable) {
            withContext(Dispatchers.Main) { binding.tvResult.text = "Gagal membaca file: ${t.message}"; appendLog("Pak read gagal: ${t.message}"); setWorking(false) }
            return
        }
        val pakId = pakKeyStoreId()
        latestProvenKeyHex = null
        val savedKey = prefs.getString(pakId, null)?.let { UeDiscovery.hexKeBytes(it) }
        appendLog("Key tersimpan ${if (savedKey != null) "ditemukan" else "tidak ada"} untuk identity privat pak $pakId")
        val result = UeDiscovery.bukaPakSimpananDulu(
            pak = bytes,
            kunciSimpanan = savedKey,
            sumberKandidat = emptyList(),
            hapusSimpanan = { prefs.edit().remove(pakId).apply() },
            simpanTerbukti = { key, _ -> prefs.edit().putString(pakId, key.hexUe()).apply() },
            keyTerbukti = { key, reason ->
                latestProvenKeyHex = key.hexUe()
                runOnUiThread { appendLog("KEY AES-256 TERBUKTI & DISIMPAN privat untuk pak ini ($reason): ${key.hexUe()}"); binding.tvProgress.text = "Key terbukti SHA-1 dan tersimpan privat untuk pak ini." }
            },
            temukan = {
                val openAgain: (() -> java.io.InputStream)? = when {
                    selectedLibraryUri != null -> ({ contentResolver.openInputStream(selectedLibraryUri!!) ?: error("Library SAF terpilih tidak bisa dibuka kembali") })
                    selectedLibraryFile != null -> ({ selectedLibraryFile!!.inputStream() })
                    rootLibraryPath != null -> ({
                        val quoted = "'" + rootLibraryPath!!.replace("'", "'\\''") + "'"
                        val proc = ProcessBuilder("su", "-c", "cat $quoted 2>/dev/null").start()
                        object : FilterInputStream(proc.inputStream) {
                            override fun close() { super.close(); val code = proc.waitFor(); if (code != 0) throw IllegalStateException("Root read failed ($code); check the single selected file path and su permission") }
                        }
                    })
                    else -> null
                }
                UeDiscovery.temukanKunci(
                    pak = bytes,
                    sumberKandidat = emptyList(),
                    kandidatPraPindai = selectedLibraryCandidates,
                    streamLibrary = openAgain,
                    onProof = { candidate, attempt, passed -> runOnUiThread {
                        appendLog("AES proof #$attempt from ${candidate.source}: ${if (passed) "SHA-1 PASS" else "no match"}")
                        binding.tvProgress.text = "Memverifikasi kandidat AES $attempt terhadap SHA-1 index…"
                    } },
                    onScanProgress = NativeKeyScanner.ProgressListener { p ->
                        if (p.candidate != null || p.bytesScanned % (8L * 1024 * 1024) < 64 * 1024) runOnUiThread {
                            binding.tvProgress.text = "Re-scan untuk bukti ${formatSize(p.bytesScanned)} · ${p.candidatesEmitted} kandidat"
                            if (p.candidate == null) appendLog("Proof scan: ${formatSize(p.bytesScanned)} dibaca, ${p.candidatesEmitted} kandidat diproses")
                            p.candidate?.let { appendLog("Kandidat AES untuk bukti: ${it.source}") }
                        }
                    },
                )
            },
        )
        if (result.hasError) {
            withContext(Dispatchers.Main) { binding.tvResult.text = "Scan/buka pak gagal: ${result.message}"; appendLog("Pak scan error: ${result.message}"); setWorking(false) }
            return
        }
        val opened = result.result
        if (opened == null) {
            withContext(Dispatchers.Main) {
                val footerEncrypted = runCatching { UeStdPak.bacaFooter(bytes).indeksTerenkripsi }.getOrDefault(false)
                setWorking(false)
                if (footerEncrypted && latestProvenKeyHex == null && !result.message.contains("TERBUKTI", true)) showKeyDialog(bytes, pakId)
                else binding.tvResult.text = "Key terbukti mungkin tersimpan, tetapi index gagal diparsing: ${result.message}"
            }
            return
        }
        withContext(Dispatchers.Main) {
            stdResult = opened; pakVersion = opened.versi; pakMount = opened.mountPoint; lastListFromCache = false
            val entries = opened.entri.map { e ->
                PakEntry(name = e.nama ?: "(tanpa nama #${e.idx})", size = e.ukuran, compressedSize = e.ukuranTerkompresi, hash = "", compression = e.metodeKompresi, encrypted = if (e.terenkripsi) 1 else 0, flag = e.flagEnkripsi, keyId = e.idKunciEnkripsi, offset = e.offset, compressionLabelOverride = e.namaMetodeKompresi)
            }
            allInfos = toInfos(entries); allEntries = entries
            val provenKey = opened.kunciIndeksHex?.takeIf { result.message.contains("TERBUKTI", true) || result.fromSaved } ?: latestProvenKeyHex
            finishList(buildString { append("Berhasil: ${entries.size} entri ditemukan. ${result.message}"); if (provenKey != null) append("\nKey AES-256 TERBUKTI: $provenKey\nTersimpan privat di perangkat untuk pak ini.") })
            if (provenKey != null) appendLog("KEY AES-256 TERBUKTI & DISIMPAN untuk pak ini: $provenKey")
            if (opened.catatan.isNotEmpty()) appendLog("Catatan pak: ${opened.catatan.joinToString(" | ")}")
        }
    }

    /** Dialog tempel kunci AES-256 (hex/base64) untuk indeks pak standar terenkripsi. */
    private fun showKeyDialog(bytes: ByteArray, pakId: String) {
        val input = EditText(this).apply { hint = "Kunci AES-256 (64 hex / base64)"; inputType = InputType.TYPE_CLASS_TEXT }
        AlertDialog.Builder(this).setTitle("Indeks terenkripsi — kunci AES-256")
            .setMessage("Pak standar ini indeksnya terenkripsi. Tempel kunci AES-256-nya; kunci dibuktikan dulu lewat SHA-1 index di footer — yang gagal tidak dipakai atau disimpan.")
            .setView(input).setPositiveButton("Buka") { _, _ ->
                val key = UeDiscovery.parseKunciManual(input.text.toString())
                if (key == null) { toast("Kunci tidak dikenali (butuh 64 hex / base64 32 byte)"); return@setPositiveButton }
                setWorking(true); binding.progressBar.isIndeterminate = true
                lifecycleScope.launch(Dispatchers.IO) {
                    val proven = runCatching { UeStdPak.kunciTerbukti(bytes, UeStdPak.bacaFooter(bytes), key) }.getOrDefault(false)
                    if (!proven) withContext(Dispatchers.Main) { setWorking(false); binding.tvResult.text = "Kunci tidak terbukti (SHA-1 index tidak cocok) — tidak dipakai."; appendLog("Manual key gagal proof SHA-1; tidak disimpan") }
                    else {
                        prefs.edit().putString(pakId, key.hexUe()).apply()
                        val opened = runCatching { UePak.buka(bytes, key) }.getOrNull()
                        withContext(Dispatchers.Main) {
                            setWorking(false)
                            if (opened == null) { binding.tvResult.text = "Key terbukti dan disimpan, tetapi index gagal diurai."; return@withContext }
                            val entries = opened.entri.map { e -> PakEntry(name=e.nama ?: "(tanpa nama #${e.idx})", size=e.ukuran, compressedSize=e.ukuranTerkompresi, hash="", compression=e.metodeKompresi, encrypted=if(e.terenkripsi) 1 else 0, flag=e.flagEnkripsi, keyId=e.idKunciEnkripsi, offset=e.offset, compressionLabelOverride=e.namaMetodeKompresi) }
                            stdResult=opened; pakVersion=opened.versi; pakMount=opened.mountPoint; allInfos=toInfos(entries); allEntries=entries
                            finishList("Berhasil: ${entries.size} entri ditemukan (manual key TERBUKTI).\nKey AES-256: ${key.hexUe()}\nTersimpan privat untuk pak ini.")
                            appendLog("Manual key lolos SHA-1 proof dan disimpan privat untuk pak ini")
                        }
                    }
                }
            }.setNegativeButton("Batal", null).show()
    }

    // ---------- OBB ----------

    /** Pilih .obb → daftar .pak di dalamnya → pilih satu → buka seperti .pak biasa. */
    private fun openObb(uri: Uri) {
        setWorking(true)
        binding.tvResult.text = "Membaca .obb…"
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val obbFile = File(cacheDir, "selected.obb")
                SafHelper.copyUriToFile(this@MainActivity, uri, obbFile)
                // Existing OBB extraction and listing logic continues below.
                openObbExisting(obbFile)
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) { setWorking(false); binding.tvResult.text = "Gagal membaca .obb: ${t.message}" }
            }
        }
    }

    // ---------- Extract ----------

    private fun extractAll() {
        val treeUri = outputTreeUri ?: return
        when (pakFamily) { UeKeluargaPak.PUBGM -> extractAllPubgm(treeUri); UeKeluargaPak.STANDAR -> extractAllStd(treeUri); UeKeluargaPak.TIDAK_DIKENAL -> return }
    }

    /** Salin .pak yang dipilih ke cacheDir supaya engine native bisa membukanya. */
    private fun pakKeyStoreId(): String {
        val identity = buildString { append(pakUri?.toString() ?: cachedPakUri?.toString() ?: pakDisplayName ?: "pak"); append('|').append(pakDisplayName ?: "pak").append('|').append(pakFileSize) }
        val digest = MessageDigest.getInstance("SHA-256").digest(identity.toByteArray(Charsets.UTF_8))
        return "pak:" + digest.joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    private fun appendLog(line: String) {
        if (line.isEmpty()) return
        logLines.add(line.take(500))
        if (logLines.size > engineLogLimit) logLines.removeAt(0)
        binding.tvLog.text = logLines.joinToString("\n")
        binding.scrollLog.post { binding.scrollLog.fullScroll(View.FOCUS_DOWN) }
    }

    private fun setWorking(working: Boolean) {
        isWorking = working
        if (!working) binding.progressBar.isIndeterminate = false
        binding.btnPickPak.isEnabled = !working
        binding.btnPickLibrary.isEnabled = !working
        binding.btnRootScan.isEnabled = !working
        binding.btnPickObb.isEnabled = !working
        binding.btnList.isEnabled = !working && (pakUri != null || cachedPakFile != null)
        binding.btnExtract.isEnabled = !working && allEntries.isNotEmpty()
        binding.btnSort.isEnabled = !working && allEntries.isNotEmpty()
        binding.btnSummary.isEnabled = !working && allEntries.isNotEmpty()
        binding.progressBar.visibility = if (working) View.VISIBLE else View.GONE
    }

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()

    private fun formatSize(bytes: Long): String = when {
        bytes < 1024 -> "$bytes B"
        bytes < 1024 * 1024 -> "%.1f KB".format(bytes / 1024.0)
        bytes < 1024L * 1024 * 1024 -> "%.1f MB".format(bytes / (1024.0 * 1024.0))
        else -> "%.2f GB".format(bytes / (1024.0 * 1024.0 * 1024.0))
    }
}
