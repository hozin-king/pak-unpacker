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
import java.io.RandomAccessFile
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

    private var currentCategory = PubgCategory.SEMUA
    private var currentSort = PubgSortMode.BAWAAN
    private var currentQuery = ""

    private val logLines = ArrayList<String>()
    private val engineLogLimit = 80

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
        binding.tvResult.text = "Memindai $libraryName… file dibaca bertahap, tanpa dimuat penuh ke RAM."
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val input = contentResolver.openInputStream(uri) ?: error("File tidak bisa dibaca")
                val scan = NativeKeyScanner.scan(input, libraryName) { true }
                withContext(Dispatchers.Main) {
                    selectedLibraryFile?.delete()
                    selectedLibraryFile = null
                    selectedLibraryName = libraryName
                    selectedLibraryCandidates = scan.candidates
                    val sizeLabel = if (size >= 0) formatSize(size) else formatSize(scan.bytesScanned)
                    val retainedNote = if (scan.candidatesTruncated) " (maksimal ${NativeKeyScanner.MAX_RETAINED_CANDIDATES} per algoritma disiapkan untuk verifikasi)" else ""
                    binding.tvResult.text = "Scan selesai: $libraryName · $sizeLabel · ${scan.candidatesEmitted} kandidat$retainedNote. AES disimpan hanya setelah SHA-1 index cocok."
                    appendLog("Scan sekali selesai: $libraryName · ${formatSize(scan.bytesScanned)} · ${scan.candidatesEmitted} kandidat.")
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
        binding.tvResult.text = "Meminta izin root lalu memindai file secara streaming…"
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val quoted = "'" + path.replace("'", "'\\''") + "'"
                val process = ProcessBuilder("su", "-c", "cat $quoted 2>/dev/null").start()
                val scan = process.inputStream.use { NativeKeyScanner.scan(it, path.substringAfterLast('/')) { true } }
                val exit = process.waitFor()
                if (exit != 0) error("Root read gagal (exit $exit). Pastikan su diizinkan dan path benar.")
                withContext(Dispatchers.Main) {
                    selectedLibraryFile?.delete()
                    selectedLibraryFile = null
                    selectedLibraryName = path.substringAfterLast('/')
                    selectedLibraryCandidates = scan.candidates
                    binding.tvResult.text = "Root scan selesai · ${formatSize(scan.bytesScanned)} · ${scan.candidatesEmitted} kandidat. Hanya AES yang lolos SHA-1 pak akan dipakai/disimpan."
                    appendLog("Root scan read-only selesai: ${formatSize(scan.bytesScanned)}, ${scan.candidatesEmitted} kandidat.")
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

    private val pickObbLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        try {
            contentResolver.takePersistableUriPermission(
                uri, android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION
            )
        } catch (_: SecurityException) {
            // Lanjut tanpa persist — sesi ini masih bisa membaca.
        }
        openObb(uri)
    }

    private val pickOutputLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocumentTree()
    ) { uri ->
        if (uri == null) {
            toast("Folder output tidak dipilih")
            pendingSingleEntry = null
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
        val single = pendingSingleEntry
        pendingSingleEntry = null
        if (single != null) extractSingleToTree(single) else extractAll()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.tvEngineVersion.text = if (NativeLib.isLoaded) "Engine native: siap" else "Engine native PUBGM: tidak tersedia"
        if (!NativeLib.isLoaded) appendLog("Native engine gagal dimuat: ${NativeLib.loadError?.message}")
        // Engine native hanya dipakai keluarga PUBGM. Pak standar
        // dibaca modul Kotlin murni, jadi tombol Lihat Isi tidak
        // dikunci bila .so gagal dimuat — listEntries menolak
        // sendiri bila keluarga PUBGM tanpa engine.
        binding.rvEntries.layoutManager = LinearLayoutManager(this)
        binding.rvEntries.adapter = adapter
        adapter.onItemClick = { entry -> showEntryDetail(entry) }

        buildCategoryChips()

        binding.btnPickPak.setOnClickListener {
            if (isWorking) return@setOnClickListener
            pickPakLauncher.launch(arrayOf("*/*"))
        }
        binding.btnPickLibrary.setOnClickListener {
            if (!isWorking) pickLibraryLauncher.launch(arrayOf("*/*"))
        }
        binding.btnRootScan.setOnClickListener { if (!isWorking) promptRootLibraryPath() }
        binding.btnPickObb.setOnClickListener {
            if (isWorking) return@setOnClickListener
            pickObbLauncher.launch(arrayOf("*/*"))
        }
        binding.btnList.setOnClickListener { if (!isWorking) listEntries() }
        binding.btnExtract.setOnClickListener {
            if (isWorking || allEntries.isEmpty()) return@setOnClickListener
            pickOutputLauncher.launch(null)
        }
        binding.btnSort.setOnClickListener { if (!isWorking) showSortDialog() }
        binding.btnSummary.setOnClickListener {
            if (!isWorking && allEntries.isNotEmpty()) showSummary()
        }
        binding.etSearch.addTextChangedListener { text ->
            currentQuery = text?.toString()?.trim().orEmpty()
            applyFilters()
        }

        NativeLib.logListener = { _, msg -> onNativeLog(msg) }
    }

    override fun onDestroy() {
        NativeLib.logListener = null
        super.onDestroy()
    }

    private fun resetPakState() {
        allEntries = emptyList()
        allInfos = emptyList()
        adapter.submitList(emptyList())
        pakVersion = 0
        pakMount = ""
        pakFamily = UeKeluargaPak.TIDAK_DIKENAL
        stdResult = null
        lastListFromCache = false
        extractRootCache = null
        extractDoneFor = null
        currentCategory = PubgCategory.SEMUA
        currentSort = PubgSortMode.BAWAAN
        currentQuery = ""
        binding.etSearch.setText("")
        binding.tvHeaderInfo.text = ""
        binding.tvResult.text = ""
        binding.tvCount.text = ""
        buildCategoryChips()
    }

    // ---------- Chip kategori + saringan ----------

    private fun buildCategoryChips() {
        val group = binding.chipGroupKategori
        group.removeAllViews()
        for (cat in PubgCategory.values()) {
            val chip = Chip(this).apply {
                text = cat.label
                isCheckable = true
                isChecked = cat == currentCategory
                setOnClickListener {
                    currentCategory = cat
                    applyFilters()
                }
            }
            group.addView(chip)
        }
        updateChipCounts()
    }

    private fun updateChipCounts() {
        val counts = allInfos.groupingBy { PubgPak.categoryOf(it.name) }.eachCount()
        val group = binding.chipGroupKategori
        for (i in 0 until group.childCount) {
            val chip = group.getChildAt(i) as? Chip ?: continue
            val cat = PubgCategory.values().getOrNull(i) ?: continue
            val n = if (cat == PubgCategory.SEMUA) allInfos.size else counts[cat] ?: 0
            chip.text = if (allInfos.isEmpty()) cat.label else "${cat.label} ($n)"
        }
    }

    /** Saring (cari + kategori) → urutkan → dahulukan kecocokan persis → tampilkan. */
    private fun applyFilters() {
        if (allInfos.isEmpty()) {
            adapter.submitList(emptyList())
            binding.tvCount.text = ""
            return
        }
        var shown = PubgPak.filter(allInfos, currentQuery, currentCategory)
        shown = PubgPak.urutkan(shown, currentSort)
        shown = PubgPak.dahulukanPersis(shown, currentQuery)
        // Pemetaan lewat idx (PakEntryInfo.idx = posisi di allEntries).
        val entries = shown.mapNotNull { info -> allEntries.getOrNull(info.idx) }
        adapter.submitList(entries)
        binding.tvCount.text = "${entries.size} dari ${allEntries.size} file"
        binding.btnSort.text = "Urutkan: ${currentSort.label}"
    }

    private fun toInfos(entries: List<PakEntry>): List<PakEntryInfo> =
        entries.mapIndexed { idx, e ->
            PakEntryInfo(
                idx = idx,
                name = e.name,
                size = e.size,
                compSize = e.compressedSize,
                compMethod = e.compression,
                encFlag = e.flag,
                offset = e.offset,
                encrypted = e.encrypted == 1,
            )
        }

    // ---------- Daftar isi ----------

    private fun listEntries() {
        if (pakUri != null) {
            setWorking(true)
            binding.tvResult.text = "Menyalin file ke cache…"
            lifecycleScope.launch(Dispatchers.IO) {
                try {
                    val cached = ensureCachedPak(pakUri!!)
                    openCachedPak(cached)
                } catch (t: Throwable) {
                    withContext(Dispatchers.Main) {
                        binding.tvResult.text = "Gagal membaca file: ${t.message}"
                        appendLog("Error: ${t.message}")
                        setWorking(false)
                    }
                }
            }
            return
        }
        // Jalur OBB: cachedPakFile sudah diisi openObb.
        val cached = cachedPakFile ?: return
        setWorking(true)
        binding.tvResult.text = "Membaca index .pak…"
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                openCachedPak(cached)
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    binding.tvResult.text = "Gagal membaca file: ${t.message}"
                    appendLog("Error: ${t.message}")
                    setWorking(false)
                }
            }
        }
    }

    /** Buka berkas .pak yang sudah ada di cacheDir: deteksi keluarga dari isi, lalu baca indeks. */
    private suspend fun openCachedPak(cached: File) {
        pakFileSize = cached.length()
        pakMtime = cached.lastModified()
        pakFamily = try {
            UeDiscovery.sniffBerkas(cached)
        } catch (t: Throwable) {
            UeKeluargaPak.TIDAK_DIKENAL
        }
        withContext(Dispatchers.Main) {
            appendLog("Keluarga: ${pakFamily.label}")
        }
        when (pakFamily) {
            UeKeluargaPak.PUBGM -> listEntriesPubgm(cached)
            UeKeluargaPak.STANDAR -> listEntriesStd(cached)
            UeKeluargaPak.TIDAK_DIKENAL -> withContext(Dispatchers.Main) {
                binding.tvResult.text =
                    "File ini bukan .pak Unreal yang dikenal (footer standar maupun PUBGM tidak ditemukan)."
                appendLog("Sniff gagal: bukan pak Unreal")
                setWorking(false)
            }
        }
    }

    // ----- Keluarga PUBGM (engine native + cache indeks) -----

    private suspend fun listEntriesPubgm(cached: File) {
        if (!NativeLib.isLoaded) {
            withContext(Dispatchers.Main) {
                binding.tvResult.text = "Engine native gagal dimuat, tidak bisa membaca .pak PUBGM."
                setWorking(false)
            }
            return
        }
        // Cache indeks (port PubgPak): bila cache sahih (ukuran+mtime
        // cocok, format diperiksa fail-closed), pakai tanpa panggil native.
        val cacheDir = File(cacheDir, "index_cache").apply { mkdirs() }
        val cacheFile = File(
            cacheDir,
            PubgPak.cacheFileName(pakDisplayName ?: "pak", pakFileSize, pakMtime),
        )
        val cachedData = try {
            if (cacheFile.isFile) PubgPak.parseCache(cacheFile.readText()) else null
        } catch (t: Throwable) {
            null
        }
        if (cachedData != null &&
            cachedData.pakSize == pakFileSize && cachedData.pakMtime == pakMtime
        ) {
            val entries = cachedData.entries.map { info ->
                PakEntry(
                    name = info.name, size = info.size, compressedSize = info.compSize,
                    hash = "", compression = info.compMethod, encrypted = if (info.encrypted) 1 else 0,
                    flag = info.encFlag, keyId = -1, offset = info.offset,
                )
            }
            withContext(Dispatchers.Main) {
                pakVersion = cachedData.version
                pakMount = cachedData.mount
                allInfos = cachedData.entries
                allEntries = entries
                lastListFromCache = true
                finishList("Indeks dimuat dari cache (${entries.size} entri).")
            }
            return
        }
        withContext(Dispatchers.Main) { binding.tvResult.text = "Membaca index .pak…" }
        try {
            val json = JSONObject(NativeLib.listEntries(cached.absolutePath))
            // Parse daftar entri di thread IO: pak besar bisa punya
            // puluhan ribu entri, parse di main thread = ANR.
            val parsed = if (json.optBoolean("ok")) parseEntries(json) else emptyList()
            withContext(Dispatchers.Main) {
                if (json.optBoolean("ok")) {
                    pakVersion = json.optInt("version")
                    pakMount = json.optString("mountPoint")
                    allInfos = toInfos(parsed)
                    allEntries = parsed
                    lastListFromCache = false
                    // Simpan cache untuk buka berikutnya.
                    try {
                        cacheFile.writeText(
                            PubgPak.serializeCache(
                                pakFileSize, pakMtime, pakVersion, pakMount, allInfos,
                            ),
                        )
                    } catch (t: Throwable) {
                        appendLog("Cache indeks gagal ditulis: ${t.message}")
                    }
                    finishList("Berhasil: ${parsed.size} entri ditemukan.")
                    appendLog("Index OK: ${parsed.size} entri, versi $pakVersion")
                } else {
                    val code = json.optInt("code")
                    val detail = json.optString("detail")
                    binding.tvResult.text = errorMessage(code)
                    appendLog("Gagal baca index: $detail (kode $code)")
                    setWorking(false)
                }
            }
        } catch (t: Throwable) {
            // Throwable, bukan Exception: panggilan native yang gagal
            // load melempar UnsatisfiedLinkError (Error) — kalau hanya
            // Exception yang ditangkap, app crash di sini.
            withContext(Dispatchers.Main) {
                binding.tvResult.text = "Gagal membaca file: ${t.message}"
                appendLog("Error: ${t.message}")
                setWorking(false)
            }
        }
    }

    private fun finishList(pesan: String) {
        applyFilters()
        updateChipCounts()
        binding.tvHeaderInfo.text = buildString {
            append("Versi pak: $pakVersion")
            append("  •  ${pakFamily.label}")
            append("\nMount: $pakMount")
            append("  •  Ukuran file: ${formatSize(pakFileSize)}")
            if (lastListFromCache) append("  •  dari cache indeks")
        }
        binding.btnExtract.isEnabled = true
        binding.tvResult.text = pesan
        setWorking(false)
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

    // ----- Keluarga standar Epic (Kotlin murni, UePak) -----

    /** Batas muat pak standar ke memori: UePak membaca seluruh berkas sebagai ByteArray. */
    private val batasStdBytes: Long = 256L * 1024 * 1024

    private suspend fun listEntriesStd(cached: File) {
        if (cached.length() > batasStdBytes) {
            withContext(Dispatchers.Main) {
                binding.tvResult.text =
                    "Pak standar ini ${formatSize(cached.length())} — terlalu besar untuk dibaca " +
                        "modul murni (batas ${formatSize(batasStdBytes)} di memori)."
                appendLog("Pak standar ditolak: melebihi batas muat")
                setWorking(false)
            }
            return
        }
        withContext(Dispatchers.Main) { binding.tvResult.text = "Membaca index pak standar…" }
        val bytes = try {
            cached.readBytes()
        } catch (t: Throwable) {
            withContext(Dispatchers.Main) {
                binding.tvResult.text = "Gagal membaca file: ${t.message}"
                setWorking(false)
            }
            return
        }
        val pakId = "${pakDisplayName ?: "pak"}|${pakFileSize}|${pakMtime}"
        // A proven AES key is bound to this pak; the key remains private to app storage.
        val kunciSimpanan = prefs.getString(pakId, null)?.let { UeDiscovery.hexKeBytes(it) }
        if (selectedLibraryFile != null) appendLog("Memeriksa key AES dari ${selectedLibraryName ?: selectedLibraryFile?.name}; hanya SHA-1 index yang cocok akan disimpan")
        val buka = UeDiscovery.bukaPakSimpananDulu(
            pak = bytes,
            kunciSimpanan = kunciSimpanan,
            sumberKandidat = listOfNotNull(selectedLibraryFile),
            hapusSimpanan = { prefs.edit().remove(pakId).apply() },
            simpanTerbukti = { kunci, _ -> prefs.edit().putString(pakId, kunci.hexUe()).apply() },
            temukan = { UeDiscovery.temukanKunci(bytes, listOfNotNull(selectedLibraryFile), selectedLibraryCandidates) },
        )
        val hasil = buka.hasil
        if (hasil == null) {
            // Indeks terenkripsi tanpa kunci terbukti → tawarkan tempel kunci manual.
            val footerTerenkripsi = try {
                UeStdPak.bacaFooter(bytes).indeksTerenkripsi
            } catch (t: Throwable) {
                false
            }
            withContext(Dispatchers.Main) {
                setWorking(false)
                if (footerTerenkripsi) {
                    appendLog("Indeks terenkripsi, kunci belum terbukti: ${buka.pesanKunci}")
                    showKeyDialog(bytes, pakId)
                } else {
                    binding.tvResult.text = "Gagal membuka pak standar: ${buka.pesanKunci}"
                    appendLog("Buka pak standar gagal: ${buka.pesanKunci}")
                }
            }
            return
        }
        withContext(Dispatchers.Main) {
            stdResult = hasil
            pakVersion = hasil.versi
            pakMount = hasil.mountPoint
            lastListFromCache = false
            val entries = hasil.entri.map { e ->
                PakEntry(
                    name = e.nama ?: "(tanpa nama #${e.idx})",
                    size = e.ukuran,
                    compressedSize = e.ukuranTerkompresi,
                    hash = "",
                    compression = e.metodeKompresi,
                    encrypted = if (e.terenkripsi) 1 else 0,
                    flag = e.flagEnkripsi,
                    keyId = e.idKunciEnkripsi,
                    offset = e.offset,
                    compressionLabelOverride = e.namaMetodeKompresi,
                )
            }
            allInfos = toInfos(entries)
            allEntries = entries
            finishList(
                "Berhasil: ${entries.size} entri ditemukan. ${buka.pesanKunci}",
            )
            if (hasil.catatan.isNotEmpty()) {
                appendLog("Catatan pak: " + hasil.catatan.joinToString(" | "))
            }
        }
    }

    /** Dialog tempel kunci AES-256 (hex/base64) untuk indeks pak standar terenkripsi. */
    private fun showKeyDialog(bytes: ByteArray, pakId: String) {
        val input = EditText(this).apply {
            hint = "Kunci AES-256 (64 hex / base64)"
            inputType = InputType.TYPE_CLASS_TEXT
        }
        AlertDialog.Builder(this)
            .setTitle("Indeks terenkripsi — kunci AES-256")
            .setMessage(
                "Pak standar ini indeksnya terenkripsi. Tempel kunci AES-256-nya; " +
                    "kunci dibuktikan dulu lewat SHA-1 indeks di footer — kunci yang tidak " +
                    "terbukti tidak dipakai.",
            )
            .setView(input)
            .setPositiveButton("Buka") { _, _ ->
                val kunci = UeDiscovery.parseKunciManual(input.text.toString())
                if (kunci == null) {
                    toast("Kunci tidak dikenali (butuh 64 hex / base64 32 byte)")
                    return@setPositiveButton
                }
                setWorking(true)
                lifecycleScope.launch(Dispatchers.IO) {
                    val terbukti = try {
                        val f = UeStdPak.bacaFooter(bytes)
                        UeStdPak.kunciTerbukti(bytes, f, kunci)
                    } catch (t: Throwable) {
                        false
                    }
                    if (!terbukti) {
                        withContext(Dispatchers.Main) {
                            setWorking(false)
                            binding.tvResult.text =
                                "Kunci tidak terbukti (SHA-1 indeks tidak cocok) — tidak dipakai."
                        }
                        return@launch
                    }
                    prefs.edit().putString(pakId, kunci.hexUe()).apply()
                    val hasil = try {
                        UePak.buka(bytes, kunci)
                    } catch (t: Throwable) {
                        null
                    }
                    withContext(Dispatchers.Main) {
                        setWorking(false)
                        if (hasil == null) {
                            binding.tvResult.text = "Kunci terbukti, tetapi indeks pak gagal diurai."
                            return@withContext
                        }
                        stdResult = hasil
                        pakVersion = hasil.versi
                        pakMount = hasil.mountPoint
                        val entries = hasil.entri.map { e ->
                            PakEntry(
                                name = e.nama ?: "(tanpa nama #${e.idx})",
                                size = e.ukuran,
                                compressedSize = e.ukuranTerkompresi,
                                hash = "",
                                compression = e.metodeKompresi,
                                encrypted = if (e.terenkripsi) 1 else 0,
                                flag = e.flagEnkripsi,
                                keyId = e.idKunciEnkripsi,
                                offset = e.offset,
                                compressionLabelOverride = e.namaMetodeKompresi,
                            )
                        }
                        allInfos = toInfos(entries)
                        allEntries = entries
                        finishList("Berhasil: ${entries.size} entri ditemukan (kunci manual TERBUKTI).")
                    }
                }
            }
            .setNegativeButton("Batal", null)
            .show()
    }

    // ---------- OBB ----------

    /** Pilih .obb → daftar .pak di dalamnya → pilih satu → buka seperti .pak biasa. */
    private fun openObb(uri: Uri) {
        setWorking(true)
        binding.tvResult.text = "Membaca .obb…"
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val obbFile = File(cacheDir, "obb_input.obb")
                SafHelper.copyUriToFile(this@MainActivity, uri, obbFile)
                val paks = RandomAccessFile(obbFile, "r").use { raf ->
                    val indeks = ObbIndex(raf)
                    if (indeks.error != null) {
                        throw IllegalStateException("OBB tidak bisa dibaca: ${indeks.error}")
                    }
                    indeks.listPaks()
                }.filter { it.name.lowercase().endsWith(".pak") }
                withContext(Dispatchers.Main) {
                    setWorking(false)
                    if (paks.isEmpty()) {
                        binding.tvResult.text = "Tidak ada .pak di dalam .obb ini."
                        appendLog("OBB kosong dari .pak")
                        return@withContext
                    }
                    showObbPakPicker(obbFile, paks)
                }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    setWorking(false)
                    binding.tvResult.text = "Gagal membaca .obb: ${t.message}"
                    appendLog("Error OBB: ${t.message}")
                }
            }
        }
    }

    private fun showObbPakPicker(obbFile: File, paks: List<ObbPakEntry>) {
        val names = paks.map { "${it.name.substringAfterLast('/')} (${formatSize(it.size)})" }.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle("Pilih .pak di dalam .obb")
            .setItems(names) { _, which ->
                extractPakFromObb(obbFile, paks[which])
            }
            .setNegativeButton("Batal", null)
            .show()
    }

    private fun extractPakFromObb(obbFile: File, pak: ObbPakEntry) {
        setWorking(true)
        binding.tvResult.text = "Mengeluarkan ${pak.name.substringAfterLast('/')} dari .obb…"
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val dest = File(cacheDir, "pak_input.pak")
                // ZipFile menangani STORED maupun DEFLATED; jendela
                // offset langsung hanya dipakai bila ZipFile gagal.
                var ok = false
                try {
                    ZipFile(obbFile).use { zf ->
                        val entry = zf.getEntry(pak.name)
                            ?: error("Entri ${pak.name} tidak ditemukan di .obb")
                        zf.getInputStream(entry).use { input ->
                            FileOutputStream(dest).use { out -> input.copyTo(out) }
                        }
                    }
                    ok = true
                } catch (t: Throwable) {
                    appendLog("ZipFile gagal (${t.message}); coba jendela offset langsung")
                }
                if (!ok) {
                    if (pak.method != 0) {
                        throw IllegalStateException(
                            "Pak ini tersimpan terkompresi di dalam OBB (metode ${pak.method}, " +
                                "bukan STORED) dan ekstraksi ZIP-nya gagal — ekstrak OBB-nya dulu di PC.",
                        )
                    }
                    RandomAccessFile(obbFile, "r").use { raf ->
                        raf.seek(pak.dataOffset)
                        FileOutputStream(dest).use { out ->
                            var sisa = pak.size
                            val buf = ByteArray(64 * 1024)
                            while (sisa > 0) {
                                val n = raf.read(buf, 0, minOf(buf.size.toLong(), sisa).toInt())
                                if (n < 0) break
                                out.write(buf, 0, n)
                                sisa -= n
                            }
                            if (sisa != 0L) error("OBB terpotong saat membaca .pak")
                        }
                    }
                }
                withContext(Dispatchers.Main) {
                    pakUri = null
                    pakDisplayName = pak.name.substringAfterLast('/')
                    pakFileSize = dest.length()
                    pakMtime = obbFile.lastModified()
                    cachedPakFile = dest
                    cachedPakUri = null
                    resetPakState()
                    binding.tvPakInfo.text =
                        "File: $pakDisplayName (${formatSize(pakFileSize)}) — dari ${obbFile.name}"
                    binding.btnList.isEnabled = true
                    binding.btnExtract.isEnabled = false
                    appendLog("Pak dari OBB: $pakDisplayName")
                    setWorking(false)
                }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    setWorking(false)
                    binding.tvResult.text = "Gagal mengeluarkan .pak dari .obb: ${t.message}"
                    appendLog("Error OBB: ${t.message}")
                }
            }
        }
    }

    // ---------- Extract ----------

    private fun extractAll() {
        val treeUri = outputTreeUri ?: return
        when (pakFamily) {
            UeKeluargaPak.PUBGM -> extractAllPubgm(treeUri)
            UeKeluargaPak.STANDAR -> extractAllStd(treeUri)
            UeKeluargaPak.TIDAK_DIKENAL -> return
        }
    }

    /** Extract PUBGM ke cache lewat engine native, lalu salin ke folder SAF. */
    private fun extractAllPubgm(treeUri: Uri) {
        val pak = cachedPakFile ?: return
        if (!NativeLib.isLoaded) {
            binding.tvResult.text = "Engine native gagal dimuat, tidak bisa extract."
            return
        }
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
                val extractRoot = extractToCachePubgm(pak)
                if (extractRoot == null) {
                    withContext(Dispatchers.Main) {
                        binding.tvResult.text = "Extract gagal — cek log."
                    }
                    return@launch
                }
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
                // README ringkas di folder output (port PubgPak.buildReadme).
                try {
                    val readme = PubgPak.buildReadme(
                        listOf(PubgPak.pakStem(pakDisplayName ?: "pak") to allEntries.size),
                    )
                    File(extractRoot, "README.txt").writeText(readme)
                } catch (t: Throwable) {
                    appendLog("README gagal ditulis: ${t.message}")
                }
                val failures = copyExtractedToTree(extractRoot, treeUri)
                val files = extractRoot.walkTopDown().filter { it.isFile }.toList()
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
            } catch (t: Throwable) {
                // Throwable: lihat listEntriesPubgm — native Error (mis. library
                // gagal load) harus jadi pesan, bukan crash.
                withContext(Dispatchers.Main) {
                    binding.tvResult.text = "Extract gagal: ${t.message}"
                    appendLog("Error: ${t.message}")
                }
            } finally {
                withContext(Dispatchers.Main) {
                    window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                    setWorking(false)
                }
            }
        }
    }

    /** Extract native ke cache saja (dipakai extract semua + pratinjau + satu entri). */
    private suspend fun extractToCachePubgm(pak: File): File? {
        val key = pak.absolutePath + "|" + pak.length() + "|" + pak.lastModified()
        if (extractRootCache != null && extractDoneFor == key && extractRootCache!!.isDirectory) {
            return extractRootCache
        }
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
            return null
        }
        val root = File(json.optString("extractRoot"))
        extractRootCache = root
        extractDoneFor = key
        return root
    }

    /** Salin seluruh isi extractRoot ke folder SAF; kembalikan daftar kegagalan. */
    private suspend fun copyExtractedToTree(extractRoot: File, treeUri: Uri): List<String> {
        val files = extractRoot.walkTopDown().filter { it.isFile }.toList()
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
        return failures
    }

    /** Extract pak standar: per entri lewat UePak (Kotlin murni). */
    private fun extractAllStd(treeUri: Uri) {
        val hasil = stdResult ?: return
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
                val failures = ArrayList<String>()
                var okCount = 0
                hasil.entri.forEachIndexed { index, ue ->
                    val entry = allEntries.getOrNull(ue.idx)
                    val rel = entry?.let { PubgPak.destRelativePath(it.name) }
                    if (entry == null || rel == null) {
                        failures.add("${ue.nama ?: "#${ue.idx}"} (jalur tidak aman)")
                    } else {
                        try {
                            val bytes = hasil.ekstrak(ue)
                            val dest = File(cacheOut, rel.replace('/', File.separatorChar))
                            dest.parentFile?.mkdirs()
                            dest.writeBytes(bytes)
                            okCount++
                        } catch (t: Throwable) {
                            // ZSTD/Oodle di modul murni tidak didekompresi —
                            // gagal per entri, bukan crash, dan dicatat.
                            failures.add("${entry.name} (gagal: ${t.message})")
                        }
                    }
                    val done = index + 1
                    withContext(Dispatchers.Main) {
                        binding.progressBar.progress = done
                        binding.tvProgress.text = "Extract: $done/${hasil.entri.size}"
                    }
                }
                extractRootCache = cacheOut
                extractDoneFor = "std|" + (cachedPakFile?.absolutePath ?: "")
                try {
                    val readme = PubgPak.buildReadme(
                        listOf(PubgPak.pakStem(pakDisplayName ?: "pak") to allEntries.size),
                    )
                    File(cacheOut, "README.txt").writeText(readme)
                } catch (t: Throwable) {
                    appendLog("README gagal ditulis: ${t.message}")
                }
                val copyFailures = copyExtractedToTree(cacheOut, treeUri)
                val files = cacheOut.walkTopDown().filter { it.isFile }.toList()
                val totalBytes = files.sumOf { it.length() }
                withContext(Dispatchers.Main) {
                    binding.tvProgress.text =
                        "Selesai: ${files.size} file, ${formatSize(totalBytes)}"
                    binding.tvResult.text = buildString {
                        append("Extract selesai: $okCount entri OK")
                        if (failures.isNotEmpty() || copyFailures.isNotEmpty()) {
                            append("\nGagal ${failures.size + copyFailures.size}:\n")
                            append((failures + copyFailures).take(10).joinToString("\n"))
                            if (failures.size + copyFailures.size > 10) {
                                append("\n…dan ${failures.size + copyFailures.size - 10} lagi")
                            }
                        }
                    }
                    appendLog("Extract standar selesai: $okCount OK, ${failures.size} gagal")
                }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    binding.tvResult.text = "Extract gagal: ${t.message}"
                    appendLog("Error: ${t.message}")
                }
            } finally {
                withContext(Dispatchers.Main) {
                    window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                    setWorking(false)
                }
            }
        }
    }

    /** Extract satu entri ke folder SAF yang dipilih. */
    private fun extractSingleToTree(entry: PakEntry) {
        val treeUri = outputTreeUri ?: return
        val rel = PubgPak.destRelativePath(entry.name)
        if (rel == null) {
            binding.tvResult.text = "Jalur entri tidak aman, tidak bisa diekstrak."
            return
        }
        setWorking(true)
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val file: File? = when (pakFamily) {
                    UeKeluargaPak.PUBGM -> {
                        val pak = cachedPakFile ?: return@launch
                        val root = extractToCachePubgm(pak) ?: return@launch
                        File(root, rel.replace('/', File.separatorChar)).takeIf { it.isFile }
                    }
                    UeKeluargaPak.STANDAR -> {
                        val hasil = stdResult ?: return@launch
                        val ue = hasil.entri.getOrNull(allEntries.indexOf(entry)) ?: return@launch
                        val bytes = hasil.ekstrak(ue)
                        val tmp = File(cacheDir, "single_${entry.fileName}")
                        tmp.writeBytes(bytes)
                        tmp
                    }
                    UeKeluargaPak.TIDAK_DIKENAL -> null
                }
                if (file == null) {
                    withContext(Dispatchers.Main) {
                        binding.tvResult.text = "Entri tidak ditemukan di hasil extract."
                    }
                    return@launch
                }
                SafHelper.copyFileToTree(this@MainActivity, treeUri, rel, file)
                withContext(Dispatchers.Main) {
                    binding.tvResult.text = "Entri tersimpan: $rel"
                    appendLog("Extract satu entri: $rel")
                }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    binding.tvResult.text = "Extract entri gagal: ${t.message}"
                    appendLog("Error: ${t.message}")
                }
            } finally {
                withContext(Dispatchers.Main) { setWorking(false) }
            }
        }
    }

    /** Minta folder output dulu, lalu extract satu entri (dipakai tombol dialog detail). */
    private fun requestSingleExtract(entry: PakEntry) {
        pendingSingleEntry = entry
        pickOutputLauncher.launch(null)
    }

    // ---------- Detail + pratinjau entri ----------

    private fun showEntryDetail(entry: PakEntry) {
        val info = allInfos.getOrNull(allEntries.indexOf(entry))
        val detail = buildString {
            append("Nama: ${entry.name}\n")
            append("Kategori: ${PubgPak.categoryOf(entry.name).label}\n")
            append("Ukuran: ${formatSize(entry.size)}")
            append("  •  Terkompresi: ${formatSize(entry.compressedSize)}\n")
            append("Kompresi: ${entry.compressionLabel}\n")
            append("Terenkripsi: ${if (entry.encrypted == 1) "ya" else "tidak"}")
            if (entry.flag != 0) append("  •  Flag: ${entry.flag}")
            if (entry.keyId >= 0) append("  •  KeyId: ${entry.keyId}")
            append("\n")
            if (entry.offset >= 0) append("Offset: ${entry.offset}\n")
            if (entry.hash.isNotEmpty()) append("SHA-1: ${entry.hash}\n")
            append("Keluarga pak: ${pakFamily.label}")
        }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 32, 48, 16)
        }
        val tvInfo = TextView(this).apply {
            text = detail
            textSize = 13f
            typeface = android.graphics.Typeface.MONOSPACE
        }
        root.addView(tvInfo)
        val tvPreview = TextView(this).apply {
            text = "Memuat pratinjau…"
            textSize = 13f
            setPadding(0, 16, 0, 0)
        }
        root.addView(tvPreview)
        val imgPreview = ImageView(this).apply {
            visibility = View.GONE
            adjustViewBounds = true
            setPadding(0, 16, 0, 0)
        }
        root.addView(imgPreview)
        val scroll = ScrollView(this).apply { addView(root) }
        val dialog = AlertDialog.Builder(this)
            .setTitle(entry.fileName)
            .setView(scroll)
            .setPositiveButton("Extract entri ini") { _, _ -> requestSingleExtract(entry) }
            .setNegativeButton("Tutup", null)
            .create()
        dialog.show()
        // Pratinjau dimuat di latar: butuh isi entri (extract cache / UePak).
        lifecycleScope.launch(Dispatchers.IO) {
            val preview = loadPreview(entry, info)
            withContext(Dispatchers.Main) {
                if (!dialog.isShowing) return@withContext
                when (preview) {
                    is Preview.Text -> {
                        tvPreview.text = preview.text
                        imgPreview.visibility = View.GONE
                    }
                    is Preview.Image -> {
                        tvPreview.text = preview.note ?: ""
                        val bmp = BitmapFactory.decodeByteArray(preview.bytes, 0, preview.bytes.size)
                        if (bmp != null) {
                            imgPreview.setImageBitmap(bmp)
                            imgPreview.visibility = View.VISIBLE
                        } else {
                            tvPreview.text = (preview.note ?: "") + "\nGambar tidak bisa didekode di perangkat ini."
                        }
                    }
                    is Preview.NeedExtract -> {
                        tvPreview.text = "Pratinjau butuh extract dulu — ketuk tombol di bawah."
                        dialog.setButton(
                            AlertDialog.BUTTON_NEUTRAL, "Extract & pratinjau",
                        ) { _, _ ->
                            dialog.dismiss()
                            extractThenPreview(entry)
                        }
                    }
                }
            }
        }
    }

    private sealed class Preview {
        class Text(val text: String) : Preview()
        class Image(val bytes: ByteArray, val note: String?) : Preview()
        object NeedExtract : Preview()
    }

    /** Ambil isi entri untuk pratinjau. Gambar yang layak thumbnail dibaca penuh
     * (dibatasi BATAS_THUMBNAIL); sisanya hanya 64 KiB pertama. */
    private suspend fun loadPreview(entry: PakEntry, info: PakEntryInfo?): Preview {
        val infoForThumb = info ?: PakEntryInfo(
            idx = 0, name = entry.name, size = entry.size, compSize = entry.compressedSize,
            compMethod = entry.compression, encFlag = entry.flag, offset = entry.offset,
            encrypted = entry.encrypted == 1,
        )
        val wantImage = PubgPak.layakThumbnail(infoForThumb)
        val bytes: ByteArray? = when (pakFamily) {
            UeKeluargaPak.STANDAR -> {
                val hasil = stdResult ?: return Preview.Text("Pak standar belum dibuka.")
                val ue = hasil.entri.getOrNull(allEntries.indexOf(entry))
                    ?: return Preview.Text("Entri tidak ditemukan di indeks standar.")
                if (!wantImage && ue.ukuran > 64L * 1024 * 1024) {
                    return Preview.Text("Entri terlalu besar untuk pratinjau (${formatSize(ue.ukuran)}).")
                }
                try {
                    hasil.ekstrak(ue)
                } catch (t: Throwable) {
                    return Preview.Text("Pratinjau gagal: ${t.message}")
                }
            }
            UeKeluargaPak.PUBGM -> {
                val rel = PubgPak.destRelativePath(entry.name) ?: return Preview.Text("Jalur entri tidak aman.")
                val root = extractRootCache
                val f = root?.let { File(it, rel.replace('/', File.separatorChar)) }
                if (f == null || !f.isFile) return Preview.NeedExtract
                try {
                    if (wantImage) {
                        if (f.length() > PubgPak.BATAS_THUMBNAIL) {
                            return Preview.Text("Gambar ${formatSize(f.length())} melebihi batas thumbnail ${formatSize(PubgPak.BATAS_THUMBNAIL)}.")
                        }
                        f.readBytes()
                    } else {
                        val read = minOf(f.length(), 64L * 1024).toInt()
                        val buf = ByteArray(read)
                        var filled = 0
                        f.inputStream().use { input ->
                            while (filled < read) {
                                val n = input.read(buf, filled, read - filled)
                                if (n < 0) break
                                filled += n
                            }
                        }
                        buf.copyOf(filled)
                    }
                } catch (t: Throwable) {
                    return Preview.Text("Pratinjau gagal: ${t.message}")
                }
            }
            UeKeluargaPak.TIDAK_DIKENAL -> return Preview.Text("Pak belum dibuka.")
        }
        val data = bytes ?: return Preview.Text("Pratinjau kosong.")
        val awalan = data.copyOf(minOf(data.size, 8192))
        val catatan = PubgPak.catatanPratinjau(entry.name, awalan)
        if (wantImage) {
            return Preview.Image(data, catatan)
        }
        val sb = StringBuilder()
        if (catatan != null) sb.append(catatan).append("\n\n")
        if (!PubgPak.tampaknyaBiner(entry.name, awalan)) {
            val text = String(data, Charsets.UTF_8).take(8192)
            sb.append(text)
        } else {
            sb.append("Berkas biner — hex 512 byte pertama:\n")
            sb.append(hexDump(data.copyOf(minOf(data.size, 512))))
        }
        return Preview.Text(sb.toString())
    }

    private fun extractThenPreview(entry: PakEntry) {
        val pak = cachedPakFile ?: return
        if (pakFamily != UeKeluargaPak.PUBGM || !NativeLib.isLoaded) return
        setWorking(true)
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                extractToCachePubgm(pak)
                withContext(Dispatchers.Main) {
                    setWorking(false)
                    showEntryDetail(entry)
                }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    setWorking(false)
                    binding.tvResult.text = "Extract gagal: ${t.message}"
                }
            }
        }
    }

    private fun hexDump(bytes: ByteArray): String {
        val sb = StringBuilder()
        var off = 0
        while (off < bytes.size) {
            val row = bytes.copyOfRange(off, minOf(off + 16, bytes.size))
            sb.append("%08x  ".format(off))
            for (b in row) sb.append("%02x ".format(b))
            repeat(16 - row.size) { sb.append("   ") }
            sb.append(" |")
            for (b in row) {
                val c = b.toInt() and 0xFF
                sb.append(if (c in 0x20..0x7E) c.toChar() else '.')
            }
            sb.append("|\n")
            off += 16
        }
        return sb.toString()
    }

    // ---------- Urutkan + ringkasan ----------

    private fun showSortDialog() {
        val modes = PubgSortMode.values()
        val labels = modes.map { it.label }.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle("Urutkan entri")
            .setSingleChoiceItems(labels, modes.indexOf(currentSort)) { dialog, which ->
                currentSort = modes[which]
                applyFilters()
                dialog.dismiss()
            }
            .setNegativeButton("Batal", null)
            .show()
    }

    private fun showSummary() {
        val cached = cachedPakFile ?: return
        lifecycleScope.launch(Dispatchers.IO) {
            val magicOk = try {
                if (pakFamily == UeKeluargaPak.PUBGM) {
                    RandomAccessFile(cached, "r").use { raf ->
                        if (raf.length() < 45) false
                        else {
                            val footer = ByteArray(45)
                            raf.seek(raf.length() - 45)
                            raf.readFully(footer)
                            PubgPak.footerMagicOk(footer)
                        }
                    }
                } else {
                    RandomAccessFile(cached, "r").use { raf ->
                        val ambil = minOf(raf.length(), 8192L).toInt()
                        val buf = ByteArray(ambil)
                        raf.seek(raf.length() - ambil)
                        raf.readFully(buf)
                        UeSniff.posisiMagicStandar(buf) >= 0
                    }
                }
            } catch (t: Throwable) {
                false
            }
            val counts = allInfos.groupingBy { PubgPak.categoryOf(it.name) }.eachCount()
            val totalRaw = allInfos.sumOf { it.size }
            val totalKomp = allInfos.sumOf { it.compSize }
            val encrypted = allInfos.count { it.encrypted }
            val byMethod = allInfos.groupingBy { it.compMethod }.eachCount()
            val text = buildString {
                append("Pak: ${pakDisplayName ?: "—"}\n")
                append("Keluarga: ${pakFamily.label}\n")
                append("Versi: $pakVersion\n")
                append("Mount: $pakMount\n")
                append("Ukuran file: ${formatSize(pakFileSize)}\n")
                append("Footer magic: ${if (magicOk) "cocok" else "TIDAK cocok / tidak ditemukan"}\n")
                append("Indeks: ${if (lastListFromCache) "dari cache indeks" else "dibaca fresh"}\n")
                if (pakFamily == UeKeluargaPak.STANDAR) {
                    append("Indeks terenkripsi: ${if (stdResult?.indeksTerenkripsi == true) "ya (kunci TERBUKTI)" else "tidak"}\n")
                    append("Catatan: ${stdResult?.catatan?.joinToString(" | ") ?: "—"}\n")
                    append("Batas: entri ZSTD/Oodle tidak bisa diekstrak modul murni ini.\n")
                }
                append("\nEntri: ${allEntries.size}\n")
                append("Total ukuran (mentah): ${formatSize(totalRaw)}\n")
                append("Total ukuran (tersimpan): ${formatSize(totalKomp)}\n")
                append("Terenkripsi: $encrypted entri\n")
                append("\nPer kategori:\n")
                for (cat in PubgCategory.values()) {
                    if (cat == PubgCategory.SEMUA) continue
                    append("  ${cat.label}: ${counts[cat] ?: 0}\n")
                }
                append("\nPer metode kompresi (kode indeks):\n")
                for ((m, n) in byMethod.entries.sortedByDescending { it.value }) {
                    append("  $m: $n\n")
                }
            }
            withContext(Dispatchers.Main) {
                AlertDialog.Builder(this@MainActivity)
                    .setTitle("Ringkasan .pak")
                    .setMessage(text)
                    .setPositiveButton("Tutup", null)
                    .show()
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
        logLines.add(line.take(240))
        if (logLines.size > engineLogLimit) logLines.removeAt(0)
        binding.tvLog.text = logLines.joinToString("\n")
        binding.scrollLog.post { binding.scrollLog.fullScroll(View.FOCUS_DOWN) }
    }

    private fun setWorking(working: Boolean) {
        isWorking = working
        binding.btnPickPak.isEnabled = !working
        binding.btnPickLibrary.isEnabled = !working
        binding.btnRootScan.isEnabled = !working
        binding.btnPickObb.isEnabled = !working
        binding.btnList.isEnabled = !working && (pakUri != null || cachedPakFile != null)
        binding.btnExtract.isEnabled = !working && allEntries.isNotEmpty()
        binding.btnSort.isEnabled = !working && allEntries.isNotEmpty()
        binding.btnSummary.isEnabled = !working && allEntries.isNotEmpty()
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
