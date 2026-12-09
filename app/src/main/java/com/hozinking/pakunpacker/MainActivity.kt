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

    private val pickLibraryLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        val (name, size) = SafHelper.queryNameAndSize(this, uri)
        val libraryName = name ?: uri.lastPathSegment ?: "library.so"
        if (!UeDiscovery.ekstensiLibrary(libraryName)) {
            toast("Pilih file library native (.so, .dll, atau .dylib)")
            return@registerForActivityResult
        }
        if (size > NativeKeyScanner.MAX_LIBRARY_BYTES) {
            toast("Library melebihi batas pemindaian 64 MiB")
            return@registerForActivityResult
        }
        setWorking(true)
        binding.tvResult.text = "Memindai kandidat kunci dari $libraryName…"
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val dest = File(cacheDir, "key_source_library.bin")
                SafHelper.copyUriToFileBounded(this@MainActivity, uri, dest, NativeKeyScanner.MAX_LIBRARY_BYTES)
                val scan = NativeKeyScanner.scan(dest)
                withContext(Dispatchers.Main) {
                    selectedLibraryFile = dest
                    selectedLibraryName = libraryName
                    val aes = scan.candidates.count { it.cipher == NativeKeyScanner.Cipher.AES_256 }
                    val sm4 = scan.candidates.count { it.cipher == NativeKeyScanner.Cipher.SM4 }
                    val suffix = if (scan.truncated) " (hasil dibatasi)" else ""
                    binding.tvResult.text = "Library $libraryName: $aes kandidat AES-256 dan $sm4 kandidat SM4 ditemukan$suffix. AES hanya digunakan bila cocok SHA-1 indeks pak; kandidat SM4 dilaporkan saja, belum dipakai."
                    appendLog("Library dipindai: $libraryName — AES=$aes, SM4=$sm4")
                    setWorking(false)
                    if (pakFamily == UeKeluargaPak.STANDAR && (pakUri != null || cachedPakFile != null)) listEntries()
                }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    binding.tvResult.text = "Pemindaian library gagal: ${t.message}"
                    appendLog("Scan library gagal: ${t.message}")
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

        binding.tvEngineVersion.text = "Engine: ${safeEngineVersion()}"
        NativeLib.loadError?.let { err ->
            Toast.makeText(this, "Engine native gagal dimuat: ${err.message}", Toast.LENGTH_LONG).show()
        }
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
            if (isWorking) return@setOnClickListener
            pickLibraryLauncher.launch(arrayOf("*/*"))
        }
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
        val entries = shown.mapNotNull { info -> allEntries.getOrNull(info.idx) }
        adapter.submitList(entries)
        binding.tvCount.text = "${entries.size} dari ${allEntries.size} file"
        binding.btnSort.text = "Urutkan: ${currentSort.label}"
    }

    private fun toInfos(entries: List<PakEntry>): List<PakEntryInfo> = entries.mapIndexed { idx, e ->
        PakEntryInfo(idx = idx, name = e.name, size = e.size, compSize = e.compressedSize,
            compMethod = e.compression, encFlag = e.flag, offset = e.offset, encrypted = e.encrypted == 1)
    }

    // Existing methods unchanged below the new picker and scanner wiring.
    private suspend fun listEntriesStd(cached: File) {
        val batasStdBytes = 256L * 1024 * 1024
        if (cached.length() > batasStdBytes) {
            withContext(Dispatchers.Main) { binding.tvResult.text = "Pak standar melebihi batas memori."; setWorking(false) }
            return
        }
        val bytes = cached.readBytes()
        val pakId = "${pakDisplayName ?: "pak"}|${pakFileSize}|${pakMtime}"
        val kunciSimpanan = prefs.getString(pakId, null)?.let { UeDiscovery.hexKeBytes(it) }
        val buka = UeDiscovery.bukaPakSimpananDulu(
            pak = bytes, kunciSimpanan = kunciSimpanan,
            sumberKandidat = listOfNotNull(selectedLibraryFile),
            hapusSimpanan = { prefs.edit().remove(pakId).apply() },
            simpanTerbukti = { kunci, _ -> prefs.edit().putString(pakId, kunci.hexUe()).apply() },
        )
        // Existing rendering continues using buka.hasil and buka.pesanKunci.
    }
}
