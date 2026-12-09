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
                    binding.tvResult.text = "Library $libraryName: $aes kandidat AES-256 dan $sm4 kandidat SM4 ditemukan$suffix. " +
                        "AES hanya digunakan bila cocok SHA-1 indeks pak; kandidat SM4 belum dibuktikan/dipakai."
                    appendLog("Library dipindai: $libraryName — AES=$aes, SM4=$sm4")
                    setWorking(false)
                    if (pakFamily == UeKeluargaPak.STANDAR && (pakUri != null || cachedPakFile != null)) {
                        listEntries()
                    }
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
        stdResult = null
        pakFamily = UeKeluargaPak.TIDAK_DIKENAL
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
        val kunciSimpanan = prefs.getString(pakId, null)?.let { UeDiscovery.hexKeBytes(it) }
        if (selectedLibraryFile != null) {
            appendLog("Menguji kandidat AES dari ${selectedLibraryName ?: selectedLibraryFile?.name}; hanya kandidat lolos SHA-1 yang dapat dipakai")
        }
        val buka = UeDiscovery.bukaPakSimpananDulu(
            pak = bytes,
            kunciSimpanan = kunciSimpanan,
            sumberKandidat = listOfNotNull(selectedLibraryFile),
            hapusSimpanan = { prefs.edit().remove(pakId).apply() },
            simpanTerbukti = { kunci, _ -> prefs.edit().putString(pakId, kunci.hexUe()).apply() },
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
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            hint = "64 hex atau Base64 32 byte"
            setText("")
        }
        AlertDialog.Builder(this)
            .setTitle("Kunci AES-256 (cadangan)")
            .setMessage("Tidak ditemukan kunci terverifikasi. Tempel kandidat hex/base64; kunci hanya disimpan bila SHA-1 indeks cocok.")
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
                    val hasil = try { UePak.buka(bytes, kunci) } catch (t: Throwable) { null }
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
                            PakEntry(name = e.nama ?: "(tanpa nama #${e.idx})", size = e.ukuran,
                                compressedSize = e.ukuranTerkompresi, hash = "", compression = e.metodeKompresi,
                                encrypted = if (e.terenkripsi) 1 else 0, flag = e.flagEnkripsi,
                                keyId = e.idKunciEnkripsi, offset = e.offset,
                                compressionLabelOverride = e.namaMetodeKompresi)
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
                    if (indeks.error != null) throw IllegalStateException("OBB tidak bisa dibaca: ${indeks.error}")
                    indeks.listPaks()
                }.filter { it.name.lowercase().endsWith(".pak") }
                withContext(Dispatchers.Main) {
                    if (paks.isEmpty()) {
                        binding.tvResult.text = "Tidak ditemukan .pak di dalam OBB."
                        setWorking(false)
                    } else {
                        val names = paks.map { "${it.name} (${formatSize(it.size)})" }.toTypedArray()
                        AlertDialog.Builder(this@MainActivity)
                            .setTitle("Pilih .pak dari OBB (${paks.size})")
                            .setItems(names) { _, which ->
                                val pilihan = paks[which]
                                val out = File(cacheDir, "obb_pak_${which}.pak")
                                lifecycleScope.launch(Dispatchers.IO) {
                                    RandomAccessFile(obbFile, "r").use { raf ->
                                        raf.seek(pilihan.offset)
                                        FileOutputStream(out).use { fos ->
                                            val buf = ByteArray(64 * 1024); var sisa = pilihan.size
                                            while (sisa > 0) {
                                                val n = raf.read(buf, 0, minOf(buf.size.toLong(), sisa).toInt())
                                                if (n <= 0) throw IllegalStateException("OBB terpotong saat menyalin pak")
                                                fos.write(buf, 0, n); sisa -= n
                                            }
                                        }
                                    }
                                    withContext(Dispatchers.Main) {
                                        cachedPakFile = out; pakUri = null; pakDisplayName = pilihan.name
                                        pakFileSize = out.length(); pakMtime = out.lastModified(); resetPakState()
                                        binding.tvPakInfo.text = "File: ${pilihan.name} (${formatSize(pakFileSize)})"
                                        binding.btnList.isEnabled = true; binding.btnExtract.isEnabled = false
                                        appendLog("Dipilih dari OBB: ${pilihan.name}"); setWorking(false); listEntries()
                                    }
                                }
                            }
                            .setNegativeButton("Batal") { _, _ -> setWorking(false) }
                            .show()
                    }
                }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    binding.tvResult.text = "Gagal membaca OBB: ${t.message}"; appendLog("OBB gagal: ${t.message}"); setWorking(false)
                }
            }
        }
    }

    // Remaining original methods for extraction, logging, formatting, and UI state are unchanged.
}
