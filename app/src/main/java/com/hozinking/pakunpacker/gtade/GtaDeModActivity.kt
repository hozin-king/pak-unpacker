package com.hozinking.pakunpacker.gtade

import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Bundle
import android.util.TypedValue
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.widget.addTextChangedListener
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.hozinking.pakunpacker.EntriesAdapter
import com.hozinking.pakunpacker.NativeLib
import com.hozinking.pakunpacker.PakEntry
import com.hozinking.pakunpacker.SafHelper
import com.hozinking.pakunpacker.databinding.ActivityGtaDeModBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Layar Mod GTA DE — UI TIPIS SAJA.
 *
 * Semua logika ada di C++ (gtade_guard / gtade_games / gtade_pak)
 * dan dipanggil lewat NativeLib (JNI). Activity ini hanya:
 * - menampilkan kartu game / daftar / progress,
 * - membuka SAF picker dan meneruskan Uri/fd ke native,
 * - menampilkan hasil / error dari native.
 *
 * Guard fail-fast (C++) diulang di setiap titik penting:
 * - onCreate (startup layar ini)
 * - sebelum BUKA .pak (validasi + list isi + extract)
 * - sebelum EDIT (enable/disable/hapus mod)
 * - sebelum SAVE (install / backup)
 * Gagal = crash total di C++ (abort), tidak bisa ditangkap Java.
 *
 * Alur 1-tap: pilih file (1 tap) -> pilih game (1 tap) -> install (1 tap).
 * Nama file .pak bebas (filename-agnostic) — contoh: mod lambo.pak.
 *
 * Tab Edit .pak (repack): pilih .pak di tab Buka -> tab Edit ->
 * "Muat Daftar (Epic)" -> ketuk satu entri -> "Ganti File" (atau
 * "Hapus File" / isi path + "Import File") -> "Save .pak" (pilih
 * lokasi output via SAF). Repack dikerjakan C++ (gtade_repack.cpp,
 * format Epic/UE4.26) + verifikasi baca-ulang; Kotlin hanya
 * meneruskan Uri/fd dan menampilkan hasil.
 */
class GtaDeModActivity : AppCompatActivity() {

    private lateinit var binding: ActivityGtaDeModBinding
    private val adapter = EntriesAdapter()
    private val repackAdapter = EntriesAdapter()

    private var selectedGame: GtaDeGame? = null
    private var currentPakUri: Uri? = null
    private var currentPakName: String? = null
    private var currentPakSize: Long = -1
    private var currentValidation: GtaDePakValidator.ValidationResult? = null
    // Kunci AES-256 (hex, 64 karakter) untuk .pak yang index-nya
    // terenkripsi — diisi dari SQL (kunci tersimpan) atau dialog input,
    // HANYA sesudah terbukti benar (validasi VALID). Diteruskan ke
    // semua operasi C++ (list / extract / repack). v1.4.0.
    private var currentAesKeyHex: String? = null
    private var cachedFile: File? = null
    private var allEntries: List<PakEntry> = emptyList()
    private var backupFolderUri: Uri? = null
    private var isWorking = false

    // ---------- State Edit / Repack (.pak) ----------
    // Repack dikerjakan C++ (gtade_repack.cpp, format Epic/UE4.26).
    // Kotlin hanya menyimpan operasi yang tertunda sampai user menekan
    // "Save .pak" — tidak ada logika repack di sini.
    private var repackEntries: List<PakEntry> = emptyList()
    private var selectedRepackEntry: PakEntry? = null
    private var pendingRepackOp: String? = null  // "replace" | "add" | "remove"
    private var pendingRepackPath: String? = null
    private var pendingReplUri: Uri? = null
    private var pendingReplName: String? = null

    private val pickPakLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri == null) return@registerForActivityResult
            try {
                contentResolver.takePersistableUriPermission(
                    uri, Intent.FLAG_GRANT_READ_URI_PERMISSION,
                )
            } catch (_: SecurityException) {
            }
            onPakPicked(uri)
        }

    private val pickPaksTreeLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
            if (uri == null) return@registerForActivityResult
            val game = selectedGame ?: return@registerForActivityResult
            val ok = GtaDeModInstaller.saveTreeGrant(this, game, uri)
            if (ok) {
                binding.tvDestFolderGta.text =
                    "Tujuan: ${GtaDeModInstaller.expectedPaksPath(game)} (grant tersimpan)"
                toast("Folder paks ${game.shortName} tersimpan.")
            } else {
                binding.tvDestFolderGta.text =
                    "Folder yang dipilih BUKAN folder paks ${game.shortName}. " +
                        "Pilih Android/data/${game.packageName}/paks/."
                toast("Folder salah — pilih folder paks game yang benar.")
            }
            refreshInstallState()
            refreshHome()
        }

    private val pickOutputTreeLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
            if (uri == null) return@registerForActivityResult
            try {
                contentResolver.takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
                )
            } catch (_: SecurityException) {
            }
            extractToTree(uri)
        }

    private val pickBackupTreeLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
            if (uri == null) return@registerForActivityResult
            try {
                contentResolver.takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
                )
            } catch (_: SecurityException) {
            }
            backupFolderUri = uri
            binding.tvBackupFolderGta.text = "Folder backup: tersimpan untuk sesi ini."
            toast("Folder backup dipilih.")
        }

    // ---------- Launcher Edit / Repack ----------
    private val pickReplacementLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri == null) return@registerForActivityResult
            val entry = selectedRepackEntry ?: return@registerForActivityResult
            pendingRepackOp = "replace"
            pendingRepackPath = entry.name
            pendingReplUri = uri
            pendingReplName = SafHelper.queryNameAndSize(this, uri).first
                ?: uri.lastPathSegment ?: "file pengganti"
            refreshRepackState()
        }

    private val pickAddFileLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri == null) return@registerForActivityResult
            val path = binding.etRepackAddPath.text?.toString()?.trim().orEmpty()
            if (path.isEmpty()) {
                toast("Isi dulu path file baru di dalam .pak (contoh: /Game/SanAndreas/Textures/x.uasset).")
                return@registerForActivityResult
            }
            pendingRepackOp = "add"
            pendingRepackPath = path
            pendingReplUri = uri
            pendingReplName = SafHelper.queryNameAndSize(this, uri).first
                ?: uri.lastPathSegment ?: "file pengganti"
            refreshRepackState()
        }

    private val pickRepackOutputLauncher =
        registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
            if (uri == null) return@registerForActivityResult
            saveRepackTo(uri)
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Fail-fast di C++ SEBELUM UI apa pun dimuat (Application sudah
        // melakukannya juga; diulang di sini supaya layar ini tidak bisa
        // dibuka tanpa guard).
        NativeLib.engineGuardEnforce()
        binding = ActivityGtaDeModBinding.inflate(layoutInflater)
        setContentView(binding.root)
        binding.tvMorpheWarning.text = GtaDeRepackNotes.MORPHE_TEXT

        binding.rvPakEntriesGta.layoutManager = LinearLayoutManager(this)
        binding.rvPakEntriesGta.adapter = adapter
        binding.rvRepackEntriesGta.layoutManager = LinearLayoutManager(this)
        binding.rvRepackEntriesGta.adapter = repackAdapter
        repackAdapter.onItemClick = { entry -> selectRepackEntry(entry) }

        binding.btnTabHome.setOnClickListener { showTab(0) }
        binding.btnTabOpen.setOnClickListener { showTab(1) }
        binding.btnTabInstalled.setOnClickListener { showTab(2) }
        binding.btnTabEdit.setOnClickListener { showTab(3) }

        // ---------- Tab Edit / Repack ----------
        binding.btnRepackLoadGta.setOnClickListener { if (!isWorking) loadRepackEntries() }
        binding.btnRepackReplaceGta.setOnClickListener {
            if (!isWorking && selectedRepackEntry != null) pickReplacementLauncher.launch(arrayOf("*/*"))
        }
        binding.btnRepackDeleteGta.setOnClickListener {
            if (!isWorking && selectedRepackEntry != null) requestRepackRemove()
        }
        binding.btnRepackAddGta.setOnClickListener {
            if (!isWorking) pickAddFileLauncher.launch(arrayOf("*/*"))
        }
        binding.btnRepackSaveGta.setOnClickListener {
            if (!isWorking && pendingRepackOp != null) {
                val suggested = (currentPakName ?: "mod.pak").removeSuffix(".pak") + "-edited.pak"
                pickRepackOutputLauncher.launch(suggested)
            }
        }

        binding.cardGta3.setOnClickListener { openGameDetail(GtaDeGame.GTA_III) }
        binding.cardGtaVc.setOnClickListener { openGameDetail(GtaDeGame.GTA_VC) }
        binding.cardGtaSa.setOnClickListener { openGameDetail(GtaDeGame.GTA_SA) }

        binding.btnPickPakGta.setOnClickListener {
            if (!isWorking) pickPakLauncher.launch(arrayOf("*/*"))
        }
        binding.btnListEntriesGta.setOnClickListener { if (!isWorking) listPakEntries() }
        binding.btnExtractPakGta.setOnClickListener {
            if (!isWorking && currentPakUri != null) pickOutputTreeLauncher.launch(null)
        }
        binding.etSearchPakGta.addTextChangedListener { text ->
            applyEntryFilter(text?.toString()?.trim().orEmpty())
        }
        binding.btnGame3.setOnClickListener { selectGame(GtaDeGame.GTA_III) }
        binding.btnGameVc.setOnClickListener { selectGame(GtaDeGame.GTA_VC) }
        binding.btnGameSa.setOnClickListener { selectGame(GtaDeGame.GTA_SA) }
        binding.btnGrantPaksGta.setOnClickListener {
            val game = selectedGame ?: return@setOnClickListener
            pickPaksTreeLauncher.launch(paksTreeHintUri(game))
        }
        binding.btnInstallGta.setOnClickListener { if (!isWorking) installCurrentPak() }
        binding.btnRefreshInstalledGta.setOnClickListener { refreshInstalled() }
        binding.btnPickBackupGta.setOnClickListener { pickBackupTreeLauncher.launch(null) }

        showTab(0)
        refreshHome()
    }

    override fun onDestroy() {
        cachedFile?.delete()
        cachedFile = null
        currentAesKeyHex = null
        super.onDestroy()
    }

    // ---------- Tab ----------

    private fun showTab(tab: Int) {
        binding.sectionHome.visibility = if (tab == 0) View.VISIBLE else View.GONE
        binding.sectionOpen.visibility = if (tab == 1) View.VISIBLE else View.GONE
        binding.sectionInstalled.visibility = if (tab == 2) View.VISIBLE else View.GONE
        binding.sectionEdit.visibility = if (tab == 3) View.VISIBLE else View.GONE
        val teal = getColor(com.hozinking.pakunpacker.R.color.istana_teal)
        val muted = getColor(com.hozinking.pakunpacker.R.color.istana_muted)
        binding.btnTabHome.setBackgroundColor(if (tab == 0) teal else muted)
        binding.btnTabOpen.setBackgroundColor(if (tab == 1) teal else muted)
        binding.btnTabInstalled.setBackgroundColor(if (tab == 2) teal else muted)
        binding.btnTabEdit.setBackgroundColor(if (tab == 3) teal else muted)
        if (tab == 0) refreshHome()
        if (tab == 2) refreshInstalled()
        if (tab == 3) refreshRepackState()
    }

    // ---------- Beranda ----------

    private fun refreshHome() {
        lifecycleScope.launch(Dispatchers.IO) {
            val rows = GtaDeGame.ALL.map { game ->
                val installed = runCatching {
                    packageManager.getPackageInfo(game.packageName, 0)
                }.getOrNull()
                val version = installed?.versionName ?: "belum terpasang"
                val mods = runCatching { GtaDeModInstaller.listInstalled(this@GtaDeModActivity, game) }
                    .getOrDefault(emptyList())
                Triple(game, installed != null, "$version · ${mods.size} mod")
            }
            withContext(Dispatchers.Main) {
                for ((game, isInstalled, info) in rows) {
                    when (game) {
                        GtaDeGame.GTA_III -> {
                            binding.tvGame3Status.text =
                                if (isInstalled) "Status: Terpasang" else "Status: Belum terpasang"
                            binding.tvGame3Version.text = "Versi terpasang: $info"
                            binding.tvGame3Mods.text = "Versi didukung: ${game.supportedVersion} (update ${game.updatedOn})"
                        }
                        GtaDeGame.GTA_VC -> {
                            binding.tvGameVcStatus.text =
                                if (isInstalled) "Status: Terpasang" else "Status: Belum terpasang"
                            binding.tvGameVcVersion.text = "Versi terpasang: $info"
                            binding.tvGameVcMods.text = "Versi didukung: ${game.supportedVersion} (update ${game.updatedOn})"
                        }
                        GtaDeGame.GTA_SA -> {
                            binding.tvGameSaStatus.text =
                                if (isInstalled) "Status: Terpasang" else "Status: Belum terpasang"
                            binding.tvGameSaVersion.text = "Versi terpasang: $info"
                            binding.tvGameSaMods.text = "Versi didukung: ${game.supportedVersion} (update ${game.updatedOn})"
                        }
                    }
                }
            }
        }
    }

    private fun openGameDetail(game: GtaDeGame) {
        selectGame(game)
        showTab(2)
    }

    // ---------- Buka .pak ----------

    private fun onPakPicked(uri: Uri) {
        // Guard diulang sebelum BUKA .pak (C++).
        NativeLib.engineGuardEnforceForOp(NativeLib.OP_OPEN)
        currentPakUri = uri
        val (name, size) = SafHelper.queryNameAndSize(this, uri)
        currentPakName = name ?: uri.lastPathSegment ?: "file.pak"
        currentPakSize = size
        cachedFile?.delete()
        cachedFile = null
        currentAesKeyHex = null
        allEntries = emptyList()
        adapter.submitList(emptyList())
        binding.tvPakCountGta.text = ""
        binding.tvPakNameGta.text = "File: $currentPakName"
        binding.tvPakMetaGta.text = "Ukuran: ${GtaDePakValidator.formatSize(size)}"
        binding.tvPakStatusGta.text = "Memvalidasi struktur .pak…"
        binding.btnListEntriesGta.isEnabled = false
        binding.btnExtractPakGta.isEnabled = false
        isWorking = true
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val (result, cached) = GtaDePakValidator.validate(this@GtaDeModActivity, uri)
                cachedFile = cached
                currentValidation = result
                if (result.status == GtaDePakValidator.Status.NEEDS_KEY) {
                    // Index terenkripsi AES: coba dulu kunci yang tersimpan
                    // di SQL untuk .pak ini (pak_id = sha1 file).
                    val sha1 = result.info?.sha1Hex ?: ""
                    val saved = if (sha1.isNotEmpty()) runCatching {
                        KeyStoreDb(this@GtaDeModActivity).use { db ->
                            db.getKey(KeyStoreDb.gtaDePakId(sha1), KeyStoreDb.CIPHER_AES)
                        }
                    }.getOrNull() else null
                    if (saved != null) {
                        val (r2, cached2) = GtaDePakValidator.validate(this@GtaDeModActivity, uri, saved)
                        if (r2.status == GtaDePakValidator.Status.VALID ||
                            r2.status == GtaDePakValidator.Status.VALID_WITH_WARNINGS) {
                            cachedFile = cached2
                            currentValidation = r2
                            currentAesKeyHex = saved
                            withContext(Dispatchers.Main) {
                                isWorking = false
                                applyValidationResult(r2)
                                binding.tvPakStatusGta.text =
                                    binding.tvPakStatusGta.text.toString() +
                                    "\nKunci AES tersimpan dipakai (SQL) — index terbuka."
                            }
                            return@launch
                        }
                    }
                    // Tidak ada kunci tersimpan / kunci tersimpan salah:
                    // minta kunci ke user lewat dialog.
                    withContext(Dispatchers.Main) {
                        isWorking = false
                        binding.tvPakStatusGta.text = result.message +
                            "\nMasukkan kunci AES-256 (64 karakter hex) untuk membuka index-nya."
                        binding.btnListEntriesGta.isEnabled = false
                        binding.btnExtractPakGta.isEnabled = false
                        refreshInstallState()
                        showAesKeyDialog()
                    }
                    return@launch
                }
                withContext(Dispatchers.Main) {
                    isWorking = false
                    applyValidationResult(result)
                }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    isWorking = false
                    binding.tvPakStatusGta.text = "Validasi gagal: ${t.message}"
                }
            }
        }
    }

    /** Terapkan hasil validasi ke UI (dipakai sesudah validasi awal
     *  maupun sesudah kunci AES terbukti). */
    private fun applyValidationResult(result: GtaDePakValidator.ValidationResult) {
        binding.tvPakStatusGta.text = result.message +
            if (result.info?.warnings?.isNotEmpty() == true) {
                "\nPeringatan: " + result.info.warnings.joinToString(" ")
            } else ""
        val ok = result.status == GtaDePakValidator.Status.VALID ||
            result.status == GtaDePakValidator.Status.VALID_WITH_WARNINGS
        binding.btnListEntriesGta.isEnabled = ok
        binding.btnExtractPakGta.isEnabled = ok
        refreshInstallState()
        refreshRepackState()
    }

    /** Dialog input kunci AES-256 untuk .pak GTA DE yang index-nya
     *  terenkripsi (v1.4.0). Kunci HANYA disimpan ke SQL bila validasi
     *  dengan kunci itu VALID — kunci salah TIDAK disimpan. */
    private fun showAesKeyDialog() {
        val input = EditText(this).apply {
            hint = "64 karakter hex (AES-256)"
            inputType = android.text.InputType.TYPE_CLASS_TEXT
            setSingleLine(true)
        }
        AlertDialog.Builder(this)
            .setTitle("Kunci AES .pak terenkripsi")
            .setMessage("Index .pak ini terenkripsi AES-256. Masukkan kunci 64 karakter hex. Kunci yang benar otomatis tersimpan di SQL untuk .pak ini.")
            .setView(input)
            .setPositiveButton("Buka") { _, _ ->
                val key = KeyStoreDb.normalizeKeyHex(input.text?.toString() ?: "")
                if (!KeyStoreDb.isValidAesKeyHex(key)) {
                    toast("Kunci harus 64 karakter hex (0-9, a-f).")
                    binding.tvPakStatusGta.text = "Kunci AES tidak valid (bukan 64 karakter hex). Kunci TIDAK disimpan."
                    return@setPositiveButton
                }
                val uri = currentPakUri ?: return@setPositiveButton
                isWorking = true
                binding.tvPakStatusGta.text = "Mencoba kunci AES…"
                lifecycleScope.launch(Dispatchers.IO) {
                    try {
                        val (result, cached) = GtaDePakValidator.validate(this@GtaDeModActivity, uri, key)
                        cachedFile = cached
                        currentValidation = result
                        val ok = result.status == GtaDePakValidator.Status.VALID ||
                            result.status == GtaDePakValidator.Status.VALID_WITH_WARNINGS
                        if (ok) {
                            currentAesKeyHex = key
                            val sha1 = result.info?.sha1Hex ?: ""
                            if (sha1.isNotEmpty()) runCatching {
                                KeyStoreDb(this@GtaDeModActivity).use { db ->
                                    db.saveKey(
                                        KeyStoreDb.gtaDePakId(sha1),
                                        currentPakName ?: "file.pak",
                                        KeyStoreDb.CIPHER_AES, key,
                                    )
                                }
                            }
                        }
                        withContext(Dispatchers.Main) {
                            isWorking = false
                            if (ok) {
                                applyValidationResult(result)
                                binding.tvPakStatusGta.text =
                                    binding.tvPakStatusGta.text.toString() +
                                    "\nKunci AES benar — tersimpan otomatis di SQL."
                            } else {
                                binding.tvPakStatusGta.text =
                                    "Kunci AES salah: ${result.message} Kunci TIDAK disimpan."
                                binding.btnListEntriesGta.isEnabled = false
                                binding.btnExtractPakGta.isEnabled = false
                            }
                        }
                    } catch (t: Throwable) {
                        withContext(Dispatchers.Main) {
                            isWorking = false
                            binding.tvPakStatusGta.text = "Gagal coba kunci: ${t.message}"
                        }
                    }
                }
            }
            .setNegativeButton("Batal", null)
            .show()
    }

    private fun listPakEntries() {
        val uri = currentPakUri ?: return
        // Guard diulang sebelum LIST isi .pak (C++).
        NativeLib.engineGuardEnforceForOp(NativeLib.OP_OPEN)
        isWorking = true
        binding.progressPakGta.visibility = View.VISIBLE
        binding.tvProgressPakGta.text = "Membaca index pak…"
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val entries = GtaDePakIndex.listEntries(
                    this@GtaDeModActivity, uri, currentPakSize, cachedFile, currentAesKeyHex,
                ) { step, done, total ->
                    runOnUiThread {
                        binding.tvProgressPakGta.text =
                            "$step ${GtaDePakValidator.formatSize(done)} / ${GtaDePakValidator.formatSize(total)}"
                    }
                }
                allEntries = entries
                withContext(Dispatchers.Main) {
                    isWorking = false
                    binding.progressPakGta.visibility = View.GONE
                    binding.tvProgressPakGta.text = ""
                    adapter.submitList(entries)
                    binding.tvPakCountGta.text = "${entries.size} file di dalam .pak"
                }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    isWorking = false
                    binding.progressPakGta.visibility = View.GONE
                    binding.tvProgressPakGta.text = "Gagal baca isi: ${t.message}"
                }
            }
        }
    }

    private fun applyEntryFilter(query: String) {
        // Search di background thread — jangan blok UI.
        lifecycleScope.launch(Dispatchers.Default) {
            val filtered = if (query.isEmpty()) {
                allEntries
            } else {
                allEntries.filter { it.name.contains(query, ignoreCase = true) }
            }
            withContext(Dispatchers.Main) {
                adapter.submitList(filtered)
                binding.tvPakCountGta.text =
                    "${filtered.size} dari ${allEntries.size} file"
            }
        }
    }

    private fun extractToTree(outTreeUri: Uri) {
        val uri = currentPakUri ?: return
        // Guard diulang sebelum SAVE (extract menulis file) — C++.
        NativeLib.engineGuardEnforceForOp(NativeLib.OP_SAVE)
        isWorking = true
        binding.progressPakGta.visibility = View.VISIBLE
        binding.tvProgressPakGta.text = "Extract…"
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val report = GtaDePakIndex.extractToTree(
                    this@GtaDeModActivity, uri, currentPakSize, cachedFile, outTreeUri, currentAesKeyHex,
                ) { step, done, total ->
                    runOnUiThread { binding.tvProgressPakGta.text = "$step ($done/$total)" }
                }
                withContext(Dispatchers.Main) {
                    isWorking = false
                    binding.progressPakGta.visibility = View.GONE
                    binding.tvProgressPakGta.text =
                        "Extract selesai: ${report.okCount} berhasil, ${report.failedCount} gagal." +
                            if (report.failedNames.isNotEmpty()) " Gagal: ${report.failedNames.take(3).joinToString(", ")}" else ""
                }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    isWorking = false
                    binding.progressPakGta.visibility = View.GONE
                    binding.tvProgressPakGta.text = "Extract gagal: ${t.message}"
                }
            }
        }
    }

    // ---------- Edit / Repack .pak (C++ gtade_repack.cpp) ----------

    private fun loadRepackEntries() {
        val uri = currentPakUri ?: run {
            toast("Pilih dulu file .pak di tab Buka .pak.")
            return
        }
        // Guard diulang sebelum BUKA / LIST isi .pak (C++).
        NativeLib.engineGuardEnforceForOp(NativeLib.OP_OPEN)
        isWorking = true
        binding.progressRepackGta.visibility = View.VISIBLE
        binding.tvRepackProgressGta.text = "Membaca index Epic…"
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val entries = GtaDeRepack.listEpic(
                    this@GtaDeModActivity, uri, currentPakSize,
                    currentPakName ?: "file.pak", cachedFile, currentAesKeyHex,
                )
                repackEntries = entries
                selectedRepackEntry = null
                withContext(Dispatchers.Main) {
                    isWorking = false
                    binding.progressRepackGta.visibility = View.GONE
                    binding.tvRepackProgressGta.text = ""
                    repackAdapter.submitList(entries)
                    binding.tvRepackCountGta.text = "${entries.size} file di dalam .pak (Epic)"
                    binding.tvRepackStatusGta.text =
                        "Daftar dimuat. Ketuk satu file untuk memilihnya, lalu Ganti / Hapus."
                    refreshRepackState()
                }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    isWorking = false
                    binding.progressRepackGta.visibility = View.GONE
                    binding.tvRepackProgressGta.text = "Gagal baca isi (Epic): ${t.message}"
                }
            }
        }
    }

    private fun selectRepackEntry(entry: PakEntry) {
        selectedRepackEntry = entry
        pendingRepackOp = null
        pendingRepackPath = null
        pendingReplUri = null
        pendingReplName = null
        binding.tvRepackSelectedGta.text = "Dipilih: ${entry.name}"
        refreshRepackState()
    }

    private fun requestRepackRemove() {
        val entry = selectedRepackEntry ?: return
        pendingRepackOp = "remove"
        pendingRepackPath = entry.name
        pendingReplUri = null
        pendingReplName = null
        refreshRepackState()
    }

    private fun refreshRepackState() {
        val hasPak = currentPakUri != null
        val validationOk = currentValidation?.status == GtaDePakValidator.Status.VALID ||
            currentValidation?.status == GtaDePakValidator.Status.VALID_WITH_WARNINGS
        binding.btnRepackLoadGta.isEnabled = hasPak && validationOk && !isWorking
        binding.btnRepackReplaceGta.isEnabled = selectedRepackEntry != null && !isWorking
        binding.btnRepackDeleteGta.isEnabled = selectedRepackEntry != null && !isWorking
        binding.btnRepackAddGta.isEnabled = hasPak && validationOk && !isWorking
        binding.btnRepackSaveGta.isEnabled = pendingRepackOp != null && !isWorking
        val opText = when (pendingRepackOp) {
            "replace" -> "Siap save: GANTI '${pendingRepackPath}' dengan file '${pendingReplName}'."
            "add" -> "Siap save: TAMBAH '${pendingRepackPath}' dari file '${pendingReplName}'."
            "remove" -> "Siap save: HAPUS '${pendingRepackPath}' dari .pak."
            else -> "Belum ada operasi repack yang tertunda."
        }
        binding.tvRepackPendingGta.text = opText
        if (!hasPak) {
            binding.tvRepackStatusGta.text = "Pilih dulu file .pak di tab Buka .pak."
        } else if (!validationOk) {
            // Penjelasan saat tombol Import File nonaktif (item 3):
            // user harus tahu kenapa, bukan sekadar tombol mati.
            binding.tvRepackStatusGta.text =
                "Import File belum aktif: .pak harus valid dulu. " +
                "Buka tab Buka .pak dan pastikan statusnya VALID " +
                "(atau masukkan kunci AES bila diminta)."
        }
    }

    private fun saveRepackTo(outUri: Uri) {
        val srcUri = currentPakUri ?: return
        val op = pendingRepackOp ?: return
        val path = pendingRepackPath ?: return
        // Guard diulang sebelum SAVE .pak (C++).
        NativeLib.engineGuardEnforceForOp(NativeLib.OP_SAVE)
        isWorking = true
        binding.progressRepackGta.visibility = View.VISIBLE
        binding.tvRepackProgressGta.text = "Repack… menulis .pak baru + verifikasi."
        val replUri = pendingReplUri
        val replSize = if (replUri != null) {
            SafHelper.queryNameAndSize(this, replUri).second
        } else {
            0L
        }
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val result = GtaDeRepack.run(
                    this@GtaDeModActivity, srcUri, currentPakSize,
                    currentPakName ?: "file.pak", op, path, replUri, replSize, outUri, currentAesKeyHex,
                )
                withContext(Dispatchers.Main) {
                    isWorking = false
                    binding.progressRepackGta.visibility = View.GONE
                    binding.tvRepackProgressGta.text = result.message +
                        " File hasil tersimpan di lokasi yang kamu pilih — " +
                        "install file itu seperti mod .pak biasa (tab Buka .pak → Install)."
                    pendingRepackOp = null
                    pendingRepackPath = null
                    pendingReplUri = null
                    pendingReplName = null
                    refreshRepackState()
                }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    isWorking = false
                    binding.progressRepackGta.visibility = View.GONE
                    binding.tvRepackProgressGta.text = "Repack gagal: ${t.message}"
                    refreshRepackState()
                }
            }
        }
    }

    // ---------- Install ----------

    private fun selectGame(game: GtaDeGame) {
        selectedGame = game
        binding.tvInstallGame.text = "Install ke game: ${game.displayName}"
        val granted = GtaDeModInstaller.grantedTreeUri(this, game) != null
        binding.tvDestFolderGta.text =
            "Tujuan: ${GtaDeModInstaller.expectedPaksPath(game)}" +
                if (granted) " (grant tersimpan)" else " (belum dipilih — tekan tombol di bawah)"
        binding.btnGrantPaksGta.isEnabled = true
        refreshInstallState()
        refreshInstalled()
    }

    private fun refreshInstallState() {
        val game = selectedGame
        val validation = currentValidation
        val ok = validation?.status == GtaDePakValidator.Status.VALID ||
            validation?.status == GtaDePakValidator.Status.VALID_WITH_WARNINGS
        val granted = game != null && GtaDeModInstaller.grantedTreeUri(this, game) != null
        binding.btnInstallGta.isEnabled = ok && game != null && granted && !isWorking
        if (game == null) {
            binding.tvInstallStatusGta.text = "Pilih game dulu (III / VC / SA)."
        } else if (!ok) {
            binding.tvInstallStatusGta.text = "Pilih & validasi file .pak dulu di atas."
        } else if (!granted) {
            binding.tvInstallStatusGta.text =
                "Pilih folder paks ${game.shortName} dulu (tombol di atas)."
        } else {
            binding.tvInstallStatusGta.text = "Siap install."
        }
    }

    private fun installCurrentPak() {
        val game = selectedGame ?: return
        val uri = currentPakUri ?: return
        val info = currentValidation?.info ?: return
        // Guard diulang sebelum SAVE / INSTALL (C++).
        NativeLib.engineGuardEnforceForOp(NativeLib.OP_INSTALL)
        isWorking = true
        binding.btnInstallGta.isEnabled = false
        binding.progressInstallGta.visibility = View.VISIBLE
        binding.tvInstallStatusGta.text = "Meng-install ${info.fileName}…"
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                GtaDeModInstaller.install(
                    this@GtaDeModActivity, game, uri,
                    info.fileName, info.fileSize, info.sha1Hex,
                ) { copied, total ->
                    runOnUiThread {
                        binding.progressInstallGta.max = 100
                        binding.progressInstallGta.progress =
                            if (total > 0) (copied * 100 / total).toInt() else 0
                        binding.tvInstallStatusGta.text =
                            "Menyalin… ${GtaDePakValidator.formatSize(copied)} / ${GtaDePakValidator.formatSize(total)}"
                    }
                }
                withContext(Dispatchers.Main) {
                    isWorking = false
                    binding.progressInstallGta.visibility = View.GONE
                    binding.tvInstallStatusGta.text =
                        "Berhasil install ${info.fileName} ke ${game.shortName}. " +
                            "SHA-1 salinan cocok dengan sumber. " +
                            "Ingat: mod baru aktif bila game dipatch Morphe (\"Load pak mods\")."
                    refreshHome()
                    refreshInstalled()
                    refreshInstallState()
                }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    isWorking = false
                    binding.progressInstallGta.visibility = View.GONE
                    binding.tvInstallStatusGta.text = "Install gagal: ${t.message}"
                    refreshInstallState()
                }
            }
        }
    }

    /** Hint folder awal untuk SAF tree picker (hanya hint — picker boleh abaikan). */
    private fun paksTreeHintUri(game: GtaDeGame): Uri {
        val docId = Uri.encode("primary:Android/data/${game.packageName}/paks")
        return Uri.parse("content://com.android.externalstorage.documents/tree/$docId")
    }

    // ---------- Mod Terpasang ----------

    private fun refreshInstalled() {
        val game = selectedGame ?: GtaDeGame.GTA_SA
        binding.tvInstalledGameGta.text = "Mod terpasang: ${game.displayName}"
        lifecycleScope.launch(Dispatchers.IO) {
            val mods = runCatching { GtaDeModInstaller.listInstalled(this@GtaDeModActivity, game) }
                .getOrDefault(emptyList())
            withContext(Dispatchers.Main) {
                binding.listInstalledGta.removeAllViews()
                binding.tvInstalledEmptyGta.visibility =
                    if (mods.isEmpty()) View.VISIBLE else View.GONE
                for (mod in mods) {
                    binding.listInstalledGta.addView(buildModRow(game, mod))
                }
            }
        }
    }

    private fun buildModRow(
        game: GtaDeGame,
        mod: GtaDeModInstaller.InstalledMod,
    ): View {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(4), dp(8), dp(4), dp(8))
        }
        val name = TextView(this).apply {
            text = mod.name + if (mod.enabled) "" else " (nonaktif)"
            setTextColor(getColor(com.hozinking.pakunpacker.R.color.istana_text))
            textSize = 14f
        }
        val meta = TextView(this).apply {
            text = GtaDePakValidator.formatSize(mod.size) +
                if (mod.enabled) " · aktif" else " · nonaktif (.pak.disabled)"
            setTextColor(getColor(com.hozinking.pakunpacker.R.color.istana_muted))
            textSize = 12f
        }
        val buttons = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val btnToggle = Button(this).apply {
            text = if (mod.enabled) "Nonaktifkan" else "Aktifkan"
            setOnClickListener { toggleMod(game, mod) }
        }
        val btnDelete = Button(this).apply {
            text = "Hapus"
            setOnClickListener { deleteMod(game, mod) }
        }
        val btnBackup = Button(this).apply {
            text = "Backup"
            setOnClickListener { backupMod(mod) }
        }
        buttons.addView(btnToggle)
        buttons.addView(btnDelete)
        buttons.addView(btnBackup)
        row.addView(name)
        row.addView(meta)
        row.addView(buttons)
        return row
    }

    private fun toggleMod(game: GtaDeGame, mod: GtaDeModInstaller.InstalledMod) {
        // Guard diulang sebelum EDIT (C++).
        NativeLib.engineGuardEnforceForOp(NativeLib.OP_EDIT)
        lifecycleScope.launch(Dispatchers.IO) {
            val ok = runCatching {
                GtaDeModInstaller.setEnabled(this@GtaDeModActivity, game, mod, !mod.enabled)
            }.getOrDefault(false)
            withContext(Dispatchers.Main) {
                toast(if (ok) "Mod ${if (mod.enabled) "dinonaktifkan" else "diaktifkan"}." else "Gagal ubah status mod.")
                refreshInstalled()
                refreshHome()
            }
        }
    }

    private fun deleteMod(game: GtaDeGame, mod: GtaDeModInstaller.InstalledMod) {
        // Guard diulang sebelum EDIT (C++).
        NativeLib.engineGuardEnforceForOp(NativeLib.OP_EDIT)
        lifecycleScope.launch(Dispatchers.IO) {
            val ok = runCatching { GtaDeModInstaller.delete(this@GtaDeModActivity, mod) }
                .getOrDefault(false)
            withContext(Dispatchers.Main) {
                toast(if (ok) "Mod ${mod.name} dihapus." else "Gagal hapus mod.")
                refreshInstalled()
                refreshHome()
            }
        }
    }

    private fun backupMod(mod: GtaDeModInstaller.InstalledMod) {
        val folder = backupFolderUri
        if (folder == null) {
            toast("Pilih folder backup dulu (tombol di bawah).")
            pickBackupTreeLauncher.launch(null)
            return
        }
        // Guard diulang sebelum SAVE (backup menulis file) — C++.
        NativeLib.engineGuardEnforceForOp(NativeLib.OP_SAVE)
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                GtaDeModInstaller.backup(this@GtaDeModActivity, mod, folder)
                withContext(Dispatchers.Main) { toast("Backup ${mod.name} selesai.") }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) { toast("Backup gagal: ${t.message}") }
            }
        }
    }

    private fun dp(v: Int): Int =
        TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), resources.displayMetrics,
        ).toInt()

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
}
