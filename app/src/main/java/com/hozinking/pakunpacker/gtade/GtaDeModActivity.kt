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
import java.io.FileInputStream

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
 *
 * v1.5.0 — ALUR FOLDER (repak, Rust) adalah cara UTAMA: "Unpack
 * Semua" (semua entri, disusun per path) -> edit file di luar ->
 * "Repack dari Folder". Repak butuh path filesystem biasa, jadi
 * Rust bekerja di staging cacheDir dan Kotlin menyalin staging <->
 * folder SAF user (RepakSaf.kt, streaming 64 KB). Alur satu-file
 * C++ di atas TETAP ADA sebagai pelengkap / fallback.
 *
 * v1.5.0 — KEBIJAKAN KUNCI BARU: kandidat scan langsung tersimpan
 * ke SQL sebagai "Belum terbukti" (bukan ditunggu SHA-1-nya); saat
 * .pak terenkripsi dibuka, semua kunci tersimpan dicoba otomatis
 * (terbukti dulu), yang cocok ditandai terbukti. Hanya bila semua
 * gagal, dialog input manual muncul; kunci manual yang gagal
 * DITAWARKAN untuk disimpan sebagai belum terbukti (bukan dibuang
 * diam-diam).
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

    // ---------- State Alur Folder (repak) v1.5.0 ----------
    // Folder kerja SAF (tree Uri) hasil Unpack Semua — user mengedit
    // file di sana dengan file manager; Repack dari Folder membaca
    // folder itu kembali. Hanya hidup selama activity (tidak
    // di-persist) — setelah aplikasi ditutup, pilih lagi foldernya.
    private var repakWorkFolderUri: Uri? = null
    private var repakWorkFolderName: String? = null
    private var repakWorkPakName: String? = null
    // Auto-unpack v1.5.1: setelah .pak dipilih user dan validasi OK,
    // folder tujuan diminta sekali lalu Unpack Semua jalan otomatis
    // (tanpa pindah tab manual). Tombol Unpack Semua tetap ada.
    private var autoUnpackPending = false
    private var pendingPackDir: File? = null
    private var pendingPackAllowIncomplete: Boolean = false
    private var pendingExportEntry: PakEntry? = null
    @Volatile private var repakBusy = false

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

    // ---------- Launcher Alur Folder (repak) v1.5.0 ----------
    private val pickRepakUnpackTreeLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
            if (uri == null) return@registerForActivityResult
            try {
                contentResolver.takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
                )
            } catch (_: SecurityException) {
            }
            unpackAllToTree(uri)
        }

    private val pickRepakPackFolderLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
            if (uri == null) return@registerForActivityResult
            try {
                contentResolver.takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
                )
            } catch (_: SecurityException) {
            }
            packFromFolder(uri)
        }

    private val pickRepakImportFileLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri == null) return@registerForActivityResult
            importFileToFolder(uri)
        }

    private val pickRepakExportOneLauncher =
        registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
            if (uri == null) {
                pendingExportEntry = null
                return@registerForActivityResult
            }
            exportOneEntryTo(uri)
        }

    private val pickRepakPackOutputLauncher =
        registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
            if (uri == null) {
                // User batal memilih lokasi output — bebaskan state kerja.
                pendingPackDir = null
                setRepakFolderWorking(false)
                return@registerForActivityResult
            }
            savePackTo(uri)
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

        // ---------- Alur Folder (repak) v1.5.0 — cara utama ----------
        binding.btnRepakUnpackAll.setOnClickListener {
            if (!isWorking && !repakBusy) pickRepakUnpackTreeLauncher.launch(null)
        }
        binding.btnRepakPackFolder.setOnClickListener {
            if (!isWorking && !repakBusy) pickRepakPackFolderLauncher.launch(null)
        }
        binding.btnRepakImportToFolder.setOnClickListener {
            if (!isWorking && !repakBusy && repakWorkFolderUri != null) {
                pickRepakImportFileLauncher.launch(arrayOf("*/*"))
            } else {
                toast("Unpack Semua dulu ke folder, baru bisa Import ke Folder.")
            }
        }
        binding.btnRepakExportOne.setOnClickListener {
            if (!isWorking && !repakBusy) requestExportOneEntry()
        }
        binding.btnRepakCancelFolder.setOnClickListener {
            RepakEngine.cancel()
            binding.tvRepakFolderProgress.text = "Membatalkan… (selesai di akhir entri yang sedang berjalan)"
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
        RepakEngine.progressListener = null
        // Bersihkan staging repak (cacheDir) — folder kerja SAF user TIDAK disentuh.
        runCatching { File(cacheDir, "repak_work").deleteRecursively() }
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
        binding.tvPakStatusGta.text = "Menyalin file ke cache lalu memvalidasi struktur .pak… (file besar makan waktu, sekali saja)"
        autoUnpackPending = true
        binding.btnListEntriesGta.isEnabled = false
        binding.btnExtractPakGta.isEnabled = false
        isWorking = true
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val (result, cached) = GtaDePakValidator.validate(this@GtaDeModActivity, uri)
                cachedFile = cached
                currentValidation = result
                if (result.status == GtaDePakValidator.Status.NEEDS_KEY) {
                    // Index terenkripsi AES — kebijakan kunci v1.5.0:
                    // 1) jalur cepat: kunci tersimpan untuk .pak ini;
                    // 2) coba OTOMATIS semua kunci tersimpan (terbukti
                    //    dulu, lalu belum terbukti) lewat engine repak;
                    // 3) bila repak tidak bisa membaca .pak ini (mis.
                    //    v10), coba 20 kunci pertama lewat validator C++;
                    // 4) hanya bila semua gagal, dialog input manual.
                    val sha1 = result.info?.sha1Hex ?: ""
                    val pakId = if (sha1.isNotEmpty()) KeyStoreDb.gtaDePakId(sha1) else ""
                    val pakName = currentPakName ?: "file.pak"
                    val saved = if (pakId.isNotEmpty()) runCatching {
                        KeyStoreDb(this@GtaDeModActivity).use { db ->
                            db.getKey(pakId, KeyStoreDb.CIPHER_AES)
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
                    // Salinan lokal .pak untuk engine repak (butuh path
                    // filesystem biasa, bukan Uri SAF).
                    val cachedForRepak = cached ?: runCatching {
                        val f = File(cacheDir, "input.pak")
                        SafHelper.copyUriToFile(this@GtaDeModActivity, uri, f)
                        f
                    }.getOrNull()
                    if (cachedForRepak != null) cachedFile = cachedForRepak
                    val attempt = tryAutoKeys(cachedForRepak, pakId, pakName)
                    var provenKey: String? = attempt.provenKey
                    if (provenKey == null && attempt.repakFailed) {
                        // Repak tidak bisa membaca .pak ini — fallback C++:
                        // coba 20 kunci pertama (terbukti dulu) lewat
                        // validator C++ (fd-based, murah per kunci).
                        provenKey = tryAutoKeysCpp(uri, pakId, pakName)
                    }
                    if (provenKey != null) {
                        val (r2, cached2) = GtaDePakValidator.validate(this@GtaDeModActivity, uri, provenKey)
                        if (r2.status == GtaDePakValidator.Status.VALID ||
                            r2.status == GtaDePakValidator.Status.VALID_WITH_WARNINGS) {
                            cachedFile = cached2
                            currentValidation = r2
                            currentAesKeyHex = provenKey
                            withContext(Dispatchers.Main) {
                                isWorking = false
                                applyValidationResult(r2)
                                binding.tvPakStatusGta.text =
                                    binding.tvPakStatusGta.text.toString() +
                                    "\nKunci tersimpan dicoba otomatis dan cocok (SHA-1) — ditandai Terbukti di SQL, index terbuka."
                            }
                            return@launch
                        }
                    }
                    // Tidak ada kunci tersimpan / semua kunci gagal:
                    // minta kunci ke user lewat dialog.
                    withContext(Dispatchers.Main) {
                        isWorking = false
                        binding.tvPakStatusGta.text = result.message +
                            "\nSemua kunci tersimpan sudah dicoba otomatis, tidak ada yang cocok. Masukkan kunci AES-256 (64 karakter hex) untuk membuka index-nya."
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
                    autoUnpackPending = false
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
        maybeAutoUnpack()
    }

    /** v1.5.1: bila .pak baru saja dipilih user dan validasi OK, pindah
     *  ke tab Edit .pak, minta folder tujuan sekali, lalu Unpack Semua
     *  jalan otomatis (unpackAllToTree). Batal di pemilih folder =
     *  tidak jadi unpack; tombol Unpack Semua tetap berfungsi manual. */
    private fun maybeAutoUnpack() {
        if (!autoUnpackPending) return
        autoUnpackPending = false
        val ok = currentValidation?.status == GtaDePakValidator.Status.VALID ||
            currentValidation?.status == GtaDePakValidator.Status.VALID_WITH_WARNINGS
        if (!ok || !RepakEngine.isAvailable) return
        showTab(3)
        binding.tvRepakFolderStatus.text =
            "Otomatis Unpack Semua — pilih folder tujuan untuk isi .pak ini."
        pickRepakUnpackTreeLauncher.launch(null)
    }

    /** Hasil percobaan kunci otomatis. [repakFailed]=true bila repak tidak bisa membaca .pak (struktural) — pemanggil boleh fallback ke validator C++. */
    private data class AutoKeyAttempt(val provenKey: String?, val repakFailed: Boolean)

    /**
     * Kebijakan v1.5.0: coba otomatis semua kunci AES tersimpan
     * (terbukti dulu, lalu belum terbukti — urutan KeyStoreDb.listTryOrder,
     * maks. 200 kunci) lewat engine repak (SHA-1 index + parse index).
     * Kunci yang terbukti langsung ditandai terbukti=1 di SQL.
     * Mengembalikan null bila tidak ada kunci / tidak ada yang cocok /
     * repak tidak tersedia.
     */
    private fun tryAutoKeys(cached: File?, pakId: String, pakName: String): AutoKeyAttempt {
        val file = cached?.takeIf { it.isFile } ?: return AutoKeyAttempt(null, false)
        if (!RepakEngine.isAvailable) return AutoKeyAttempt(null, true)
        val keys = runCatching {
            KeyStoreDb(this).use { db -> db.listTryOrder() }
        }.getOrElse { emptyList() }
            .filter { it.cipher == KeyStoreDb.CIPHER_AES }
            .map { it.keyHex }
        if (keys.isEmpty()) return AutoKeyAttempt(null, false)
        val result = runCatching { RepakEngine.tryKeys(file.absolutePath, keys) }.getOrNull()
            ?: return AutoKeyAttempt(null, true)
        val proven = result.keyHex?.takeIf { result.proven } ?: return AutoKeyAttempt(null, false)
        markKeyProvenForPak(proven, pakId, pakName)
        return AutoKeyAttempt(proven, false)
    }

    /**
     * Fallback bila repak tidak bisa membaca .pak (mis. v10): coba 20
     * kunci pertama (terbukti dulu) lewat validator C++ (fd-based).
     * Kunci yang terbukti ditandai terbukti=1 di SQL.
     */
    private fun tryAutoKeysCpp(uri: Uri, pakId: String, pakName: String): String? {
        val keys = runCatching {
            KeyStoreDb(this).use { db -> db.listTryOrder() }
        }.getOrElse { emptyList() }
            .filter { it.cipher == KeyStoreDb.CIPHER_AES }
            .map { it.keyHex }
            .take(20)
        for (key in keys) {
            val (result, _) = runCatching {
                GtaDePakValidator.validate(this, uri, key)
            }.getOrNull() ?: continue
            if (result.status == GtaDePakValidator.Status.VALID ||
                result.status == GtaDePakValidator.Status.VALID_WITH_WARNINGS) {
                markKeyProvenForPak(key, pakId, pakName)
                return key
            }
        }
        return null
    }

    /** Tandai satu kunci sebagai terbukti untuk .pak ini (pindahkan baris scan bila perlu). */
    private fun markKeyProvenForPak(keyHex: String, pakId: String, pakName: String) {
        if (pakId.isEmpty()) return
        runCatching {
            KeyStoreDb(this).use { db ->
                val src = db.listAll().firstOrNull {
                    it.keyHex.equals(keyHex, ignoreCase = true) &&
                        it.cipher == KeyStoreDb.CIPHER_AES
                }
                if (src != null) {
                    db.markProven(src.pakId, src.cipher, keyHex, pakId, pakName)
                } else {
                    db.saveKey(
                        pakId, pakName, KeyStoreDb.CIPHER_AES, keyHex,
                        terbukti = true, sumber = KeyStoreDb.SUMBER_AUTO,
                    )
                }
            }
        }
    }

    /**
     * Kebijakan v1.5.0: kunci manual yang GAGAL ditawarkan untuk
     * disimpan sebagai "Belum terbukti" (bukan dibuang diam-diam).
     * Keputusan ada di user lewat dialog ini.
     */
    private fun askSaveUnprovenKey(keyHex: String, pakName: String, onSaved: () -> Unit) {
        AlertDialog.Builder(this)
            .setTitle("Kunci salah — simpan sebagai belum terbukti?")
            .setMessage(
                "Kunci ini SHA-1-nya tidak cocok dengan .pak ini. Simpan sebagai \"Belum terbukti\" supaya dicoba otomatis lagi saat membuka .pak lain?",
            )
            .setPositiveButton("Simpan") { _, _ ->
                val pakId = currentValidation?.info?.sha1Hex?.takeIf { it.isNotEmpty() }
                    ?.let { KeyStoreDb.gtaDePakId(it) }
                    ?: KeyStoreDb.scanPakId(keyHex)
                runCatching {
                    KeyStoreDb(this).use { db ->
                        db.saveKey(
                            pakId, pakName, KeyStoreDb.CIPHER_AES, keyHex,
                            terbukti = false, sumber = KeyStoreDb.SUMBER_MANUAL,
                        )
                    }
                }
                toast("Kunci disimpan sebagai Belum terbukti.")
                onSaved()
            }
            .setNegativeButton("Buang", null)
            .show()
    }

    /** Dialog input kunci AES-256 untuk .pak GTA DE yang index-nya
     *  terenkripsi. Kunci yang terbukti tersimpan ke SQL (terbukti=1,
     *  sumber="input manual"); kunci yang gagal DITAWARKAN untuk
     *  disimpan sebagai belum terbukti (kebijakan v1.5.0). */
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
                                        terbukti = true,
                                        sumber = KeyStoreDb.SUMBER_MANUAL,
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
                                    "\nKunci AES benar — tersimpan otomatis di SQL (Terbukti)."
                            } else {
                                binding.tvPakStatusGta.text =
                                    "Kunci AES salah: ${result.message}"
                                binding.btnListEntriesGta.isEnabled = false
                                binding.btnExtractPakGta.isEnabled = false
                                // Kebijakan v1.5.0: tawarkan simpan sebagai
                                // belum terbukti, jangan buang diam-diam.
                                askSaveUnprovenKey(key, currentPakName ?: "file.pak") {}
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

    // ---------- Alur Folder (repak) v1.5.0 — cara utama ----------
    // Unpack Semua -> edit file di luar -> Repack dari Folder.
    // Repak (Rust) butuh path filesystem biasa: kerja di staging
    // cacheDir, lalu Kotlin menyalin staging <-> folder SAF user
    // (streaming 64 KB, tidak pernah load file utuh ke RAM).

    private fun repakStagingRoot(): File = File(cacheDir, "repak_work").apply { mkdirs() }

    private fun repakStagingDir(kind: String, stem: String): File =
        File(repakStagingRoot(), "${kind}_$stem").apply { deleteRecursively(); mkdirs() }

    private fun pakStem(): String =
        (currentPakName ?: "mod.pak").removeSuffix(".pak")
            .replace(Regex("[^A-Za-z0-9._-]+"), "_")
            .takeIf { it.isNotEmpty() } ?: "pak"

    private fun setRepakFolderWorking(working: Boolean) {
        repakBusy = working
        binding.progressRepakFolder.visibility = if (working) View.VISIBLE else View.GONE
        binding.btnRepakCancelFolder.isEnabled = working
        refreshRepakFolderState()
    }

    private fun refreshRepakFolderState() {
        val validationOk = currentValidation?.status == GtaDePakValidator.Status.VALID ||
            currentValidation?.status == GtaDePakValidator.Status.VALID_WITH_WARNINGS
        val busy = isWorking || repakBusy
        binding.btnRepakUnpackAll.isEnabled = validationOk && !busy && RepakEngine.isAvailable
        binding.btnRepakPackFolder.isEnabled = !busy && RepakEngine.isAvailable
        binding.btnRepakImportToFolder.isEnabled = repakWorkFolderUri != null && !busy
        binding.btnRepakExportOne.isEnabled =
            validationOk && !busy && RepakEngine.isAvailable && selectedRepackEntry != null
        binding.btnRepakCancelFolder.isEnabled = repakBusy
        if (!RepakEngine.isAvailable) {
            binding.tvRepakFolderInfo.text =
                "Engine repak (librepak_jni.so) tidak tersedia di perangkat ini — alur folder tidak bisa dipakai. Coba instal ulang APK."
        }
    }

    /** Unpack Semua: ekstrak SEMUA entri ke folder SAF yang dipilih user, disusun per path. */
    private fun unpackAllToTree(treeUri: Uri) {
        if (currentPakUri == null) {
            toast("Pilih dulu file .pak di tab Buka .pak.")
            return
        }
        val cached = cachedFile?.takeIf { it.isFile } ?: run {
            toast("File .pak belum tersimpan di cache — pilih ulang .pak-nya.")
            return
        }
        if (!RepakEngine.isAvailable) {
            binding.tvRepakFolderStatus.text = "Engine repak tidak tersedia (librepak_jni.so gagal dimuat)."
            return
        }
        NativeLib.engineGuardEnforceForOp(NativeLib.OP_SAVE)
        setRepakFolderWorking(true)
        binding.tvRepakFolderProgress.text = "Unpack Semua…"
        binding.tvRepakFolderStatus.text = ""
        lifecycleScope.launch(Dispatchers.IO) {
            val staging = repakStagingDir("unpack", pakStem())
            try {
                RepakEngine.progressListener = { done, total, name ->
                    runOnUiThread {
                        binding.tvRepakFolderProgress.text =
                            "Extract $done/$total: ${name.takeLast(60)}"
                    }
                }
                val result = RepakEngine.extractAll(cached.absolutePath, staging.absolutePath, currentAesKeyHex)
                if (result.cancelled) {
                    withContext(Dispatchers.Main) {
                        binding.tvRepakFolderStatus.text = "Unpack dibatalkan pengguna."
                    }
                    return@launch
                }
                if (!result.ok) {
                    withContext(Dispatchers.Main) {
                        binding.tvRepakFolderStatus.text = "Unpack Semua gagal: ${result.error}"
                    }
                    return@launch
                }
                // Salin staging -> folder SAF user (streaming, disusun per path).
                val copy = RepakSaf.copyDirToSaf(this@GtaDeModActivity, staging, treeUri) { done, total, name ->
                    runOnUiThread {
                        binding.tvRepakFolderProgress.text =
                            "Menyalin ke folder $done/$total: ${name.takeLast(60)}"
                    }
                }
                val folderName = SafHelper.queryNameAndSize(this@GtaDeModActivity, treeUri).first
                    ?: treeUri.lastPathSegment ?: "folder"
                repakWorkFolderUri = treeUri
                repakWorkFolderName = folderName
                repakWorkPakName = currentPakName
                withContext(Dispatchers.Main) {
                    val failedText = if (result.failed.isNotEmpty()) {
                        " Gagal diekstrak (${result.failed.size}): " +
                            result.failed.take(3).joinToString(", ") { it.path } +
                            " — lihat manifest .repak-manifest.json di folder. Entri ini TIDAK ikut di repack nanti kecuali kamu menambahkannya sendiri."
                    } else ""
                    val copyText = if (copy.failures.isNotEmpty()) {
                        " Penyalinan ke folder gagal ${copy.failures.size} file: ${copy.failures.take(2).joinToString("; ")}"
                    } else ""
                    binding.tvRepakFolderStatus.text =
                        "Unpack Semua selesai: ${result.written} dari ${result.total} entri ke folder \"$folderName\".$failedText$copyText" +
                            if (result.aesEncrypted) " (Pak asal terenkripsi — repack nanti TIDAK terenkripsi.)" else ""
                    binding.tvRepakFolderInfo.text =
                        "Folder kerja: $folderName (dari ${repakWorkPakName ?: "file.pak"}). Edit file di folder itu, lalu Repack dari Folder."
                    if (!result.manifest) {
                        binding.tvRepakFolderStatus.text = binding.tvRepakFolderStatus.text.toString() +
                            "\nPeringatan: manifest tidak tertulis — Repack dari Folder akan memakai default (v11, Zlib)."
                    }
                }
                // Staging dihapus bila penyalinan bersih; bila ada gagal,
                // staging dipertahankan untuk percobaan ulang manual.
                if (copy.failures.isEmpty()) staging.deleteRecursively()
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    binding.tvRepakFolderStatus.text = "Unpack Semua gagal: ${t.message}"
                }
            } finally {
                RepakEngine.progressListener = null
                withContext(Dispatchers.Main) {
                    setRepakFolderWorking(false)
                    binding.tvRepakFolderProgress.text = ""
                }
            }
        }
    }

    /** Repack dari Folder: salin folder SAF -> staging, periksa manifest, lalu pack. */
    private fun packFromFolder(treeUri: Uri) {
        if (!RepakEngine.isAvailable) {
            binding.tvRepakFolderStatus.text = "Engine repak tidak tersedia (librepak_jni.so gagal dimuat)."
            return
        }
        NativeLib.engineGuardEnforceForOp(NativeLib.OP_SAVE)
        setRepakFolderWorking(true)
        binding.tvRepakFolderProgress.text = "Menyalin folder ke staging…"
        lifecycleScope.launch(Dispatchers.IO) {
            val staging = repakStagingDir("pack", pakStem())
            try {
                val copy = RepakSaf.copySafToDir(this@GtaDeModActivity, treeUri, staging) { done, total, name ->
                    runOnUiThread {
                        binding.tvRepakFolderProgress.text =
                            "Menyalin dari folder $done/$total: ${name.takeLast(60)}"
                    }
                }
                if (copy.failures.isNotEmpty()) {
                    withContext(Dispatchers.Main) {
                        binding.tvRepakFolderStatus.text =
                            "Gagal menyalin ${copy.failures.size} file dari folder: ${copy.failures.take(2).joinToString("; ")}. Repack dibatalkan."
                        setRepakFolderWorking(false)
                    }
                    return@launch
                }
                val check = runCatching { RepakEngine.checkFolder(staging.absolutePath) }.getOrNull()
                if (check == null) {
                    withContext(Dispatchers.Main) {
                        binding.tvRepakFolderStatus.text = "Tidak bisa memeriksa folder (engine repak gagal)."
                        setRepakFolderWorking(false)
                    }
                    return@launch
                }
                if (check.files == 0) {
                    withContext(Dispatchers.Main) {
                        binding.tvRepakFolderStatus.text = "Folder kosong — tidak ada file yang bisa dikemas."
                        setRepakFolderWorking(false)
                    }
                    return@launch
                }
                if (!check.complete) {
                    withContext(Dispatchers.Main) {
                        binding.tvRepakFolderStatus.text =
                            "Folder tidak lengkap: ${check.missingOk.size} file dari .pak asal tidak ada di folder (mis. ${check.missingOk.firstOrNull()}). Unpack ulang atau kembalikan file itu dulu — repack dibatalkan supaya tidak menghasilkan .pak yang diam-diam tidak lengkap."
                        setRepakFolderWorking(false)
                    }
                    return@launch
                }
                pendingPackDir = staging
                if (check.missingFailed.isNotEmpty()) {
                    // Entri gagal (mis. Oodle) tidak ada di folder — minta konfirmasi.
                    withContext(Dispatchers.Main) {
                        AlertDialog.Builder(this@GtaDeModActivity)
                            .setTitle("Repack tanpa ${check.missingFailed.size} entri?")
                            .setMessage(
                                "${check.missingFailed.size} entri dari .pak asal tidak ada di folder karena gagal diekstrak sebelumnya (mis. Oodle): ${check.missingFailed.take(3).joinToString(", ")}. Repack tanpa entri itu, atau batal?",
                            )
                            .setPositiveButton("Repack tanpa entri itu") { _, _ ->
                                pendingPackAllowIncomplete = true
                                val suggested = (currentPakName ?: "mod.pak").removeSuffix(".pak") + "-repak.pak"
                                pickRepakPackOutputLauncher.launch(suggested)
                            }
                            .setNegativeButton("Batal") { _, _ ->
                                pendingPackDir = null
                                setRepakFolderWorking(false)
                                binding.tvRepakFolderStatus.text = "Repack dibatalkan pengguna."
                            }
                            .show()
                    }
                    return@launch
                }
                pendingPackAllowIncomplete = false
                withContext(Dispatchers.Main) {
                    val suggested = (currentPakName ?: "mod.pak").removeSuffix(".pak") + "-repak.pak"
                    pickRepakPackOutputLauncher.launch(suggested)
                }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    binding.tvRepakFolderStatus.text = "Repack gagal: ${t.message}"
                    setRepakFolderWorking(false)
                }
            }
        }
    }

    /** Lanjutan Repack dari Folder: pack staging -> .pak, salin ke lokasi SAF yang dipilih user. */
    private fun savePackTo(outUri: Uri) {
        val staging = pendingPackDir ?: run {
            setRepakFolderWorking(false)
            return
        }
        pendingPackDir = null
        setRepakFolderWorking(true)
        binding.tvRepakFolderProgress.text = "Repack…"
        lifecycleScope.launch(Dispatchers.IO) {
            val outStaging = File(repakStagingRoot(), "out.pak").apply { delete() }
            try {
                RepakEngine.progressListener = { done, total, name ->
                    runOnUiThread {
                        binding.tvRepakFolderProgress.text = "Pack $done/$total: ${name.takeLast(60)}"
                    }
                }
                val result = RepakEngine.pack(
                    staging.absolutePath, outStaging.absolutePath,
                    version = 0, mountPoint = "", compression = "auto",
                    allowIncomplete = pendingPackAllowIncomplete,
                )
                if (result.cancelled) {
                    withContext(Dispatchers.Main) {
                        binding.tvRepakFolderStatus.text = "Repack dibatalkan pengguna."
                    }
                    return@launch
                }
                if (!result.ok) {
                    withContext(Dispatchers.Main) {
                        binding.tvRepakFolderStatus.text = "Repack gagal: ${result.error}"
                    }
                    return@launch
                }
                contentResolver.openOutputStream(outUri, "w")?.use { out ->
                    FileInputStream(outStaging).use { input ->
                        input.copyTo(out, 64 * 1024)
                        out.flush()
                    }
                } ?: error("Tidak bisa menulis ke file output yang dipilih.")
                withContext(Dispatchers.Main) {
                    val warnText = if (result.warnings.isNotEmpty()) {
                        "\nPeringatan: " + result.warnings.joinToString(" ")
                    } else ""
                    binding.tvRepakFolderStatus.text =
                        "Repack selesai: ${result.written} file -> ${GtaDePakValidator.formatSize(result.outSize)} (v${result.version}, ${result.compression}, terverifikasi baca-ulang: ${if (result.verified) "ya" else "TIDAK"}).$warnText"
                    binding.tvRepakFolderInfo.text =
                        "Folder kerja: ${repakWorkFolderName ?: "—"} — .pak baru tersimpan di lokasi yang dipilih."
                }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    binding.tvRepakFolderStatus.text = "Repack gagal: ${t.message}"
                }
            } finally {
                RepakEngine.progressListener = null
                outStaging.delete()
                staging.deleteRecursively()
                withContext(Dispatchers.Main) {
                    setRepakFolderWorking(false)
                    binding.tvRepakFolderProgress.text = ""
                }
            }
        }
    }

    /** Import File ke Folder: salin satu file (SAF) ke folder kerja, di path yang diisi di etRepackAddPath. */
    private fun importFileToFolder(uri: Uri) {
        val treeUri = repakWorkFolderUri ?: run {
            toast("Unpack Semua dulu ke folder, baru bisa Import ke Folder.")
            return
        }
        val path = binding.etRepackAddPath.text?.toString()?.trim().orEmpty()
        val (name, _) = SafHelper.queryNameAndSize(this, uri)
        val fileName = name ?: uri.lastPathSegment ?: "file"
        val rel = when {
            path.isEmpty() -> fileName
            path.endsWith("/") -> path.trimStart('/') + fileName
            path.substringAfterLast('/').contains('.') -> path.trimStart('/')
            else -> path.trimStart('/') + "/" + fileName
        }
        if (rel.contains("..") || rel.startsWith("/")) {
            toast("Path tidak aman (mengandung .. / absolut).")
            return
        }
        setRepakFolderWorking(true)
        lifecycleScope.launch(Dispatchers.IO) {
            val stagingFile = File(repakStagingRoot(), "import_tmp").apply { delete() }
            try {
                RepakSaf.copyUriToFile(this@GtaDeModActivity, uri, stagingFile)
                RepakSaf.copyFileToSaf(this@GtaDeModActivity, treeUri, rel, stagingFile)
                withContext(Dispatchers.Main) {
                    binding.tvRepakFolderStatus.text =
                        "Import selesai: $fileName -> $rel di folder \"${repakWorkFolderName ?: "kerja"}\". Repack dari Folder untuk memasukkannya ke .pak baru."
                }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    binding.tvRepakFolderStatus.text = "Import gagal: ${t.message}"
                }
            } finally {
                stagingFile.delete()
                withContext(Dispatchers.Main) { setRepakFolderWorking(false) }
            }
        }
    }

    /** Export Satu Entri: pilih entri di daftar Edit .pak, ekstrak lewat repak, simpan via SAF. */
    private fun requestExportOneEntry() {
        val entry = selectedRepackEntry ?: run {
            toast("Pilih dulu satu file di daftar Edit .pak (Muat Daftar, lalu ketuk satu file).")
            return
        }
        pendingExportEntry = entry
        pickRepakExportOneLauncher.launch(
            entry.name.substringAfterLast('/').takeIf { it.isNotEmpty() } ?: "file.bin",
        )
    }

    private fun exportOneEntryTo(outUri: Uri) {
        val entry = pendingExportEntry ?: return
        val cached = cachedFile?.takeIf { it.isFile } ?: run {
            toast("File .pak belum tersimpan di cache — pilih ulang .pak-nya.")
            return
        }
        if (!RepakEngine.isAvailable) {
            binding.tvRepakFolderStatus.text = "Engine repak tidak tersedia (librepak_jni.so gagal dimuat)."
            return
        }
        setRepakFolderWorking(true)
        binding.tvRepakFolderProgress.text = "Export ${entry.name}…"
        lifecycleScope.launch(Dispatchers.IO) {
            val stagingFile = File(repakStagingRoot(), "one_${entry.name.substringAfterLast('/')}").apply { delete() }
            try {
                val size = RepakEngine.extractOne(
                    cached.absolutePath, entry.name, stagingFile.absolutePath, currentAesKeyHex,
                )
                contentResolver.openOutputStream(outUri, "w")?.use { out ->
                    FileInputStream(stagingFile).use { input ->
                        input.copyTo(out, 64 * 1024)
                        out.flush()
                    }
                } ?: error("Tidak bisa menulis ke file output yang dipilih.")
                withContext(Dispatchers.Main) {
                    binding.tvRepakFolderStatus.text =
                        "Export selesai: ${entry.name} (${GtaDePakValidator.formatSize(size)})."
                }
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) {
                    binding.tvRepakFolderStatus.text = "Export gagal: ${t.message}"
                }
            } finally {
                stagingFile.delete()
                pendingExportEntry = null
                withContext(Dispatchers.Main) {
                    setRepakFolderWorking(false)
                    binding.tvRepakFolderProgress.text = ""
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
        refreshRepakFolderState()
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
