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
import android.widget.PopupMenu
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
import com.hozinking.pakunpacker.gtade.GtaDeModActivity
import com.hozinking.pakunpacker.gtade.KeyStoreActivity
import com.hozinking.pakunpacker.gtade.KeyStoreDb
import com.hozinking.pakunpacker.gtade.RepakEngine
import com.hozinking.pakunpacker.gtade.RepakSaf
import com.hozinking.pakunpacker.gtade.SingleEngine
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
 *
 * SINGLE ENGINE v1.4.0: list/extract di layar ini MENCOBA DULU
 * Single Engine (SATU parser Epic/UE4.26 di C++, streaming 64 KB,
 * tanpa load file ke RAM — lihat SingleEngine.kt). Hasilnya
 * diklasifikasi: SUKSES = tampilkan; BUKAN EPIC = jatuh kembali ke
 * dua jalur di atas (PUBGM / UePak Kotlin); EPIC TAPI GAGAL =
 * pesannya ditampilkan, TIDAK ADA fallback diam-diam. TIDAK ADA FILE
 * / JALUR YANG
 * DIHAPUS di v1.3.0 — jalur lama tetap ada sebagai backup.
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
    private var allInfos: List<PakEntryInfo> = emptyList()
    private var pakVersion: Int = 0
    private var pakMount: String = ""
    // true bila daftar isi terakhir didapat lewat Single Engine —
    // extract (semua / satu entri) juga harus lewat Single Engine.
    // false = jalur backup lama (PUBGM / UePak Kotlin).
    private var listedBySingleEngine = false
    private var pakFamily: UeKeluargaPak = UeKeluargaPak.TIDAK_DIKENAL
    private var stdResult: UePakHasil? = null
    private var lastListFromCache = false
    private var outputTreeUri: Uri? = null
    // Auto-extract v1.5.1: setelah user memilih file .pak, daftar isi
    // dibaca otomatis lalu folder tujuan diminta sekali dan SEMUA entri
    // diekstrak otomatis (engine repak, pakai manifest — folder langsung
    // siap "Repack dari Folder" di layar Mod GTA DE). Tombol manual
    // (Lihat Isi / Extract Semua) TETAP ADA dan tetap berfungsi — auto
    // ini tambahan, bukan pengganti.
    private var autoExtractPending = false
    private var autoExtractForUri: Uri? = null
    private var autoExtractRunning = false
    @Volatile private var autoExtractCancelled = false
    private var pendingSingleEntry: PakEntry? = null
    private var extractRootCache: File? = null
    private var extractDoneFor: String? = null
    private var isWorking = false
    @Volatile private var latestProvenKeyHex: String? = null
    private var currentCategory = GtaDeCategory.SEMUA
    private var currentSort = PubgSortMode.BAWAAN
    private var currentQuery = ""
    private val logLines = ArrayList<String>()
    private val engineLogLimit = 500
    private val prefs by lazy { getSharedPreferences("pak_keys", MODE_PRIVATE) }

    private val pickPakLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@registerForActivityResult
        try { contentResolver.takePersistableUriPermission(uri, android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION) } catch (_: SecurityException) { }
        pakUri = uri
        val (name, size) = SafHelper.queryNameAndSize(this, uri)
        pakDisplayName = name ?: uri.lastPathSegment ?: "file.pak"
        pakFileSize = size; pakMtime = 0; cachedPakFile = null; cachedPakUri = null
        resetPakState()
        binding.tvPakInfo.text = "File: $pakDisplayName (${formatSize(size)})"
        binding.btnList.isEnabled = true; binding.btnExtract.isEnabled = false
        appendLog("Dipilih: $pakDisplayName")
        // v1.5.1: langsung baca daftar isi otomatis (tanpa tunggu tombol
        // "Lihat Isi"); sesudah daftar muncul, folder tujuan diminta
        // sekali lalu SEMUA entri diekstrak otomatis (lihat finishList ->
        // maybeAutoExtract). Batal di pemilih folder = tidak jadi extract.
        autoExtractPending = true; autoExtractForUri = uri
        binding.tvResult.text = "Menyalin file ke cache…"
        binding.tvProgress.text = "Menyiapkan…"
        listEntries()
    }
    private val pickLibraryLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if(uri==null)return@registerForActivityResult
        try{contentResolver.takePersistableUriPermission(uri,android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION)}catch(_:SecurityException){}
        val (name,size)=SafHelper.queryNameAndSize(this,uri);val libraryName=name?:uri.lastPathSegment?:"library.so"
        if(!UeDiscovery.ekstensiLibrary(libraryName)){toast("Pilih library .so, .dll, atau .dylib");return@registerForActivityResult}
        setWorking(true);binding.tvResult.text="Memindai $libraryName…";binding.tvProgress.text="Menyiapkan scan"
        lifecycleScope.launch(Dispatchers.IO){try{val input=contentResolver.openInputStream(uri)?:error("File tidak bisa dibaca");val scan=NativeKeyScanner.scan(input,libraryName,NativeKeyScanner.ProgressListener{p->if(p.bytesScanned%(8L*1024*1024)<65536||p.candidate!=null)runOnUiThread{binding.tvProgress.text="${formatSize(p.bytesScanned)} · ${p.candidatesEmitted} kandidat";p.candidate?.let{appendLog("Kandidat ${it.cipher} ditemukan; belum terbukti")}}}){true};val savedToSql=syncScanCandidatesToSql(scan.candidates,libraryName);withContext(Dispatchers.Main){selectedLibraryFile?.delete();selectedLibraryFile=null;selectedLibraryName=libraryName;selectedLibraryUri=uri;rootLibraryPath=null;selectedLibraryCandidates=scan.candidates;binding.tvProgress.text="Scan selesai · ${formatSize(scan.bytesScanned)} · ${scan.candidatesEmitted} kandidat";binding.tvResult.text="Kandidat scan siap: $savedToSql tersimpan di SQL (Belum terbukti). Buka .pak terenkripsi: dicoba otomatis.";appendLog("Scan selesai; retained=${scan.candidates.size}, truncated=${scan.candidatesTruncated}, tersimpan SQL=$savedToSql");setWorking(false);if(pakFamily==UeKeluargaPak.STANDAR&&(pakUri!=null||cachedPakFile!=null))listEntries()}}catch(t:Throwable){withContext(Dispatchers.Main){binding.tvResult.text="Scan gagal: ${t.message}";setWorking(false)}}}
    }
    /** Kebijakan v1.5.0: SEMUA kandidat scan langsung disimpan ke SQL
     *  (terbukti=0) — jangan tunggu SHA-1 cocok. Dibatasi 512 per scan
     *  supaya tidak membanjiri DB; sisanya tetap ada di memori sesi
     *  (selectedLibraryCandidates) dan di-log. Mengembalikan jumlah
     *  baris BARU yang tersimpan (duplikat tidak dihitung). */
    private fun syncScanCandidatesToSql(candidates: List<NativeKeyScanner.Candidate>, source: String): Int {
        var saved = 0
        runCatching {
            KeyStoreDb(this).use { db ->
                for (c in candidates) {
                    if (saved >= 512) break
                    val hex = c.key.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
                    val cipher = if (c.cipher == NativeKeyScanner.Cipher.AES_256) KeyStoreDb.CIPHER_AES else KeyStoreDb.CIPHER_SM4
                    if (db.saveScanCandidate(hex, cipher, source)) saved++
                }
            }
        }
        return saved
    }

    private fun promptRootLibraryPath(){val input=EditText(this).apply{hint="/data/app/.../libUE4.so";inputType=InputType.TYPE_CLASS_TEXT;setSingleLine(true)};AlertDialog.Builder(this).setTitle("Root scan · satu path, read-only").setMessage("Masukkan path absolut ke satu library. Hanya dibaca.").setView(input).setNegativeButton("Batal",null).setPositiveButton("Scan"){_,_->val path=input.text.toString().trim();if(!path.startsWith("/")||!UeDiscovery.ekstensiLibrary(path))toast("Path absolut library diperlukan")else scanRootLibrary(path)}.show()}
    private fun scanRootLibrary(path:String){setWorking(true);lifecycleScope.launch(Dispatchers.IO){try{val q="'"+path.replace("'","'\\''")+"'";val proc=ProcessBuilder("su","-c","cat $q 2>/dev/null").start();val scan=NativeKeyScanner.scan(proc.inputStream,path.substringAfterLast('/')){true};if(proc.waitFor()!=0)error("Root read gagal");val savedToSql=syncScanCandidatesToSql(scan.candidates,path.substringAfterLast('/'));withContext(Dispatchers.Main){selectedLibraryFile=null;selectedLibraryName=path.substringAfterLast('/');selectedLibraryUri=null;rootLibraryPath=path;selectedLibraryCandidates=scan.candidates;binding.tvResult.text="Root scan selesai; $savedToSql kandidat tersimpan di SQL (Belum terbukti). Buka .pak terenkripsi: dicoba otomatis.";setWorking(false);if(pakFamily==UeKeluargaPak.STANDAR)listEntries()}}catch(t:Throwable){withContext(Dispatchers.Main){binding.tvResult.text="Root scan gagal: ${t.message}";setWorking(false)}}}}
    private val pickObbLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri -> if (uri == null) return@registerForActivityResult; try { contentResolver.takePersistableUriPermission(uri, android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION) } catch (_: SecurityException) {}; openObb(uri) }
    private val pickOutputLauncher = registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri -> if(uri==null){toast("Folder output tidak dipilih");pendingSingleEntry=null;autoExtractRunning=false;return@registerForActivityResult};try{contentResolver.takePersistableUriPermission(uri,android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION or android.content.Intent.FLAG_GRANT_WRITE_URI_PERMISSION)}catch(_:SecurityException){};outputTreeUri=uri;val single=pendingSingleEntry;pendingSingleEntry=null;if(autoExtractRunning){autoExtractRunning=false;autoExtractAllViaRepak(uri)}else if(single!=null)extractSingleToTree(single)else extractAll() }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // UI tampil dulu sebelum guard, supaya layar tidak hitam saat load native.
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)
        // Guard DINONAKTIFKAN TOTAL (v1.3.1, atas instruksi user):
        // pemanggilan NativeLib.engineGuardEnforce() dihapus dari sini.
        binding.tvEngineVersion.text = "Engine native: " + safeEngineVersion();
        if(!NativeLib.isLoaded)appendLog("Native engine gagal dimuat: ${NativeLib.loadError?.message}");binding.rvEntries.layoutManager=LinearLayoutManager(this);binding.rvEntries.adapter=adapter;adapter.onItemClick={showEntryDetail(it)};buildCategoryChips();binding.btnPickPak.setOnClickListener{if(!isWorking)pickPakLauncher.launch(arrayOf("*/*"))};binding.btnMore.setOnClickListener{if(!isWorking)showOverflowMenu()};binding.btnGtaDeMod.setOnClickListener{startActivity(android.content.Intent(this,GtaDeModActivity::class.java))};binding.btnList.setOnClickListener{if(!isWorking)listEntries()};binding.btnExtract.setOnClickListener{if(!isWorking&&allEntries.isNotEmpty())pickOutputLauncher.launch(null)};binding.btnSort.setOnClickListener{if(!isWorking)showSortDialog()};binding.btnSummary.setOnClickListener{if(!isWorking&&allEntries.isNotEmpty())showSummary()};binding.etSearch.addTextChangedListener{text->currentQuery=text?.toString()?.trim().orEmpty();applyFilters()};binding.btnAutoCancel.setOnClickListener{autoExtractCancelled=true;RepakEngine.cancel();binding.tvProgress.text="Membatalkan… (selesai di akhir entri yang sedang berjalan)"};NativeLib.logListener={_,msg->onNativeLog(msg)} }
    /** Menu overflow (v1.4.0): aksi sekunder yang dulu 3 tombol penuh di layar. */
    private fun showOverflowMenu() {
        val menu = PopupMenu(this, binding.btnMore)
        menu.menu.add("Scan Library & Kunci").setOnMenuItemClickListener {
            pickLibraryLauncher.launch(arrayOf("*/*")); true
        }
        menu.menu.add("Root: scan path library").setOnMenuItemClickListener {
            promptRootLibraryPath(); true
        }
        menu.menu.add("Pilih .obb").setOnMenuItemClickListener {
            pickObbLauncher.launch(arrayOf("*/*")); true
        }
        menu.menu.add("Kunci Tersimpan (SQL)").setOnMenuItemClickListener {
            startActivity(android.content.Intent(this, KeyStoreActivity::class.java)); true
        }
        menu.show()
    }

    override fun onDestroy(){NativeLib.logListener=null;super.onDestroy()}
    private fun resetPakState(){allEntries=emptyList();allInfos=emptyList();adapter.submitList(emptyList());pakVersion=0;pakMount="";pakFamily=UeKeluargaPak.TIDAK_DIKENAL;stdResult=null;lastListFromCache=false;listedBySingleEngine=false;extractRootCache=null;extractDoneFor=null;autoExtractPending=false;autoExtractForUri=null;autoExtractRunning=false;currentCategory=GtaDeCategory.SEMUA;currentSort=PubgSortMode.BAWAAN;currentQuery="";binding.etSearch.setText("");binding.tvHeaderInfo.text="";binding.tvResult.text="";binding.tvCount.text="";buildCategoryChips()}
    private fun buildCategoryChips(){val group=binding.chipGroupKategori;group.removeAllViews();for(cat in GtaDeCategory.values()){val chip=Chip(this).apply{text=cat.label;isCheckable=true;isChecked=cat==currentCategory;setOnClickListener{currentCategory=cat;applyFilters()}};group.addView(chip)};updateChipCounts()}
    private fun updateChipCounts(){val counts=allInfos.groupingBy{GtaDeCategoryOf.categoryOf(it.name)}.eachCount();val group=binding.chipGroupKategori;for(i in 0 until group.childCount){val chip=group.getChildAt(i) as? Chip?:continue;val cat=GtaDeCategory.values().getOrNull(i)?:continue;val n=if(cat==GtaDeCategory.SEMUA)allInfos.size else counts[cat]?:0;chip.text=if(allInfos.isEmpty())cat.label else "${cat.label} ($n)"}}
    private fun applyFilters(){if(allInfos.isEmpty()){adapter.submitList(emptyList());binding.tvCount.text="";return};var shown=GtaDeCategoryOf.filter(allInfos,currentQuery,currentCategory);shown=PubgPak.urutkan(shown,currentSort);shown=PubgPak.dahulukanPersis(shown,currentQuery);adapter.submitList(shown.mapNotNull{allEntries.getOrNull(it.idx)});binding.tvCount.text="${shown.size} dari ${allEntries.size} file";binding.btnSort.text="Urutkan: ${currentSort.label}"}
    private fun toInfos(entries:List<PakEntry>):List<PakEntryInfo> = entries.mapIndexed{idx,e->PakEntryInfo(idx,e.name,e.size,e.compressedSize,e.compression,e.flag,e.offset,e.encrypted==1)}
    private fun listEntries(){if(pakUri!=null){setWorking(true);binding.tvProgress.text="Menyalin file ke cache…";lifecycleScope.launch(Dispatchers.IO){try{val cached=ensureCachedPak(pakUri!!);withContext(Dispatchers.Main){binding.tvProgress.text="Membaca indeks…"};openCachedPak(cached)}catch(t:Throwable){withContext(Dispatchers.Main){binding.tvResult.text="Gagal membaca pak: ${t.message}";binding.tvProgress.text="";autoExtractPending=false;setWorking(false)}}};return};val f=cachedPakFile?:return;setWorking(true);lifecycleScope.launch(Dispatchers.IO){openCachedPak(f)}}
    private suspend fun openCachedPak(cached:File){pakFileSize=cached.length();pakMtime=cached.lastModified();
        // SINGLE ENGINE dulu (parser Epic, streaming — tanpa load file ke RAM).
        // Sukses = tampilkan. BUKAN Epic = jalur lama. EPIC TAPI GAGAL =
        // pesannya ditampilkan, TANPA fallback diam-diam ke jalur lama.
        when(val r=listEntriesSingleEngine(cached)){
            is SingleEngine.ListResult.Success->return
            is SingleEngine.ListResult.Failed->{withContext(Dispatchers.Main){binding.tvResult.text="Gagal membaca pak: ${r.message}";setWorking(false)};return}
            is SingleEngine.ListResult.NotEpic->{/* lanjut ke jalur lama di bawah */}
        }
        pakFamily=runCatching{UeDiscovery.sniffBerkas(cached)}.getOrDefault(UeKeluargaPak.TIDAK_DIKENAL);when(pakFamily){UeKeluargaPak.PUBGM->listEntriesPubgm(cached);UeKeluargaPak.STANDAR->listEntriesStd(cached);else->withContext(Dispatchers.Main){binding.tvResult.text="Pak tidak dikenali";setWorking(false)}}}
    // SINGLE ENGINE dulu (parser Epic, streaming — tanpa load file ke
    // RAM). Hasil diklasifikasi (SingleEngine.ListResult): Success /
    // NotEpic / Failed. TIDAK ADA lagi "gagal diam-diam lalu fallback".
    private suspend fun listEntriesSingleEngine(cached:File):SingleEngine.ListResult{val result=SingleEngine.listFileResult(cached);if(result is SingleEngine.ListResult.Success){val entries=result.entries;val pfd=android.os.ParcelFileDescriptor.open(cached,android.os.ParcelFileDescriptor.MODE_READ_ONLY);try{val j=JSONObject(NativeLib.engineValidatePakFd(pfd.fd,cached.length(),cached.name,null));pakVersion=j.optInt("pakVersion",0);pakMount=j.optString("mountPoint","")}finally{pfd.close()};pakFamily=UeKeluargaPak.STANDAR;allEntries=entries;allInfos=toInfos(entries);listedBySingleEngine=true;withContext(Dispatchers.Main){finishList("Berhasil (Single Engine): ${entries.size} entri ditemukan.")}}else{listedBySingleEngine=false};return result}
    private suspend fun listEntriesPubgm(cached:File){if(!NativeLib.isLoaded){withContext(Dispatchers.Main){binding.tvResult.text="Native engine tidak tersedia";setWorking(false)};return};try{val json=JSONObject(NativeLib.listEntries(cached.absolutePath));val entries=if(json.optBoolean("ok"))parseEntries(json)else emptyList();withContext(Dispatchers.Main){if(json.optBoolean("ok")){pakVersion=json.optInt("version");pakMount=json.optString("mountPoint");allEntries=entries;allInfos=toInfos(entries);finishList("Berhasil: ${entries.size} entri ditemukan.")}else{binding.tvResult.text=errorMessage(json.optInt("code"));setWorking(false)}}}catch(t:Throwable){withContext(Dispatchers.Main){binding.tvResult.text="Gagal membaca pak: ${t.message}";setWorking(false)}}}
    // Batas jalur lama (legacy): file di atas 64 MB TIDAK PERNAH di-load
    // ke RAM (readBytes) — heap HP ini 256 MB dan file >120 MB sudah
    // terbukti crash (OOM). Pak GTA DE (.pak Epic) tidak kena batas ini:
    // Single Engine membacanya streaming dari fd.
    private val batasStdBytes=64L*1024*1024
    private suspend fun listEntriesStd(cached:File){if(cached.length()>batasStdBytes){withContext(Dispatchers.Main){binding.tvResult.text="Pak ini ${formatSize(cached.length())} — jalur lama (PUBGM/standar) memuat seluruh file ke RAM dan HP ini hanya punya heap 256 MB, jadi file di atas ${formatSize(batasStdBytes)} ditolak di jalur ini. Pak GTA DE (.pak Epic) tetap bisa dibuka lewat Single Engine yang streaming.";setWorking(false)};return};val bytes=try{cached.readBytes()}catch(t:Throwable){withContext(Dispatchers.Main){binding.tvResult.text="Gagal membaca pak: ${t.message}";setWorking(false)};return};val pakId=pakKeyStoreId();latestProvenKeyHex=null;val saved=prefs.getString(pakId,null)?.let{UeDiscovery.hexKeBytes(it)};val opened=UeDiscovery.bukaPakSimpananDulu(pak=bytes,kunciSimpanan=saved,sumberKandidat=emptyList(),hapusSimpanan={if(!prefs.edit().remove(pakId).commit())error("Penghapusan key gagal")},simpanTerbukti={key,_->if(!prefs.edit().putString(pakId,key.hexUe()).commit())error("Penyimpanan key gagal");runCatching{KeyStoreDb(this@MainActivity).use{db->db.saveKey(pakId,pakDisplayName?:"file.pak",if(pakFamily==UeKeluargaPak.PUBGM)KeyStoreDb.CIPHER_SM4 else KeyStoreDb.CIPHER_AES,key.hexUe())}}},keyTerbukti={key,reason->latestProvenKeyHex=key.hexUe();runOnUiThread{appendLog("Key terbukti $reason; tersimpan lokal")}},temukan={val reopen:(()->java.io.InputStream)?=when{selectedLibraryUri!=null->({contentResolver.openInputStream(selectedLibraryUri!!)?:error("Library tidak bisa dibuka ulang")});rootLibraryPath!=null->({val q="'"+rootLibraryPath!!.replace("'","'\\''")+"'";ProcessBuilder("su","-c","cat $q").start().inputStream});else->null};UeDiscovery.temukanKunci(bytes,emptyList(),selectedLibraryCandidates,streamLibrary=reopen)});val result=opened.hasil;if(result==null){withContext(Dispatchers.Main){setWorking(false);if(runCatching{UeStdPak.bacaFooter(bytes).indeksTerenkripsi}.getOrDefault(false))showKeyDialog(bytes,pakId)else binding.tvResult.text="Gagal membuka: ${opened.pesanKunci}"};return};withContext(Dispatchers.Main){stdResult=result;pakVersion=result.versi;pakMount=result.mountPoint;allEntries=result.entri.map{e->PakEntry(e.nama?:"(tanpa nama #${e.idx})",e.ukuran,e.ukuranTerkompresi,"",e.metodeKompresi,if(e.terenkripsi)1 else 0,e.flagEnkripsi,e.idKunciEnkripsi,e.offset,e.namaMetodeKompresi)};allInfos=toInfos(allEntries);finishList("Berhasil: ${allEntries.size} entri. ${opened.pesanKunci}")}}
    /** Kebijakan v1.5.0 (jalur legacy): kunci manual yang GAGAL
     *  ditawarkan untuk disimpan sebagai "Belum terbukti" — jangan
     *  dibuang diam-diam. */
    private fun askSaveUnprovenManualKey(keyHex: String, pakId: String) {
        AlertDialog.Builder(this)
            .setTitle("Key salah — simpan sebagai belum terbukti?")
            .setMessage("Key ini SHA-1-nya tidak cocok dengan .pak ini. Simpan sebagai \"Belum terbukti\" supaya dicoba otomatis lagi saat membuka .pak lain?")
            .setPositiveButton("Simpan") { _, _ ->
                runCatching {
                    KeyStoreDb(this).use { db ->
                        db.saveKey(pakId, pakDisplayName ?: "file.pak", KeyStoreDb.CIPHER_AES, keyHex, terbukti = false, sumber = KeyStoreDb.SUMBER_MANUAL)
                    }
                }
                binding.tvResult.text = "Key disimpan sebagai Belum terbukti."
            }
            .setNegativeButton("Buang", null)
            .show()
    }

    private fun showKeyDialog(bytes:ByteArray,pakId:String){val input=EditText(this).apply{hint="AES-256 hex/base64";inputType=InputType.TYPE_CLASS_TEXT};AlertDialog.Builder(this).setTitle("Key AES-256").setMessage("Kunci yang benar tersimpan (Terbukti). Kunci yang salah bisa disimpan sebagai Belum terbukti bila kamu mau.").setView(input).setPositiveButton("Buka"){_,_->val key=UeDiscovery.parseKunciManual(input.text.toString())?:run{toast("Format key tidak valid");return@setPositiveButton};setWorking(true);lifecycleScope.launch(Dispatchers.IO){if(!runCatching{UeStdPak.kunciTerbukti(bytes,UeStdPak.bacaFooter(bytes),key)}.getOrDefault(false)){withContext(Dispatchers.Main){setWorking(false);binding.tvResult.text="Key gagal verifikasi (SHA-1 tidak cocok).";askSaveUnprovenManualKey(key.hexUe(),pakId)};return@launch};if(!prefs.edit().putString(pakId,key.hexUe()).commit()){withContext(Dispatchers.Main){setWorking(false);binding.tvResult.text="Key terbukti, tetapi gagal disimpan."};return@launch};runCatching{KeyStoreDb(this@MainActivity).use{db->db.saveKey(pakId,pakDisplayName?:"file.pak",KeyStoreDb.CIPHER_AES,key.hexUe())}};val r=runCatching{UePak.buka(bytes,key)}.getOrNull();withContext(Dispatchers.Main){setWorking(false);if(r==null){binding.tvResult.text="Key terbukti dan tersimpan, tetapi index gagal diparse.";return@withContext};stdResult=r;pakVersion=r.versi;pakMount=r.mountPoint;allEntries=r.entri.map{e->PakEntry(e.nama?:"(tanpa nama)",e.ukuran,e.ukuranTerkompresi,"",e.metodeKompresi,if(e.terenkripsi)1 else 0,e.flagEnkripsi,e.idKunciEnkripsi,e.offset,e.namaMetodeKompresi)};allInfos=toInfos(allEntries);finishList("Key terbukti dan tersimpan di SQL. ${allEntries.size} entri.")}}}.setNegativeButton("Batal",null).show()}

    private fun openObb(uri:Uri){setWorking(true);lifecycleScope.launch(Dispatchers.IO){try{val obb=File(cacheDir,"obb_input.obb");SafHelper.copyUriToFile(this@MainActivity,uri,obb);val paks=RandomAccessFile(obb,"r").use{r->val i=ObbIndex(r);i.error?.let{error(it)};i.listPaks()}.filter{it.name.endsWith(".pak",true)};withContext(Dispatchers.Main){setWorking(false);if(paks.isEmpty()){binding.tvResult.text="Tidak ada .pak";return@withContext};AlertDialog.Builder(this@MainActivity).setTitle("Pilih pak").setItems(paks.map{it.name}.toTypedArray()){_,n->extractPakFromObb(obb,paks[n])}.setNegativeButton("Batal",null).show()}}catch(t:Throwable){withContext(Dispatchers.Main){setWorking(false);binding.tvResult.text="OBB gagal: ${t.message}"}}}}
    private fun extractPakFromObb(obb:File,pak:ObbPakEntry){setWorking(true);lifecycleScope.launch(Dispatchers.IO){try{val dest=File(cacheDir,"pak_input.pak");var ok=false;try{ZipFile(obb).use{z->z.getInputStream(z.getEntry(pak.name)?:error("Entri hilang")).use{input->FileOutputStream(dest).use{input.copyTo(it)}}};ok=true}catch(_:Throwable){};if(!ok){if(pak.method!=0)error("Entry compressed not supported");RandomAccessFile(obb,"r").use{r->r.seek(pak.dataOffset);FileOutputStream(dest).use{out->var left=pak.size;val b=ByteArray(65536);while(left>0){val n=r.read(b,0,minOf(left,b.size.toLong()).toInt());if(n<0)break;out.write(b,0,n);left-=n};if(left!=0L)error("OBB terpotong")}}};withContext(Dispatchers.Main){pakUri=null;pakDisplayName=pak.name.substringAfterLast('/');pakFileSize=dest.length();cachedPakFile=dest;resetPakState();binding.tvPakInfo.text="File: $pakDisplayName (${formatSize(pakFileSize)})";setWorking(false)}}catch(t:Throwable){withContext(Dispatchers.Main){setWorking(false);binding.tvResult.text="Ekstrak OBB gagal: ${t.message}"}}}}
    private fun finishList(pesan:String){applyFilters();updateChipCounts();binding.tvHeaderInfo.text="Versi pak: $pakVersion • ${pakFamily.label}\nMount: $pakMount • Ukuran: ${formatSize(pakFileSize)}";binding.btnExtract.isEnabled=true;binding.tvResult.text=pesan;setWorking(false);maybeAutoExtract()}
    /** v1.5.1: bila daftar isi baru saja muncul karena user memilih
     *  file (bukan dari tombol manual), minta folder tujuan sekali
     *  lalu ekstrak SEMUA entri otomatis. Batal di pemilih folder =
     *  tidak jadi ekstrak; tombol manual (Lihat Isi / Extract Semua)
     *  tetap berfungsi. */
    private fun maybeAutoExtract() {
        if (!autoExtractPending) return
        if (autoExtractForUri != null && autoExtractForUri != pakUri) return
        if (allEntries.isEmpty()) { autoExtractPending = false; return }
        autoExtractPending = false
        autoExtractRunning = true
        binding.tvResult.text = binding.tvResult.text.toString() +
            "\nOtomatis mengekstrak semua isi — pilih folder tujuan."
        pickOutputLauncher.launch(null)
    }
    /** v1.5.1 — Auto-extract layar utama: ekstrak SEMUA entri lewat
     *  engine repak (staging cacheDir -> salin ke folder SAF),
     *  lengkap dengan manifest .repak-manifest.json supaya folder
     *  langsung siap "Repack dari Folder" di layar Mod GTA DE.
     *  Bila repak tidak tersedia, jatuh ke jalur extract lama
     *  (tanpa manifest) — bukan gagal diam-diam. */
    private fun autoExtractAllViaRepak(treeUri: Uri) {
        val pak = cachedPakFile ?: run {
            binding.tvResult.text = "File .pak tidak ada di cache — pilih ulang."
            return
        }
        if (!RepakEngine.isAvailable) {
            binding.tvResult.text = "Engine repak tidak tersedia di perangkat ini — memakai jalur extract lama (tanpa manifest)."
            extractAll()
            return
        }
        autoExtractCancelled = false
        setWorking(true)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        binding.btnAutoCancel.visibility = View.VISIBLE
        binding.tvProgress.text = "Menyiapkan extract otomatis…"
        lifecycleScope.launch(Dispatchers.IO) {
            val staging = File(cacheDir, "auto_extract").apply { deleteRecursively(); mkdirs() }
            try {
                RepakEngine.progressListener = { done, total, name ->
                    if (!autoExtractCancelled) runOnUiThread {
                        binding.tvProgress.text = "Extract $done/$total: ${name.takeLast(60)}"
                    }
                }
                val result = RepakEngine.extractAll(pak.absolutePath, staging.absolutePath, latestProvenKeyHex)
                if (result.cancelled || autoExtractCancelled) {
                    withContext(Dispatchers.Main) { binding.tvResult.text = "Extract otomatis dibatalkan." }
                    return@launch
                }
                if (!result.ok) {
                    withContext(Dispatchers.Main) { binding.tvResult.text = "Extract otomatis gagal: ${result.error}" }
                    return@launch
                }
                val copy = RepakSaf.copyDirToSaf(this@MainActivity, staging, treeUri) { done, total, name ->
                    runOnUiThread {
                        binding.tvProgress.text = "Menyalin ke folder $done/$total: ${name.takeLast(60)}"
                    }
                }
                val folderName = SafHelper.queryNameAndSize(this@MainActivity, treeUri).first
                    ?: treeUri.lastPathSegment ?: "folder"
                withContext(Dispatchers.Main) {
                    val failedText = if (result.failed.isNotEmpty()) {
                        " Gagal diekstrak (${result.failed.size}): " +
                            result.failed.take(3).joinToString(", ") { it.path } +
                            " — lihat manifest .repak-manifest.json di folder."
                    } else ""
                    val copyText = if (copy.failures.isNotEmpty()) {
                        " Penyalinan ke folder gagal ${copy.failures.size} file."
                    } else ""
                    binding.tvResult.text =
                        "Selesai: ${result.written} dari ${result.total} entri ke folder \"$folderName\".$failedText$copyText" +
                            "\nEdit file di folder itu, lalu Repack dari Folder (layar Mod GTA DE > tab Edit .pak)." +
                            if (!result.manifest) "\nPeringatan: manifest tidak tertulis — Repack dari Folder akan memakai default (v11, Zlib)." else ""
                    binding.tvProgress.text = ""
                    appendLog("Auto-extract selesai: ${result.written}/${result.total} ke $folderName")
                }
                if (copy.failures.isEmpty()) staging.deleteRecursively()
            } catch (t: Throwable) {
                withContext(Dispatchers.Main) { binding.tvResult.text = "Extract otomatis gagal: ${t.message}" }
            } finally {
                RepakEngine.progressListener = null
                withContext(Dispatchers.Main) {
                    binding.btnAutoCancel.visibility = View.GONE
                    window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                    setWorking(false)
                }
            }
        }
    }
    private fun parseEntries(json:JSONObject):List<PakEntry>{val a=json.optJSONArray("entries")?:return emptyList();return List(a.length()){i->val o=a.getJSONObject(i);PakEntry(o.optString("name"),o.optLong("size"),o.optLong("compressedSize"),o.optString("hash"),o.optInt("compression"),o.optInt("encrypted"),o.optInt("flag"),o.optInt("keyId"))}}
    private fun extractAll(){val tree=outputTreeUri?:return;if(listedBySingleEngine){extractAllSingleEngine(tree);return};when(pakFamily){UeKeluargaPak.PUBGM->extractAllPubgm(tree);UeKeluargaPak.STANDAR->extractAllStd(tree);else->Unit}}
    private fun extractAllSingleEngine(tree:Uri){val pak=cachedPakFile?:return;setWorking(true);window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);lifecycleScope.launch(Dispatchers.IO){try{val root=File(cacheDir,"extract_single").apply{deleteRecursively();mkdirs()};val pfd=android.os.ParcelFileDescriptor.open(pak,android.os.ParcelFileDescriptor.MODE_READ_ONLY);try{SingleEngine.extractPakFd(pfd.fd,pak.length(),pak.name,root)}finally{pfd.close()};val report=exportTree(root,tree);withContext(Dispatchers.Main){showExportReport(report)}}catch(t:Throwable){withContext(Dispatchers.Main){binding.tvResult.text="Ekspor gagal: ${t.message}"}}finally{withContext(Dispatchers.Main){window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);setWorking(false)}}}}
    private fun extractAllPubgm(tree:Uri){val pak=cachedPakFile?:return;setWorking(true);window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);lifecycleScope.launch(Dispatchers.IO){try{val json=JSONObject(NativeLib.extractAll(pak.absolutePath,File(cacheDir,"extract").absolutePath));if(!json.optBoolean("ok"))error(errorMessage(json.optInt("code")));val root=File(json.optString("extractRoot"));val report=exportTree(root,tree);withContext(Dispatchers.Main){showExportReport(report)}}catch(t:Throwable){withContext(Dispatchers.Main){binding.tvResult.text="Ekspor gagal: ${t.message}"}}finally{withContext(Dispatchers.Main){window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);setWorking(false)}}}}
    private fun extractAllStd(tree:Uri){val r=stdResult?:return;setWorking(true);window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);lifecycleScope.launch(Dispatchers.IO){try{val root=File(cacheDir,"export_decrypted").apply{deleteRecursively();mkdirs()};val report=ExportReport();for(e in r.entri){val name=e.nama?:"entry_${e.idx}";try{val rel=PubgPak.destRelativePath(name)?:error("Path tidak aman");val dest=File(root,rel);dest.parentFile?.mkdirs();val data=r.ekstrak(e);dest.outputStream().use{it.write(data)};report.written++;report.bytes+=data.size}catch(t:Throwable){report.failures+="$name: ${t.message}"}};val copy=exportTree(root,tree);report.failures+=copy.failures;report.written=copy.written;report.bytes=copy.bytes;withContext(Dispatchers.Main){showExportReport(report)}}catch(t:Throwable){withContext(Dispatchers.Main){binding.tvResult.text="Ekspor gagal: ${t.message}"}}finally{withContext(Dispatchers.Main){window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);setWorking(false)}}}}
    private data class ExportReport(var written:Int=0,var bytes:Long=0,var failures:MutableList<String> = mutableListOf())
    private fun exportTree(root:File,tree:Uri):ExportReport{val report=ExportReport();root.walkTopDown().filter{it.isFile}.forEach{f->try{val rel=f.relativeTo(root).path.replace(File.separatorChar,'/');SafHelper.copyFileToTree(this,tree,rel,f);report.written++;report.bytes+=f.length()}catch(t:Throwable){report.failures+="${f.name}: ${t.message}"}};return report}
    private fun showExportReport(r:ExportReport){binding.tvResult.text="Ekspor selesai: ${r.written} file · ${formatSize(r.bytes)} · ${r.failures.size} gagal";r.failures.take(100).forEach{appendLog("Ekspor gagal: $it")};if(r.failures.isNotEmpty())appendLog("Lihat log untuk kegagalan lainnya (${r.failures.size} total)")}
    private fun extractSingleToTree(entry:PakEntry){val tree=outputTreeUri?:return;setWorking(true);lifecycleScope.launch(Dispatchers.IO){try{val rel=PubgPak.destRelativePath(entry.name)?:error("Path tidak aman");val f=if(listedBySingleEngine){val p=cachedPakFile?:error("Pak hilang");val r=File(cacheDir,"extract_single_one").apply{deleteRecursively();mkdirs()};val pfd=android.os.ParcelFileDescriptor.open(p,android.os.ParcelFileDescriptor.MODE_READ_ONLY);try{SingleEngine.extractPakFd(pfd.fd,p.length(),p.name,r)}finally{pfd.close()};File(r,rel)}else if(pakFamily==UeKeluargaPak.STANDAR){val ue=stdResult?.entri?.getOrNull(allEntries.indexOf(entry))?:error("Entry hilang");File(cacheDir,"single_${entry.fileName}").apply{writeBytes(stdResult!!.ekstrak(ue))}}else{val p=cachedPakFile?:error("Pak hilang");val j=JSONObject(NativeLib.extractAll(p.absolutePath,File(cacheDir,"extract").absolutePath));if(!j.optBoolean("ok"))error("Ekstraksi gagal");File(j.optString("extractRoot"),rel)};SafHelper.copyFileToTree(this@MainActivity,tree,rel,f);withContext(Dispatchers.Main){binding.tvResult.text="Entri tersimpan: $rel"}}catch(t:Throwable){withContext(Dispatchers.Main){binding.tvResult.text="Ekspor gagal: ${t.message}"}}finally{withContext(Dispatchers.Main){setWorking(false)}}}}
    private fun requestSingleExtract(e:PakEntry){pendingSingleEntry=e;pickOutputLauncher.launch(null)}
    private fun showEntryDetail(e:PakEntry){val text=TextView(this).apply{text="${e.name}\nUkuran ${formatSize(e.size)}\nKompresi ${e.compressionLabel}\nEncrypted ${e.encrypted!=0}";setTextIsSelectable(true)};AlertDialog.Builder(this).setTitle(e.fileName).setView(text).setPositiveButton("Extract entri"){_,_->requestSingleExtract(e)}.setNegativeButton("Tutup",null).show()}
    private fun showSortDialog(){val m=PubgSortMode.values();AlertDialog.Builder(this).setTitle("Urutkan").setSingleChoiceItems(m.map{it.label}.toTypedArray(),m.indexOf(currentSort)){d,w->currentSort=m[w];applyFilters();d.dismiss()}.setNegativeButton("Batal",null).show()}
    private fun showSummary(){val text="Pak: $pakDisplayName\nVersi: $pakVersion\nMount: $pakMount\nEntri: ${allEntries.size}\nUkuran: ${formatSize(pakFileSize)}";AlertDialog.Builder(this).setTitle("Ringkasan").setMessage(text).setPositiveButton("Tutup",null).show()}
    private fun pakKeyStoreId():String{val uri=pakUri?.toString()?:cachedPakUri?.toString();val id=buildString{append(uri?:pakDisplayName?:"pak");append('|').append(pakDisplayName?:"pak").append('|').append(pakFileSize)};return "pak:"+MessageDigest.getInstance("SHA-256").digest(id.toByteArray()).joinToString(""){"%02x".format(it.toInt()and 255)}}
    private fun onNativeLog(msg:String){runOnUiThread{appendLog(msg)}}
    private fun appendLog(line:String){logLines.add(line);while(logLines.size>engineLogLimit)logLines.removeAt(0);binding.tvLog.text=logLines.joinToString("\n")}
    private fun setWorking(w:Boolean){isWorking=w;if(!w)binding.progressBar.isIndeterminate=false;binding.btnPickPak.isEnabled=!w;binding.btnMore.isEnabled=!w;binding.btnList.isEnabled=!w&&(pakUri!=null||cachedPakFile!=null);binding.btnExtract.isEnabled=!w&&allEntries.isNotEmpty();binding.progressBar.visibility=if(w)View.VISIBLE else View.GONE}
    private fun safeEngineVersion():String=try{NativeLib.engineSingleVersion()}catch(t:Throwable){"tidak bisa dimuat: ${t.message}"}
    private fun toast(s:String){Toast.makeText(this,s,Toast.LENGTH_SHORT).show()}
    private fun formatSize(n:Long):String{if(n<0)return "?";val u=arrayOf("B","KB","MB","GB");var x=n.toDouble();var i=0;while(x>=1024&&i<u.lastIndex){x/=1024;i++};return "%.1f %s".format(x,u[i])}
    private fun errorMessage(code:Int):String="Engine error $code"
    private suspend fun ensureCachedPak(uri:Uri):File{cachedPakFile?.takeIf{it.isFile&&cachedPakUri==uri}?.let{return it};val f=File(cacheDir,"input.pak");val total=pakFileSize;var lastPct=-1;SafHelper.copyUriToFileWithProgress(this,uri,f,total){copied,tot->val pct=if(tot>0)((copied*100/tot).toInt())else -1;if(pct!=lastPct){lastPct=pct;runOnUiThread{if(tot>0)binding.tvProgress.text="Menyalin file ke cache… $pct% (${formatSize(copied)} / ${formatSize(tot)})" else binding.tvProgress.text="Menyalin file ke cache… ${formatSize(copied)}"}}};cachedPakFile=f;cachedPakUri=uri;return f}
}
