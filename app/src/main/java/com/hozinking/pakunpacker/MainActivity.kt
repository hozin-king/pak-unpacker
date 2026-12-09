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
        try { contentResolver.takePersistableUriPermission(uri, android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION) } catch (_: SecurityException) { }
        pakUri = uri
        val (name, size) = SafHelper.queryNameAndSize(this, uri)
        pakDisplayName = name ?: uri.lastPathSegment ?: "file.pak"
        pakFileSize = size; pakMtime = 0; cachedPakFile = null; cachedPakUri = null
        resetPakState()
        binding.tvPakInfo.text = "File: $pakDisplayName (${formatSize(size)})"
        binding.btnList.isEnabled = true; binding.btnExtract.isEnabled = false
        appendLog("Dipilih: $pakDisplayName")
    }

    private val pickLibraryLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@registerForActivityResult
        try { contentResolver.takePersistableUriPermission(uri, android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION) } catch (_: SecurityException) { }
        val (name, size) = SafHelper.queryNameAndSize(this, uri)
        val libraryName = name ?: uri.lastPathSegment ?: "library.so"
        if (!UeDiscovery.ekstensiLibrary(libraryName)) { toast("Pilih library .so, .dll, atau .dylib"); return@registerForActivityResult }
        setWorking(true)
        binding.progressBar.isIndeterminate = size <= 0
        binding.progressBar.max = size.coerceAtMost(Int.MAX_VALUE.toLong()).toInt().coerceAtLeast(1)
        binding.progressBar.progress = 0
        binding.tvProgress.text = "Menyiapkan scan: $libraryName"
        binding.tvResult.text = "Memindai $libraryName… kandidat AES belum valid sampai cocok SHA-1 index pak."
        logLines.clear(); binding.tvLog.text = ""
        appendLog("Scan dimulai: $libraryName · ${if (size >= 0) formatSize(size) else "ukuran tidak diketahui"}")
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val input = contentResolver.openInputStream(uri) ?: error("File tidak bisa dibaca")
                var lastProgress = 0L
                val scan = NativeKeyScanner.scan(input, libraryName, NativeKeyScanner.ProgressListener { p ->
                    if (p.bytesScanned - lastProgress >= 1024 * 1024 || p.candidate != null) {
                        lastProgress = p.bytesScanned
                        runOnUiThread { if (!isFinishing && !isDestroyed) {
                            if (size > 0) binding.progressBar.progress = p.bytesScanned.coerceAtMost(size).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                            binding.tvProgress.text = "Memindai $libraryName · ${formatSize(p.bytesScanned)}${if (size > 0) " / ${formatSize(size)}" else ""} · ${p.candidatesEmitted} kandidat"
                            if (p.candidate == null) appendLog("Progres scan: ${formatSize(p.bytesScanned)} dibaca, ${p.candidatesEmitted} kandidat")
                            p.candidate?.let { appendLog("Kandidat ${it.cipher} (${it.source}) ditemukan; menunggu proof pak") }
                        } }
                    }
                }) { true }
                withContext(Dispatchers.Main) {
                    selectedLibraryFile?.delete(); selectedLibraryFile = null
                    selectedLibraryName = libraryName; selectedLibraryUri = uri; rootLibraryPath = null
                    selectedLibraryCandidates = scan.candidates
                    val sizeLabel = if (size >= 0) formatSize(size) else formatSize(scan.bytesScanned)
                    binding.progressBar.isIndeterminate = false; binding.progressBar.progress = binding.progressBar.max
                    binding.tvProgress.text = "Scan selesai · ${formatSize(scan.bytesScanned)} · ${scan.candidatesEmitted} kandidat ditemukan"
                    binding.tvResult.text = "Scan selesai: $libraryName · $sizeLabel · ${scan.candidatesEmitted} kandidat. Ini baru kandidat; key disimpan hanya setelah SHA-1 index pak cocok."
                    appendLog("Scan selesai · ${formatSize(scan.bytesScanned)} · total=${scan.candidatesEmitted}, retained=${scan.candidates.size}, truncated=${scan.candidatesTruncated}")
                    setWorking(false)
                    if (pakFamily == UeKeluargaPak.STANDAR && (pakUri != null || cachedPakFile != null)) listEntries()
                }
            } catch (t: Throwable) { withContext(Dispatchers.Main) { binding.tvResult.text="Pemindaian gagal: ${t.message ?: t.javaClass.simpleName}";appendLog("Scan gagal: ${t.message ?: t.javaClass.simpleName}");setWorking(false) } }
        }
    }

    private fun promptRootLibraryPath() {
        val input = EditText(this).apply { hint="/data/app/.../lib/arm64/libUE4.so";inputType=InputType.TYPE_CLASS_TEXT;setSingleLine(true) }
        AlertDialog.Builder(this).setTitle("Root scan · Magisk / KernelSU")
            .setMessage("Masukkan path absolut satu file library game. Aplikasi meminta akses su untuk membaca file itu saja; tidak mengubah file atau partisi apa pun.")
            .setView(input).setNegativeButton("Batal",null).setPositiveButton("Scan sekali"){_,_->
                val path=input.text.toString().trim();val lower=path.lowercase()
                if(!path.startsWith("/")||!(lower.endsWith(".so")||lower.endsWith(".dll")||lower.endsWith(".dylib")))toast("Path harus absolut dan menunjuk file .so/.dll/.dylib") else scanRootLibrary(path)
            }.show()
    }

    private fun scanRootLibrary(path: String) {
        setWorking(true);binding.progressBar.isIndeterminate=true;binding.tvProgress.text="Menunggu izin root · $path";binding.tvResult.text="Meminta izin root lalu memindai satu file secara streaming…"
        logLines.clear();binding.tvLog.text="";appendLog("Root scan read-only dimulai: $path")
        lifecycleScope.launch(Dispatchers.IO) { try {
            val quoted="'"+path.replace("'","'\\''")+"'";val process=ProcessBuilder("su","-c","cat $quoted 2>/dev/null").start();var last=0L
            val scan=process.inputStream.use{input->NativeKeyScanner.scan(input,path.substringAfterLast('/'),NativeKeyScanner.ProgressListener{p->if(p.bytesScanned-last>=1024*1024||p.candidate!=null){last=p.bytesScanned;runOnUiThread{if(!isFinishing&&!isDestroyed){binding.tvProgress.text="Root scan · ${formatSize(p.bytesScanned)} · ${p.candidatesEmitted} kandidat";if(p.candidate==null)appendLog("Progres root: ${formatSize(p.bytesScanned)}");p.candidate?.let{appendLog("Kandidat ${it.cipher} ditemukan; menunggu proof")}}}}}){true}}
            val exit=process.waitFor();if(exit!=0)error("Root read gagal (exit $exit). Pastikan su diizinkan dan path benar.")
            withContext(Dispatchers.Main){selectedLibraryFile?.delete();selectedLibraryFile=null;selectedLibraryName=path.substringAfterLast('/');selectedLibraryUri=null;rootLibraryPath=path;selectedLibraryCandidates=scan.candidates;binding.progressBar.isIndeterminate=false;binding.tvProgress.text="Root scan selesai · ${formatSize(scan.bytesScanned)} · ${scan.candidatesEmitted} kandidat";binding.tvResult.text="Root scan selesai · ${formatSize(scan.bytesScanned)}. Hanya key AES yang lolos SHA-1 index pak akan disimpan.";appendLog("Root scan read-only selesai: ${formatSize(scan.bytesScanned)}, kandidat=${scan.candidatesEmitted}, truncated=${scan.candidatesTruncated}");setWorking(false);if(pakFamily==UeKeluargaPak.STANDAR&&(pakUri!=null||cachedPakFile!=null))listEntries()}
        } catch(t:Throwable){withContext(Dispatchers.Main){binding.tvResult.text="Root scan gagal: ${t.message ?: t.javaClass.simpleName}";appendLog("Root scan gagal: ${t.message ?: t.javaClass.simpleName}");setWorking(false)}} }
    }

    private val pickObbLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if(uri==null)return@registerForActivityResult
        try{contentResolver.takePersistableUriPermission(uri,android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION)}catch(_:SecurityException){}
        openObb(uri)
    }

    private val pickOutputLauncher = registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
        if(uri==null){toast("Folder output tidak dipilih");pendingSingleEntry=null;return@registerForActivityResult}
        try{contentResolver.takePersistableUriPermission(uri,android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION or android.content.Intent.FLAG_GRANT_WRITE_URI_PERMISSION)}catch(_:SecurityException){}
        outputTreeUri=uri;val single=pendingSingleEntry;pendingSingleEntry=null
        if(single!=null)extractSingleToTree(single) else extractAll()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState);binding=ActivityMainBinding.inflate(layoutInflater);setContentView(binding.root)
        binding.tvEngineVersion.text=if(NativeLib.isLoaded)"Engine native: siap" else "Engine native PUBGM: tidak tersedia"
        if(!NativeLib.isLoaded)appendLog("Native engine gagal dimuat: ${NativeLib.loadError?.message}")
        binding.rvEntries.layoutManager=LinearLayoutManager(this);binding.rvEntries.adapter=adapter;adapter.onItemClick={entry->showEntryDetail(entry)}
        buildCategoryChips()
        binding.btnPickPak.setOnClickListener{if(!isWorking)pickPakLauncher.launch(arrayOf("*/*"))}
        binding.btnPickLibrary.setOnClickListener{if(!isWorking)pickLibraryLauncher.launch(arrayOf("*/*"))}
        binding.btnRootScan.setOnClickListener{if(!isWorking)promptRootLibraryPath()}
        binding.btnPickObb.setOnClickListener{if(!isWorking)pickObbLauncher.launch(arrayOf("*/*"))}
        binding.btnList.setOnClickListener{if(!isWorking)listEntries()}
        binding.btnExtract.setOnClickListener{if(!isWorking&&allEntries.isNotEmpty())pickOutputLauncher.launch(null)}
        binding.btnSort.setOnClickListener{if(!isWorking)showSortDialog()}
        binding.btnSummary.setOnClickListener{if(!isWorking&&allEntries.isNotEmpty())showSummary()}
        binding.etSearch.addTextChangedListener{text->currentQuery=text?.toString()?.trim().orEmpty();applyFilters()}
        NativeLib.logListener={_,msg->onNativeLog(msg)}
    }

    override fun onDestroy(){NativeLib.logListener=null;super.onDestroy()}

    private fun resetPakState(){allEntries=emptyList();allInfos=emptyList();adapter.submitList(emptyList());pakVersion=0;pakMount="";pakFamily=UeKeluargaPak.TIDAK_DIKENAL;stdResult=null;lastListFromCache=false;extractRootCache=null;extractDoneFor=null;currentCategory=PubgCategory.SEMUA;currentSort=PubgSortMode.BAWAAN;currentQuery="";binding.etSearch.setText("");binding.tvHeaderInfo.text="";binding.tvResult.text="";binding.tvCount.text="";buildCategoryChips()}

    private fun buildCategoryChips(){val group=binding.chipGroupKategori;group.removeAllViews();for(cat in PubgCategory.values()){val chip=Chip(this).apply{text=cat.label;isCheckable=true;isChecked=cat==currentCategory;setOnClickListener{currentCategory=cat;applyFilters()}};group.addView(chip)};updateChipCounts()}
    private fun updateChipCounts(){val counts=allInfos.groupingBy{PubgPak.categoryOf(it.name)}.eachCount();val group=binding.chipGroupKategori;for(i in 0 until group.childCount){val chip=group.getChildAt(i) as? Chip?:continue;val cat=PubgCategory.values().getOrNull(i)?:continue;val n=if(cat==PubgCategory.SEMUA)allInfos.size else counts[cat]?:0;chip.text=if(allInfos.isEmpty())cat.label else "${cat.label} ($n)"}}
    private fun applyFilters(){if(allInfos.isEmpty()){adapter.submitList(emptyList());binding.tvCount.text="";return};var shown=PubgPak.filter(allInfos,currentQuery,currentCategory);shown=PubgPak.urutkan(shown,currentSort);shown=PubgPak.dahulukanPersis(shown,currentQuery);adapter.submitList(shown.mapNotNull{allEntries.getOrNull(it.idx)});binding.tvCount.text="${shown.size} dari ${allEntries.size} file";binding.btnSort.text="Urutkan: ${currentSort.label}"}
    private fun toInfos(entries:List<PakEntry>):List<PakEntryInfo> = entries.mapIndexed{idx,e->PakEntryInfo(idx,e.name,e.size,e.compressedSize,e.compression,e.flag,e.offset,e.encrypted==1)}

    private fun listEntries(){if(pakUri!=null){setWorking(true);binding.tvResult.text="Menyalin file ke cache…";lifecycleScope.launch(Dispatchers.IO){try{openCachedPak(ensureCachedPak(pakUri!!))}catch(t:Throwable){withContext(Dispatchers.Main){binding.tvResult.text="Gagal membaca file: ${t.message}";appendLog("Error: ${t.message}");setWorking(false)}}};return};val f=cachedPakFile?:return;setWorking(true);lifecycleScope.launch(Dispatchers.IO){try{openCachedPak(f)}catch(t:Throwable){withContext(Dispatchers.Main){binding.tvResult.text="Gagal membaca file: ${t.message}";setWorking(false)}}}}

    private suspend fun openCachedPak(cached:File){pakFileSize=cached.length();pakMtime=cached.lastModified();pakFamily=try{UeDiscovery.sniffBerkas(cached)}catch(_:Throwable){UeKeluargaPak.TIDAK_DIKENAL};runOnUiThread{appendLog("Keluarga: ${pakFamily.label}")};when(pakFamily){UeKeluargaPak.PUBGM->listEntriesPubgm(cached);UeKeluargaPak.STANDAR->listEntriesStd(cached);UeKeluargaPak.TIDAK_DIKENAL->withContext(Dispatchers.Main){binding.tvResult.text="File ini bukan .pak Unreal yang dikenal.";setWorking(false)}}}

    private suspend fun listEntriesPubgm(cached:File){if(!NativeLib.isLoaded){withContext(Dispatchers.Main){binding.tvResult.text="Engine native gagal dimuat, tidak bisa membaca .pak PUBGM.";setWorking(false)};return};val dir=File(cacheDir,"index_cache").apply{mkdirs()};val cacheFile=File(dir,PubgPak.cacheFileName(pakDisplayName?:"pak",pakFileSize,pakMtime));val cached=try{if(cacheFile.isFile)PubgPak.parseCache(cacheFile.readText())else null}catch(_:Throwable){null};if(cached!=null&&cached.pakSize==pakFileSize&&cached.pakMtime==pakMtime){val entries=cached.entries.map{i->PakEntry(i.name,i.size,i.compSize,"",i.compMethod,if(i.encrypted)1 else 0,i.encFlag,-1,i.offset)};withContext(Dispatchers.Main){pakVersion=cached.version;pakMount=cached.mount;allInfos=cached.entries;allEntries=entries;lastListFromCache=true;finishList("Indeks dimuat dari cache (${entries.size} entri).")};return};try{val json=JSONObject(NativeLib.listEntries(cached.absolutePath));val entries=if(json.optBoolean("ok"))parseEntries(json)else emptyList();withContext(Dispatchers.Main){if(json.optBoolean("ok")){pakVersion=json.optInt("version");pakMount=json.optString("mountPoint");allEntries=entries;allInfos=toInfos(entries);lastListFromCache=false;try{cacheFile.writeText(PubgPak.serializeCache(pakFileSize,pakMtime,pakVersion,pakMount,allInfos))}catch(t:Throwable){appendLog("Cache index gagal: ${t.message}")};finishList("Berhasil: ${entries.size} entri ditemukan.")}else{binding.tvResult.text=errorMessage(json.optInt("code",-1));setWorking(false)}}}catch(t:Throwable){withContext(Dispatchers.Main){binding.tvResult.text="Gagal membaca file: ${t.message}";setWorking(false)}}}

    private fun finishList(pesan:String){applyFilters();updateChipCounts();binding.tvHeaderInfo.text="Versi pak: $pakVersion • ${pakFamily.label}\nMount: $pakMount • Ukuran file: ${formatSize(pakFileSize)}";binding.btnExtract.isEnabled=true;binding.tvResult.text=pesan;setWorking(false)}
    private fun parseEntries(json:JSONObject):List<PakEntry>{val arr=json.optJSONArray("entries")?:return emptyList();return List(arr.length()){i->val o=arr.getJSONObject(i);PakEntry(o.optString("name"),o.optLong("size"),o.optLong("compressedSize"),o.optString("hash"),o.optInt("compression"),o.optInt("encrypted"),o.optInt("flag"),o.optInt("keyId"))}}

    private val batasStdBytes=256L*1024*1024
    private suspend fun listEntriesStd(cached:File){if(cached.length()>batasStdBytes){withContext(Dispatchers.Main){binding.tvResult.text="Pak standar terlalu besar untuk batas memori ${formatSize(batasStdBytes)}.";setWorking(false)};return};val bytes=try{cached.readBytes()}catch(t:Throwable){withContext(Dispatchers.Main){binding.tvResult.text="Gagal membaca pak: ${t.message}";setWorking(false)};return};val pakId=pakKeyStoreId();latestProvenKeyHex=null;val saved=prefs.getString(pakId,null)?.let{UeDiscovery.hexKeBytes(it)}
        val opened=UeDiscovery.bukaPakSimpananDulu(pak=bytes,kunciSimpanan=saved,sumberKandidat=emptyList(),hapusSimpanan={prefs.edit().remove(pakId).apply()},simpanTerbukti={key,_->prefs.edit().putString(pakId,key.hexUe()).apply()},keyTerbukti={key,reason->latestProvenKeyHex=key.hexUe();runOnUiThread{appendLog("AES-256 TERBUKTI & disimpan privat ($reason): ${key.hexUe()}")}},temukan={
            val reopen:(()->java.io.InputStream)?=when{selectedLibraryUri!=null->({contentResolver.openInputStream(selectedLibraryUri!!)?:error("Library SAF tidak bisa dibuka ulang")});selectedLibraryFile!=null->({selectedLibraryFile!!.inputStream()});rootLibraryPath!=null->({val q="'"+rootLibraryPath!!.replace("'","'\\''")+"'";val proc=ProcessBuilder("su","-c","cat $q 2>/dev/null").start();object:FilterInputStream(proc.inputStream){override fun close(){super.close();val code=proc.waitFor();if(code!=0)error("Root read gagal ($code)")}}});else->null}
            UeDiscovery.temukanKunci(bytes,emptyList(),selectedLibraryCandidates,streamLibrary=reopen,onProof={c,n,ok->runOnUiThread{appendLog("AES proof #$n ${if(ok)"lolos" else "gagal"}: ${c.source}")}},onScanProgress=NativeKeyScanner.ProgressListener{p->if(p.candidate!=null||p.bytesScanned%(8L*1024*1024)<64*1024)runOnUiThread{binding.tvProgress.text="Proof rescan ${formatSize(p.bytesScanned)} · ${p.candidatesEmitted} kandidat"}})
        })
        val result=opened.hasil;if(result==null){val enc=runCatching{UeStdPak.bacaFooter(bytes).indeksTerenkripsi}.getOrDefault(false);withContext(Dispatchers.Main){setWorking(false);if(enc)showKeyDialog(bytes,pakId)else binding.tvResult.text="Gagal membuka pak: ${opened.pesanKunci}"};return}
        withContext(Dispatchers.Main){stdResult=result;pakVersion=result.versi;pakMount=result.mountPoint;allEntries=result.entri.map{e->PakEntry(e.nama?:"(tanpa nama #${e.idx})",e.ukuran,e.ukuranTerkompresi,"",e.metodeKompresi,if(e.terenkripsi)1 else 0,e.flagEnkripsi,e.idKunciEnkripsi,e.offset,e.namaMetodeKompresi)};allInfos=toInfos(allEntries);val proven=result.kunciIndeksHex?.takeIf{opened.dariSimpanan||opened.pesanKunci.contains("TERBUKTI",true)}?:latestProvenKeyHex;finishList("Berhasil: ${allEntries.size} entri. ${opened.pesanKunci}"+(proven?.let{"\nKey AES-256 TERBUKTI: $it (disimpan privat)"}?:""));proven?.let{appendLog("Key terbukti & disimpan privat untuk pak ini: $it")}}
    }

    private fun showKeyDialog(bytes:ByteArray,pakId:String){val input=EditText(this).apply{hint="AES-256 hex/base64";inputType=InputType.TYPE_CLASS_TEXT};AlertDialog.Builder(this).setTitle("Indeks terenkripsi — kunci AES-256").setMessage("Key hanya disimpan setelah lolos SHA-1 index.").setView(input).setPositiveButton("Buka"){_,_->val key=UeDiscovery.parseKunciManual(input.text.toString())?:run{toast("Format key tidak valid");return@setPositiveButton};setWorking(true);lifecycleScope.launch(Dispatchers.IO){val proven=runCatching{UeStdPak.kunciTerbukti(bytes,UeStdPak.bacaFooter(bytes),key)}.getOrDefault(false);if(!proven){withContext(Dispatchers.Main){setWorking(false);binding.tvResult.text="Key gagal SHA-1 proof; tidak disimpan."};return@launch};prefs.edit().putString(pakId,key.hexUe()).apply();val result=runCatching{UePak.buka(bytes,key)}.getOrNull();withContext(Dispatchers.Main){setWorking(false);if(result==null){binding.tvResult.text="Key terbukti tetapi index gagal diurai.";return@withContext};stdResult=result;pakVersion=result.versi;pakMount=result.mountPoint;allEntries=result.entri.map{e->PakEntry(e.nama?:"(tanpa nama)",e.ukuran,e.ukuranTerkompresi,"",e.metodeKompresi,if(e.terenkripsi)1 else 0,e.flagEnkripsi,e.idKunciEnkripsi,e.offset,e.namaMetodeKompresi)};allInfos=toInfos(allEntries);finishList("Berhasil: ${allEntries.size} entri (key manual terbukti).\nKey AES-256: ${key.hexUe()} (disimpan privat)")}}}.setNegativeButton("Batal",null).show()}

    private fun openObb(uri:Uri){setWorking(true);binding.tvResult.text="Membaca .obb…";lifecycleScope.launch(Dispatchers.IO){try{val obb=File(cacheDir,"obb_input.obb");SafHelper.copyUriToFile(this@MainActivity,uri,obb);val paks=RandomAccessFile(obb,"r").use{raf->val idx=ObbIndex(raf);if(idx.error!=null)error(idx.error);idx.listPaks()}.filter{it.name.endsWith(".pak",true)};withContext(Dispatchers.Main){setWorking(false);if(paks.isEmpty()){binding.tvResult.text="Tidak ada .pak di dalam .obb ini.";return@withContext};val names=paks.map{"${it.name.substringAfterLast('/')} (${formatSize(it.size)})"}.toTypedArray();AlertDialog.Builder(this@MainActivity).setTitle("Pilih .pak di dalam .obb").setItems(names){_,which->extractPakFromObb(obb,paks[which])}.setNegativeButton("Batal",null).show()}}catch(t:Throwable){withContext(Dispatchers.Main){setWorking(false);binding.tvResult.text="Gagal membaca .obb: ${t.message}"}}}}
    private fun extractPakFromObb(obb:File,pak:ObbPakEntry){setWorking(true);lifecycleScope.launch(Dispatchers.IO){try{val dest=File(cacheDir,"pak_input.pak");var ok=false;try{ZipFile(obb).use{zf->zf.getInputStream(zf.getEntry(pak.name)?:error("Entri hilang")).use{input->FileOutputStream(dest).use{input.copyTo(it)}}};ok=true}catch(_:Throwable){};if(!ok){if(pak.method!=0)error("Pak OBB terkompresi dan ZIP read gagal");RandomAccessFile(obb,"r").use{raf->raf.seek(pak.dataOffset);FileOutputStream(dest).use{out->var left=pak.size;val buf=ByteArray(65536);while(left>0){val n=raf.read(buf,0,minOf(left,buf.size.toLong()).toInt());if(n<0)break;out.write(buf,0,n);left-=n};if(left!=0L)error("OBB terpotong")}}};withContext(Dispatchers.Main){pakUri=null;pakDisplayName=pak.name.substringAfterLast('/');pakFileSize=dest.length();pakMtime=obb.lastModified();cachedPakFile=dest;cachedPakUri=null;resetPakState();binding.tvPakInfo.text="File: $pakDisplayName (${formatSize(pakFileSize)})";binding.btnList.isEnabled=true;setWorking(false)}}catch(t:Throwable){withContext(Dispatchers.Main){setWorking(false);binding.tvResult.text="Gagal mengeluarkan pak dari OBB: ${t.message}"}}}}

    private fun extractAll(){val tree=outputTreeUri?:return;when(pakFamily){UeKeluargaPak.PUBGM->extractAllPubgm(tree);UeKeluargaPak.STANDAR->extractAllStd(tree);UeKeluargaPak.TIDAK_DIKENAL->return}}
    private fun extractAllPubgm(treeUri:Uri){val pak=cachedPakFile?:return;if(!NativeLib.isLoaded){binding.tvResult.text="Engine native gagal dimuat";return};setWorking(true);window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);binding.progressBar.max=allEntries.size.coerceAtLeast(1);binding.progressBar.progress=0;lifecycleScope.launch(Dispatchers.IO){try{val root=extractToCachePubgm(pak)?:return@launch;val failures=copyExtractedToTree(root,treeUri);withContext(Dispatchers.Main){binding.tvResult.text="Extract selesai; gagal salin ${failures.size}"}}catch(t:Throwable){withContext(Dispatchers.Main){binding.tvResult.text="Extract gagal: ${t.message}"}}finally{withContext(Dispatchers.Main){window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);setWorking(false)}}}}
    private suspend fun extractToCachePubgm(pak:File):File?{val key=pak.absolutePath+"|"+pak.length()+"|"+pak.lastModified();if(extractRootCache?.isDirectory==true&&extractDoneFor==key)return extractRootCache;val out=File(cacheDir,"extract").apply{deleteRecursively();mkdirs()};val json=JSONObject(NativeLib.extractAll(pak.absolutePath,out.absolutePath));if(!json.optBoolean("ok")){binding.tvResult.text=errorMessage(json.optInt("code"));return null};val root=File(json.optString("extractRoot"));extractRootCache=root;extractDoneFor=key;return root}
    private suspend fun copyExtractedToTree(root:File,tree:Uri):List<String>{val failed=ArrayList<String>();root.walkTopDown().filter{it.isFile}.forEach{f->try{SafHelper.copyFileToTree(this@MainActivity,tree,f.relativeTo(root).path.replace(File.separatorChar,'/'),f)}catch(t:Throwable){failed.add("${f.name}: ${t.message}")}};return failed}
    private fun extractAllStd(treeUri:Uri){val result=stdResult?:return;setWorking(true);window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);lifecycleScope.launch(Dispatchers.IO){try{val out=File(cacheDir,"extract").apply{deleteRecursively();mkdirs()};var ok=0;val fail=ArrayList<String>();result.entri.forEach{ue->val entry=allEntries.getOrNull(ue.idx);try{if(entry==null)error("Entry hilang");val rel=PubgPak.destRelativePath(entry.name)?:error("Path tidak aman");val dest=File(out,rel);dest.parentFile?.mkdirs();dest.writeBytes(result.ekstrak(ue));ok++}catch(t:Throwable){fail.add("${entry?.name?:ue.idx}: ${t.message}")}};val copy=copyExtractedToTree(out,treeUri);withContext(Dispatchers.Main){binding.tvResult.text="Extract selesai: $ok OK, ${fail.size+copy.size} gagal"}}catch(t:Throwable){withContext(Dispatchers.Main){binding.tvResult.text="Extract gagal: ${t.message}"}}finally{withContext(Dispatchers.Main){window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);setWorking(false)}}}}
    private fun extractSingleToTree(entry:PakEntry){val tree=outputTreeUri?:return;setWorking(true);lifecycleScope.launch(Dispatchers.IO){try{val rel=PubgPak.destRelativePath(entry.name)?:error("Path tidak aman");val file=if(pakFamily==UeKeluargaPak.STANDAR){val ue=stdResult?.entri?.getOrNull(allEntries.indexOf(entry))?:error("Entry hilang");File(cacheDir,"single_${entry.fileName}").apply{writeBytes(stdResult!!.ekstrak(ue))}}else{val root=extractToCachePubgm(cachedPakFile?:error("Pak hilang"))?:error("Extract failed");File(root,rel)};SafHelper.copyFileToTree(this@MainActivity,tree,rel,file);withContext(Dispatchers.Main){binding.tvResult.text="Entri tersimpan: $rel"}}catch(t:Throwable){withContext(Dispatchers.Main){binding.tvResult.text="Extract gagal: ${t.message}"}}finally{withContext(Dispatchers.Main){setWorking(false)}}}}
    private fun requestSingleExtract(entry:PakEntry){pendingSingleEntry=entry;pickOutputLauncher.launch(null)}

    private fun showEntryDetail(entry:PakEntry){val detail="Nama: ${entry.name}\nUkuran: ${formatSize(entry.size)}\nKompresi: ${entry.compressionLabel}\nTerenkripsi: ${entry.encrypted!=0}";val scroll=ScrollView(this);val text=TextView(this).apply{text=detail};scroll.addView(text);val dialog=AlertDialog.Builder(this).setTitle(entry.fileName).setView(scroll).setPositiveButton("Extract entri ini"){_,_->requestSingleExtract(entry)}.setNegativeButton("Tutup",null).create();dialog.show();lifecycleScope.launch(Dispatchers.IO){val preview=loadPreview(entry,allInfos.getOrNull(allEntries.indexOf(entry)));withContext(Dispatchers.Main){if(preview is Preview.Text)text.text=detail+"\n"+preview.text else if(preview is Preview.Image){text.text=detail;val image=ImageView(this@MainActivity);image.setImageBitmap(BitmapFactory.decodeByteArray(preview.bytes,0,preview.bytes.size));scroll.addView(image)}}}}
    private sealed class Preview{data class Text(val text:String):Preview();data class Image(val bytes:ByteArray,val note:String?):Preview();object NeedExtract:Preview()}
    private suspend fun loadPreview(entry:PakEntry,info:PakEntryInfo?):Preview{val bytes=if(pakFamily==UeKeluargaPak.STANDAR){val ue=stdResult?.entri?.getOrNull(allEntries.indexOf(entry))?:return Preview.Text("Indeks belum ada");runCatching{stdResult!!.ekstrak(ue)}.getOrElse{return Preview.Text("Preview gagal: ${it.message}")}}else{val rel=PubgPak.destRelativePath(entry.name)?:return Preview.Text("Path invalid");val f=extractRootCache?.let{File(it,rel)}?:return Preview.NeedExtract;if(!f.isFile)return Preview.NeedExtract;f.readBytes()};val head=bytes.copyOf(minOf(bytes.size,8192));val note=PubgPak.catatanPratinjau(entry.name,head);if(PubgPak.layakThumbnail(info?:return Preview.Text("No entry info")))return Preview.Image(bytes,note);return Preview.Text(note?:String(bytes,Charsets.UTF_8).take(8192))}
    private fun extractThenPreview(entry:PakEntry){setWorking(true);lifecycleScope.launch(Dispatchers.IO){try{extractToCachePubgm(cachedPakFile?:return@launch);withContext(Dispatchers.Main){setWorking(false);showEntryDetail(entry)}}catch(t:Throwable){withContext(Dispatchers.Main){setWorking(false);binding.tvResult.text="Preview extract gagal: ${t.message}"}}}}
    private fun hexDump(bytes:ByteArray):String=bytes.joinToString(" "){"%02x".format(it)}

    private fun showSortDialog(){val modes=PubgSortMode.values();AlertDialog.Builder(this).setTitle("Urutkan entri").setSingleChoiceItems(modes.map{it.label}.toTypedArray(),modes.indexOf(currentSort)){dialog,which->currentSort=modes[which];applyFilters();dialog.dismiss()}.setNegativeButton("Batal",null).show()}
    private fun showSummary(){val counts=allInfos.groupingBy{PubgPak.categoryOf(it.name)}.eachCount();val text="Pak: ${pakDisplayName?:"—"}\nKeluarga: ${pakFamily.label}\nVersi: $pakVersion\nEntri: ${allEntries.size}\nTerenkripsi: ${allInfos.count{it.encrypted}}";AlertDialog.Builder(this).setTitle("Ringkasan .pak").setMessage(text).setPositiveButton("Tutup",null).show()}

    private fun pakKeyStoreId():String{val identity=buildString{append(pakUri?.toString()?:cachedPakUri?.toString()?:pakDisplayName?:"pak");append('|').append(pakDisplayName?:"pak").append('|').append(pakFileSize)};val digest=MessageDigest.getInstance("SHA-256").digest(identity.toByteArray(Charsets.UTF_8));return "pak:"+digest.joinToString(""){"%02x".format(it.toInt()and 255)}}
    private fun onNativeLog(msg:String){val m=Regex("^\\\\[(\\\\d+)\\\\]\\\\(\\\\d+\\\\) FileName: (.+)$").find(msg.trim());runOnUiThread{if(m!=null){val done=m.groupValues[1].toIntOrNull()?:0;binding.progressBar.progress=done+1;binding.tvProgress.text="Extract: ${done+1}/${allEntries.size} — ${m.groupValues[2].substringAfterLast('/')}"};appendLog(msg.trim())}}
    private fun appendLog(line:String){if(line.isEmpty())return;logLines.add(line.take(500));if(logLines.size>engineLogLimit)logLines.removeAt(0);binding.tvLog.text=logLines.joinToString("\n");binding.scrollLog.post{binding.scrollLog.fullScroll(View.FOCUS_DOWN)}}
    private fun setWorking(working:Boolean){isWorking=working;if(!working)binding.progressBar.isIndeterminate=false;binding.btnPickPak.isEnabled=!working;binding.btnPickLibrary.isEnabled=!working;binding.btnRootScan.isEnabled=!working;binding.btnPickObb.isEnabled=!working;binding.btnList.isEnabled=!working&&(pakUri!=null||cachedPakFile!=null);binding.btnExtract.isEnabled=!working&&allEntries.isNotEmpty();binding.btnSort.isEnabled=!working&&allEntries.isNotEmpty();binding.btnSummary.isEnabled=!working&&allEntries.isNotEmpty();binding.progressBar.visibility=if(working)View.VISIBLE else View.GONE}
    private fun toast(msg:String)=Toast.makeText(this,msg,Toast.LENGTH_SHORT).show()
    private fun formatSize(bytes:Long):String=when{bytes<1024->"$bytes B";bytes<1024*1024->"%.1f KB".format(bytes/1024.0);bytes<1024L*1024*1024->"%.1f MB".format(bytes/(1024.0*1024.0));else->"%.2f GB".format(bytes/(1024.0*1024.0*1024.0))}
    private fun errorMessage(code:Int):String=when(code){-3->"Gagal membaca pak (-3)";-4->"Indeks pak rusak (-4)";else->"Operasi gagal ($code)"}

    private fun ensureCachedPak(uri:Uri):File{val dest=File(cacheDir,"pak_input.pak");if(cachedPakUri==uri&&cachedPakFile?.exists()==true)return dest;SafHelper.copyUriToFile(this,uri,dest);cachedPakFile=dest;cachedPakUri=uri;return dest}
}
