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
    private var allInfos: List<PakEntryInfo> = emptyList()
    private var pakVersion: Int = 0
    private var pakMount: String = ""
    private var pakFamily: UeKeluargaPak = UeKeluargaPak.TIDAK_DIKENAL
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

    private val pickPakLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@registerForActivityResult
        try { contentResolver.takePersistableUriPermission(uri, android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION) } catch (_: SecurityException) { }
        pakUri=uri; val (name,size)=SafHelper.queryNameAndSize(this,uri); pakDisplayName=name?:uri.lastPathSegment?:"file.pak";pakFileSize=size;pakMtime=0;cachedPakFile=null;cachedPakUri=null
        resetPakState();binding.tvPakInfo.text="File: $pakDisplayName (${formatSize(size)})";binding.btnList.isEnabled=true;binding.btnExtract.isEnabled=false;appendLog("Dipilih: $pakDisplayName")
    }

    private val pickLibraryLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if(uri==null)return@registerForActivityResult
        val(name,size)=SafHelper.queryNameAndSize(this,uri);val libraryName=name?:uri.lastPathSegment?:"library.so"
        if(!UeDiscovery.ekstensiLibrary(libraryName)){toast("Choose a .so, .dll, or .dylib native library");return@registerForActivityResult}
        if(size>NativeKeyScanner.MAX_LIBRARY_BYTES){toast("Library exceeds the 64 MiB scan limit");return@registerForActivityResult}
        setWorking(true);lifecycleScope.launch(Dispatchers.IO){val dest=File(cacheDir,"selected_key_library.bin");try{
            SafHelper.copyUriToFileBounded(this@MainActivity,uri,dest,NativeKeyScanner.MAX_LIBRARY_BYTES);val scan=NativeKeyScanner.scan(dest)
            withContext(Dispatchers.Main){selectedLibraryFile=dest;selectedLibraryName=libraryName;val aes=scan.candidates.count{it.cipher==NativeKeyScanner.Cipher.AES_256};val sm4=scan.candidates.count{it.cipher==NativeKeyScanner.Cipher.SM4}
                binding.tvResult.text="$libraryName: $aes AES-256 and $sm4 SM4 candidates found${if(scan.truncated)" (capped)" else ""}. AES candidates are used only after pak SHA-1 verification; SM4 candidates are informational only."
                appendLog("Library scan: $libraryName — AES=$aes, SM4=$sm4");setWorking(false);if(pakFamily==UeKeluargaPak.STANDAR&&(pakUri!=null||cachedPakFile!=null))listEntries()}
        }catch(t:Throwable){dest.delete();withContext(Dispatchers.Main){binding.tvResult.text="Library scan failed: ${t.message}";setWorking(false)}}}
    }

    private val pickObbLauncher=registerForActivityResult(ActivityResultContracts.OpenDocument()){uri->if(uri==null)return@registerForActivityResult;try{contentResolver.takePersistableUriPermission(uri,android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION)}catch(_:SecurityException){};openObb(uri)}
    private val pickOutputLauncher=registerForActivityResult(ActivityResultContracts.OpenDocumentTree()){uri->if(uri==null){toast("Folder output tidak dipilih");pendingSingleEntry=null;return@registerForActivityResult};try{contentResolver.takePersistableUriPermission(uri,android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION or android.content.Intent.FLAG_GRANT_WRITE_URI_PERMISSION)}catch(_:SecurityException){};outputTreeUri=uri;val single=pendingSingleEntry;pendingSingleEntry=null;if(single!=null)extractSingleToTree(single)else extractAll()}

    override fun onCreate(savedInstanceState:Bundle?){super.onCreate(savedInstanceState);binding=ActivityMainBinding.inflate(layoutInflater);setContentView(binding.root);binding.tvEngineVersion.text="Engine: ${safeEngineVersion()}";NativeLib.loadError?.let{Toast.makeText(this,"Engine native gagal dimuat: ${it.message}",Toast.LENGTH_LONG).show()};binding.rvEntries.layoutManager=LinearLayoutManager(this);binding.rvEntries.adapter=adapter;adapter.onItemClick={showEntryDetail(it)};buildCategoryChips()
        binding.btnPickPak.setOnClickListener{if(!isWorking)pickPakLauncher.launch(arrayOf("*/*"))};binding.btnPickLibrary.setOnClickListener{if(!isWorking)pickLibraryLauncher.launch(arrayOf("*/*"))};binding.btnPickObb.setOnClickListener{if(!isWorking)pickObbLauncher.launch(arrayOf("*/*"))};binding.btnList.setOnClickListener{if(!isWorking)listEntries()};binding.btnExtract.setOnClickListener{if(!isWorking&&allEntries.isNotEmpty())pickOutputLauncher.launch(null)};binding.btnSort.setOnClickListener{if(!isWorking)showSortDialog()};binding.btnSummary.setOnClickListener{if(!isWorking&&allEntries.isNotEmpty())showSummary()};binding.etSearch.addTextChangedListener{currentQuery=it?.toString()?.trim().orEmpty();applyFilters()};NativeLib.logListener={_,msg->onNativeLog(msg)}
    }
    override fun onDestroy(){NativeLib.logListener=null;super.onDestroy()}

    private fun resetPakState(){allEntries=emptyList();allInfos=emptyList();adapter.submitList(emptyList());pakVersion=0;pakMount="";pakFamily=UeKeluargaPak.TIDAK_DIKENAL;stdResult=null;lastListFromCache=false;extractRootCache=null;extractDoneFor=null;currentCategory=PubgCategory.SEMUA;currentSort=PubgSortMode.BAWAAN;currentQuery="";binding.etSearch.setText("");binding.tvHeaderInfo.text="";binding.tvResult.text="";binding.tvCount.text="";buildCategoryChips()}
    private fun buildCategoryChips(){val group=binding.chipGroupKategori;group.removeAllViews();for(cat in PubgCategory.values())group.addView(Chip(this).apply{text=cat.label;isCheckable=true;isChecked=cat==currentCategory;setOnClickListener{currentCategory=cat;applyFilters()}});updateChipCounts()}
    private fun updateChipCounts(){val counts=allInfos.groupingBy{PubgPak.categoryOf(it.name)}.eachCount();for(i in 0 until binding.chipGroupKategori.childCount){val chip=binding.chipGroupKategori.getChildAt(i) as? Chip?:continue;val cat=PubgCategory.values().getOrNull(i)?:continue;val n=if(cat==PubgCategory.SEMUA)allInfos.size else counts[cat]?:0;chip.text=if(allInfos.isEmpty())cat.label else "${cat.label} ($n)"}}
    private fun applyFilters(){if(allInfos.isEmpty()){adapter.submitList(emptyList());binding.tvCount.text="";return};var shown=PubgPak.filter(allInfos,currentQuery,currentCategory);shown=PubgPak.urutkan(shown,currentSort);shown=PubgPak.dahulukanPersis(shown,currentQuery);adapter.submitList(shown.mapNotNull{allEntries.getOrNull(it.idx)});binding.tvCount.text="${shown.size} dari ${allEntries.size} file";binding.btnSort.text="Urutkan: ${currentSort.label}"}
    private fun toInfos(entries:List<PakEntry>)=entries.mapIndexed{idx,e->PakEntryInfo(idx,e.name,e.size,e.compressedSize,e.compression,e.flag,e.offset,e.encrypted==1)}

    private fun listEntries(){if(pakUri!=null){setWorking(true);lifecycleScope.launch(Dispatchers.IO){try{openCachedPak(ensureCachedPak(pakUri!!))}catch(t:Throwable){withContext(Dispatchers.Main){binding.tvResult.text="Gagal membaca: ${t.message}";setWorking(false)}}};return};val file=cachedPakFile?:return;setWorking(true);lifecycleScope.launch(Dispatchers.IO){try{openCachedPak(file)}catch(t:Throwable){withContext(Dispatchers.Main){binding.tvResult.text="Gagal membaca: ${t.message}";setWorking(false)}}}}
    private suspend fun openCachedPak(file:File){pakFileSize=file.length();pakMtime=file.lastModified();pakFamily=UeDiscovery.sniffBerkas(file);when(pakFamily){UeKeluargaPak.PUBGM->listEntriesPubgm(file);UeKeluargaPak.STANDAR->listEntriesStd(file);else->withContext(Dispatchers.Main){binding.tvResult.text="Berkas bukan pak Unreal yang dikenal";setWorking(false)}}}
    private suspend fun listEntriesPubgm(file:File){if(!NativeLib.isLoaded){withContext(Dispatchers.Main){binding.tvResult.text="Native engine unavailable";setWorking(false)};return};val json=JSONObject(NativeLib.listEntries(file.absolutePath));if(!json.optBoolean("ok")){withContext(Dispatchers.Main){binding.tvResult.text=errorMessage(json.optInt("code"));setWorking(false)};return};val entries=parseEntries(json);withContext(Dispatchers.Main){pakVersion=json.optInt("version");pakMount=json.optString("mountPoint");allEntries=entries;allInfos=toInfos(entries);finishList("Berhasil: ${entries.size} entri")}}
    private fun parseEntries(json:JSONObject):List<PakEntry>{val arr=json.optJSONArray("entries")?:return emptyList();return (0 until arr.length()).map{val o=arr.getJSONObject(it);PakEntry(o.optString("name"),o.optLong("size"),o.optLong("compressedSize"),o.optString("hash"),o.optInt("compression"),o.optInt("encrypted"),o.optInt("flag"),o.optInt("keyId"))}}

    private suspend fun listEntriesStd(file:File){if(file.length()>256L*1024*1024){withContext(Dispatchers.Main){binding.tvResult.text="Pak terlalu besar";setWorking(false)};return};val bytes=file.readBytes();val id="${pakDisplayName?:"pak"}|$pakFileSize|$pakMtime";val saved=prefs.getString(id,null)?.let{UeDiscovery.hexKeBytes(it)};val result=UeDiscovery.bukaPakSimpananDulu(bytes,saved,listOfNotNull(selectedLibraryFile),{prefs.edit().remove(id).apply()},{key,_->prefs.edit().putString(id,key.hexUe()).apply()});val opened=result.hasil;if(opened==null){withContext(Dispatchers.Main){setWorking(false);showKeyDialog(bytes,id)};return};withContext(Dispatchers.Main){stdResult=opened;pakVersion=opened.versi;pakMount=opened.mountPoint;val entries=opened.entri.map{e->PakEntry(e.nama?:"(entry #${e.idx})",e.ukuran,e.ukuranTerkompresi,"",e.metodeKompresi,if(e.terenkripsi)1 else 0,e.flagEnkripsi,e.idKunciEnkripsi,e.offset,e.namaMetodeKompresi)};allEntries=entries;allInfos=toInfos(entries);finishList("Berhasil: ${entries.size}. ${result.pesanKunci}")}}
    private fun showKeyDialog(bytes:ByteArray,id:String){val input=EditText(this);AlertDialog.Builder(this).setTitle("AES-256 key").setView(input).setPositiveButton("Open"){_,_->val key=UeDiscovery.parseKunciManual(input.text.toString())?:return@setPositiveButton;lifecycleScope.launch(Dispatchers.IO){val valid=try{UeStdPak.kunciTerbukti(bytes,UeStdPak.bacaFooter(bytes),key)}catch(_:Throwable){false};if(!valid){withContext(Dispatchers.Main){binding.tvResult.text="Key SHA-1 mismatch"};return@launch};prefs.edit().putString(id,key.hexUe()).apply();val r=UePak.buka(bytes,key);withContext(Dispatchers.Main){stdResult=r;allEntries=r.entri.map{e->PakEntry(e.nama?:"",e.ukuran,e.ukuranTerkompresi,"",e.metodeKompresi,if(e.terenkripsi)1 else 0,e.flagEnkripsi,e.idKunciEnkripsi,e.offset,e.namaMetodeKompresi)};allInfos=toInfos(allEntries);finishList("Kunci terbukti")}}}.show()}
    private fun finishList(msg:String){applyFilters();updateChipCounts();binding.tvHeaderInfo.text="${pakFamily.label} • ${formatSize(pakFileSize)}";binding.tvResult.text=msg;setWorking(false)}

    private fun openObb(uri:Uri){setWorking(true);lifecycleScope.launch(Dispatchers.IO){try{val obb=File(cacheDir,"input.obb");SafHelper.copyUriToFile(this@MainActivity,uri,obb);val paks=RandomAccessFile(obb,"r").use{r->val idx=ObbIndex(r);if(idx.error!=null)error(idx.error!!);idx.listPaks()};withContext(Dispatchers.Main){AlertDialog.Builder(this@MainActivity).setItems(paks.map{it.name}.toTypedArray()){_,i->val selected=paks[i];val out=File(cacheDir,"obbpak.pak");RandomAccessFile(obb,"r").use{r->r.seek(selected.offset);FileOutputStream(out).use{r.copyTo(it,selected.size)}};cachedPakFile=out;pakUri=null;pakDisplayName=selected.name;resetPakState();setWorking(false);listEntries()}.show()}}catch(t:Throwable){withContext(Dispatchers.Main){binding.tvResult.text="OBB gagal: ${t.message}";setWorking(false)}}}}

    private fun ensureCachedPak(uri:Uri):File{val dst=File(cacheDir,"pak_input.pak");if(cachedPakUri==uri&&dst.isFile)return dst;SafHelper.copyUriToFile(this,uri,dst);cachedPakFile=dst;cachedPakUri=uri;return dst}
    private fun extractAll(){val uri=outputTreeUri?:return;if(pakFamily==UeKeluargaPak.STANDAR)extractAllStd(uri)else extractAllPubgm(uri)}
    private fun extractAllPubgm(uri:Uri){val pak=cachedPakFile?:return;setWorking(true);lifecycleScope.launch(Dispatchers.IO){try{val out=File(cacheDir,"native_out").apply{deleteRecursively();mkdirs()};val json=JSONObject(NativeLib.extractAll(pak.absolutePath,out.absolutePath));if(!json.optBoolean("ok"))error(json.optString("detail"));val tree=DocumentFile.fromTreeUri(this@MainActivity,uri)?:error("Invalid folder");val dir=SafHelper.ensureSubdirectory(tree,pakDisplayName?:"pak");out.walkTopDown().filter{it.isFile}.forEach{SafHelper.copyFileToDocument(this@MainActivity,it,dir,it.name)};withContext(Dispatchers.Main){binding.tvResult.text="Extract selesai";setWorking(false)}}catch(t:Throwable){withContext(Dispatchers.Main){binding.tvResult.text="Extract gagal: ${t.message}";setWorking(false)}}}}
    private fun extractAllStd(uri:Uri){val r=stdResult?:return;setWorking(true);lifecycleScope.launch(Dispatchers.IO){try{val out=File(cacheDir,"std_out").apply{deleteRecursively();mkdirs()};for(e in r.entri){val name=e.nama?:continue;val rel=PubgPak.destRelativePath(name)?:continue;val file=File(out,rel);file.parentFile?.mkdirs();file.writeBytes(r.ekstrak(e))};val tree=DocumentFile.fromTreeUri(this@MainActivity,uri)?:error("Invalid folder");val dir=SafHelper.ensureSubdirectory(tree,pakDisplayName?:"pak");out.walkTopDown().filter{it.isFile}.forEach{SafHelper.copyFileToDocument(this@MainActivity,it,dir,it.name)};withContext(Dispatchers.Main){binding.tvResult.text="Extract selesai";setWorking(false)}}catch(t:Throwable){withContext(Dispatchers.Main){binding.tvResult.text="Extract gagal: ${t.message}";setWorking(false)}}}}
    private fun extractSingleToTree(entry:PakEntry){pendingSingleEntry=entry;outputTreeUri?.let{extractAllStd(it)}}
    private fun showEntryDetail(entry:PakEntry){AlertDialog.Builder(this).setTitle(entry.name).setMessage("${formatSize(entry.size)}").setPositiveButton("OK",null).show()}
    private fun showSortDialog(){val m=PubgSortMode.values();AlertDialog.Builder(this).setItems(m.map{it.label}.toTypedArray()){_,i->currentSort=m[i];applyFilters()}.show()}
    private fun showSummary(){AlertDialog.Builder(this).setMessage("${allEntries.size} entries • ${formatSize(pakFileSize)}").setPositiveButton("OK",null).show()}
    private fun onNativeLog(msg:String){runOnUiThread{appendLog(msg)}}
    private fun appendLog(msg:String){logLines.add(msg);binding.tvLog.text=logLines.takeLast(200).joinToString("\n")}
    private fun setWorking(value:Boolean){isWorking=value;binding.btnPickPak.isEnabled=!value;binding.btnPickLibrary.isEnabled=!value;binding.btnPickObb.isEnabled=!value;binding.btnList.isEnabled=!value&&(pakUri!=null||cachedPakFile!=null);binding.btnExtract.isEnabled=!value&&allEntries.isNotEmpty();binding.btnSort.isEnabled=!value&&allEntries.isNotEmpty();binding.btnSummary.isEnabled=!value&&allEntries.isNotEmpty();binding.progressBar.visibility=if(value)View.VISIBLE else View.GONE}
    private fun safeEngineVersion()=try{NativeLib.engineVersion()}catch(t:Throwable){"${t.message}"}
    private fun errorMessage(code:Int)="Error $code"
    private fun formatSize(n:Long)=when{n>=1048576->"%.1f MB".format(n/1048576.0);n>=1024->"%.1f KB".format(n/1024.0);else->"$n B"}
}
