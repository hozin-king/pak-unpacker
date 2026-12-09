package com.hozinking.pakunpacker

import java.io.File
import java.io.InputStream
import java.io.RandomAccessFile
import java.util.Base64

/**
 * push132 — AUTO-DISCOVERY Unreal (murni): aplikasi mencari
 * dan MEMBUKTIKAN sendiri bahan kunci dari berkas game,
 * tidak diberi tahu per game (aturan Kas 5 Des 2026).
 *
 * Jalur penemuan, berurutan:
 * 1. Keluarga PUBGM: kunci indeks terbungkus RSA DI DALAM
 *    pak itu sendiri — dipulihkan dari pak, dibuktikan
 *    gerbang SHA-1 indeks (di [UePubgmPak.buka]).
 * 2. Pak standar terenkripsi: kandidat kunci AES-256 digali
 *    dari berkas game sendiri (.ini/.json/.txt dan string
 *    terbaca di biner .so); tiap kandidat dibuktikan ke pak.
 * 3. Jalur manual hanya sebagai fallback dan tetap perlu proof.
 *
 * Pemindaian folder bersifat ISI: berkas dianggap pak bila ekornya lolos [UeSniff].
 */
object UeDiscovery {
    data class Kandidat(val kunci: ByteArray, val sumber: String)
    data class Hasil(val keluarga: UeKeluargaPak, val kunci: ByteArray?, val sumberKunci: String?, val terbukti: Boolean, val pesan: String, val jumlahKandidatDiuji: Int)

    private val HEX64 = Regex("(?i)(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")
    private val HEX_SPASI = Regex("(?i)(?:0x)?[0-9a-f]{2}(?:[ ,:;-](?:0x)?[0-9a-f]{2}){31}")
    private val B64_32 = Regex("(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])")

    fun ekstensiLibrary(nama: String): Boolean {
        val n=nama.substringBefore('?').lowercase()
        return n.endsWith(".so")||n.endsWith(".dll")||n.endsWith(".dylib")
    }
    fun hexKeBytes(s:String):ByteArray? { val t=s.trim().removePrefix("0x").removePrefix("0X");if(t.length%2!=0)return null;return try{ByteArray(t.length/2){i->t.substring(i*2,i*2+2).toInt(16).toByte()}}catch(_:Exception){null} }

    fun kandidatDariTeks(teks:String,sumber:String):List<Kandidat>{val out=ArrayList<Kandidat>();val seen=HashSet<String>();fun add(bytes:ByteArray?,kind:String){if(bytes!=null&&bytes.size==32&&seen.add(bytes.hexUe()))out.add(Kandidat(bytes,"$sumber ($kind)"))};for(m in HEX64.findAll(teks))add(hexKeBytes(m.value),"hex");for(m in HEX_SPASI.findAll(teks)){val cleaned=m.value.replace(Regex("(?i)0x"),"").replace(Regex("[^0-9a-fA-F]"),"");if(cleaned.length==64)add(hexKeBytes(cleaned),"hex spaced")};for(m in B64_32.findAll(teks))try{add(Base64.getDecoder().decode(m.value),"base64")}catch(_:Exception){};return out}
    fun stringTerbaca(bytes:ByteArray,minPanjang:Int=16):List<String>{val out=ArrayList<String>();var start=-1;for(i in 0..bytes.size){val c=if(i<bytes.size)bytes[i].toInt()and 255 else 0;val printable=c in 0x20..0x7e;if(printable&&start<0)start=i;if(!printable&&start>=0){if(i-start>=minPanjang)out.add(String(bytes,start,i-start,Charsets.US_ASCII));start=-1}};return out}
    fun kandidatDariBerkas(f:File,batasByte:Long=64L*1024*1024):List<Kandidat>{if(!f.isFile||f.length()>batasByte)return emptyList();val bytes=try{f.readBytes()}catch(_:Exception){return emptyList()};val name=f.name.lowercase();val direct=name.endsWith(".ini")||name.endsWith(".json")||name.endsWith(".txt")||name.endsWith(".xml")||name.endsWith(".cfg")||name.endsWith(".usmap");val out=ArrayList<Kandidat>();if(direct)out.addAll(kandidatDariTeks(String(bytes,Charsets.UTF_8),f.name));out.addAll(kandidatDariTeks(stringTerbaca(bytes).joinToString("\n"),f.name));return out.distinctBy{it.kunci.hexUe()}}
    fun parseKunciManual(teks:String):ByteArray?{kandidatDariTeks(teks,"manual").firstOrNull()?.let{return it.kunci};val clean=teks.trim().replace(Regex("\\s"),"");if(clean.length==64)return hexKeBytes(clean);return null}
    fun sniffBerkas(f:File):UeKeluargaPak{if(!f.isFile||f.length()<45)return UeKeluargaPak.TIDAK_DIKENAL;return try{RandomAccessFile(f,"r").use{raf->val n=minOf(f.length(),4096L).toInt();val tail=ByteArray(n);raf.seek(f.length()-n);raf.readFully(tail);UeSniff.deteksi(tail)}}catch(_:Exception){UeKeluargaPak.TIDAK_DIKENAL}}
    fun pindaiFolderPak(akar:File,maksHasil:Int=512):List<File>{val out=ArrayList<File>();if(!akar.exists())return out;akar.walkTopDown().maxDepth(24).forEach{f->if(out.size<maksHasil&&f.isFile&&sniffBerkas(f)!=UeKeluargaPak.TIDAK_DIKENAL)out.add(f)};return out}
    fun cariModulusDiBiner(bytes:ByteArray):Map<Int,Int>{val out=HashMap<Int,Int>();for(version in intArrayOf(12,14)){val pattern=UePubgmPak.modulusBytes(version);var from=0;while(true){val index=indeksDari(bytes,pattern,from);if(index<0)break;out[version]=index;break}};return out}
    private fun indeksDari(hay:ByteArray,needle:ByteArray,from:Int):Int{if(needle.isEmpty()||hay.size<needle.size)return -1;var i=maxOf(0,from);while(i<=hay.size-needle.size){if(hay[i]==needle[0]){var ok=true;for(j in 1 until needle.size)if(hay[i+j]!=needle[j]){ok=false;break};if(ok)return i};i++};return -1}

    fun temukanKunci(pak:ByteArray,sumberKandidat:List<File>,kandidatPraPindai:List<NativeKeyScanner.Candidate> = emptyList(),streamLibrary:(()->InputStream)?=null,onProof:((NativeKeyScanner.Candidate,Int,Boolean)->Unit)?=null,onScanProgress:NativeKeyScanner.ProgressListener?=null):Hasil{
        val family=UeSniff.deteksi(pak)
        return when(family){
            UeKeluargaPak.PUBGM->try{val result=UePubgmPak.buka(pak);Hasil(family,result.kunciIndeksHex?.let{hexKeBytes(it)},"di dalam pak itu sendiri",true,"Kunci indeks dari pak TERBUKTI (SHA-1 cocok)",0)}catch(e:Exception){Hasil(family,null,null,false,"Pemulihan kunci gagal: ${e.message}",0)}
            UeKeluargaPak.STANDAR->{val footer=try{UeStdPak.bacaFooter(pak)}catch(e:Exception){return Hasil(family,null,null,false,"Footer tidak terbaca: ${e.message}",0)};if(!footer.indeksTerenkripsi)Hasil(family,null,null,true,"Indeks tidak terenkripsi — key tidak diperlukan",0)else{
                var tried=0;val seen=LinkedHashSet<String>();fun test(key:ByteArray,source:String):Boolean{if(key.size!=32||!seen.add(key.hexUe()))return false;tried++;val pass=UeStdPak.kunciTerbukti(pak,footer,key);onProof?.invoke(NativeKeyScanner.Candidate(key.copyOf(),NativeKeyScanner.Cipher.AES_256,source),tried,pass);return pass}
                for(c in kandidatPraPindai)if(c.cipher==NativeKeyScanner.Cipher.AES_256&&test(c.key,c.source))return Hasil(family,c.key.copyOf(),c.source,true,"Key ditemukan dan TERBUKTI SHA-1",tried)
                for(file in sumberKandidat){if(ekstensiLibrary(file.name)){val found=file.inputStream().use{input->NativeKeyScanner.scanUntilVerified(input,file.name,onScanProgress){c->c.cipher==NativeKeyScanner.Cipher.AES_256&&test(c.key,c.source)}};found?.let{return Hasil(family,it.key,it.source,true,"Key ditemukan dan TERBUKTI SHA-1",tried)}}else for(c in kandidatDariBerkas(file))if(test(c.kunci,c.sumber))return Hasil(family,c.kunci,c.sumber,true,"Key ditemukan dan TERBUKTI SHA-1",tried)}
                if(streamLibrary!=null){val found=streamLibrary().use{input->NativeKeyScanner.scanUntilVerified(input,"selected library",onScanProgress){c->c.cipher==NativeKeyScanner.Cipher.AES_256&&test(c.key,c.source)}};found?.let{return Hasil(family,it.key,it.source,true,"Key ditemukan dan TERBUKTI SHA-1",tried)}}
                Hasil(family,null,null,false,"Tidak ada dari $tried kandidat AES yang lolos SHA-1 index",tried)
            }}
            UeKeluargaPak.TIDAK_DIKENAL->Hasil(family,null,null,false,"Pak tidak dikenali",0)
        }
    }

    data class HasilBukaPak(val hasil:UePakHasil?,val pesanKunci:String,val dariSimpanan:Boolean,val penemuanDijalankan:Boolean,val simpananDiinvalidasi:Boolean)
    fun bukaPakSimpananDulu(pak:ByteArray,kunciSimpanan:ByteArray?,sumberKandidat:List<File>,hapusSimpanan:()->Unit,simpanTerbukti:(ByteArray,String)->Unit,temukan:()->Hasil={temukanKunci(pak,sumberKandidat)},keyTerbukti:((ByteArray,String)->Unit)?=null):HasilBukaPak{
        var invalidated=false;fun invalidate(){if(!invalidated){invalidated=true;runCatching{hapusSimpanan()}}};fun save(key:ByteArray,message:String){runCatching{simpanTerbukti(key,message)}};fun open(key:ByteArray?):UePakHasil?=try{UePak.buka(pak,key)}catch(_:Exception){null}
        if(kunciSimpanan!=null){if(kunciSimpanan.size!=32)invalidate() else when(UeSniff.deteksi(pak)){
            UeKeluargaPak.STANDAR->{val footer=runCatching{UeStdPak.bacaFooter(pak)}.getOrNull();when{footer==null->invalidate();!footer.indeksTerenkripsi->{val result=open(kunciSimpanan);if(result!=null)return HasilBukaPak(result,"Indeks tidak terenkripsi; key tersimpan tetap bisa dipakai pada entri",true,false,false);invalidate()};UeStdPak.kunciTerbukti(pak,footer,kunciSimpanan)->{val msg="Key tersimpan TERBUKTI ulang (SHA-1 cocok); scan ulang dilewati";save(kunciSimpanan,msg);keyTerbukti?.invoke(kunciSimpanan.copyOf(),msg);return HasilBukaPak(open(kunciSimpanan),msg,true,false,false)};else->invalidate()}}
            UeKeluargaPak.PUBGM->{val result=open(null);val restored=result?.kunciIndeksHex?.let{hexKeBytes(it)};if(result!=null&&restored?.contentEquals(kunciSimpanan)==true){val msg="Key tersimpan cocok dengan key pulihan pak; SHA-1 terbukti";save(kunciSimpanan,msg);keyTerbukti?.invoke(kunciSimpanan.copyOf(),msg);return HasilBukaPak(result,msg,true,false,false)};if(result!=null&&restored!=null){invalidate();save(restored,"Key dipulihkan dan terbukti dari pak");keyTerbukti?.invoke(restored.copyOf(),"Key dipulihkan dan terbukti dari pak");return HasilBukaPak(result,"Key simpanan basi dihapus; key pak terbukti disimpan",false,false,true)};invalidate()}
            UeKeluargaPak.TIDAK_DIKENAL->invalidate()
        }}
        val found=temukan();if(found.terbukti&&found.kunci!=null){save(found.kunci,found.pesan);keyTerbukti?.invoke(found.kunci.copyOf(),found.pesan)};val result=open(found.kunci);val prefix=if(invalidated)"Key simpanan gagal proof dan dihapus; " else "";return HasilBukaPak(result,prefix+found.pesan,false,true,invalidated)
    }
}
