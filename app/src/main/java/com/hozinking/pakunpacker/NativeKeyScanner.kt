package com.hozinking.pakunpacker

import java.io.File
import java.util.Base64

/** Read-only, size-bounded textual key candidate scanner for native libraries. */
object NativeKeyScanner {
    const val MAX_LIBRARY_BYTES = 64L * 1024 * 1024
    const val MAX_CANDIDATES = 512
    private const val MAX_RUN_CHARS = 4096
    enum class Cipher { SM4, AES_256 }
    data class Candidate(val key: ByteArray, val cipher: Cipher, val source: String)
    data class Result(val candidates: List<Candidate>, val truncated: Boolean)
    private val hex16 = Regex("(?i)(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])")
    private val hex32 = Regex("(?i)(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")
    private val b64 = Regex("(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{22}==|[A-Za-z0-9+/]{43}=)(?![A-Za-z0-9+/=])")
    private val spaced16 = Regex("(?i)(?:0x)?[0-9a-f]{2}(?:[ ,:;-](?:0x)?[0-9a-f]{2}){15}")
    private val spaced32 = Regex("(?i)(?:0x)?[0-9a-f]{2}(?:[ ,:;-](?:0x)?[0-9a-f]{2}){31}")
    fun scan(file: File): Result {
        if (!file.isFile) return Result(emptyList(), false)
        if (file.length() > MAX_LIBRARY_BYTES) return Result(emptyList(), true)
        val bytes = file.inputStream().use { input ->
            val out = java.io.ByteArrayOutputStream(file.length().toInt()); val buffer = ByteArray(16 * 1024); var total = 0L
            while (true) { val n=input.read(buffer);if(n<0)break;total+=n;if(total>MAX_LIBRARY_BYTES)return Result(emptyList(),true);out.write(buffer,0,n) };out.toByteArray()
        }
        return scanBytes(bytes,file.name)
    }
    fun scanBytes(bytes:ByteArray,source:String="library"):Result {
        if(bytes.size.toLong()>MAX_LIBRARY_BYTES)return Result(emptyList(),true)
        val unique=LinkedHashMap<String,Candidate>();var truncated=false
        fun accept(text:String,encoding:String){if(text.length<22)return
            fun hex(s:String)=ByteArray(s.length/2){i->s.substring(i*2,i*2+2).toInt(16).toByte()}
            fun add(key:ByteArray,label:String){if(key.size!=16&&key.size!=32)return;val id=key.joinToString(""){"%02x".format(it.toInt() and 255)};if(unique.containsKey(id))return;if(unique.size>=MAX_CANDIDATES){truncated=true;return};unique[id]=Candidate(key.copyOf(),if(key.size==16)Cipher.SM4 else Cipher.AES_256,"$source ($encoding/$label)")}
            fun clean(s:String)=s.replace(Regex("(?i)0x|[^0-9a-f]"),"")
            for(m in hex16.findAll(text))add(hex(m.value),"hex-128");for(m in hex32.findAll(text))add(hex(m.value),"hex-256");for(m in spaced16.findAll(text))add(hex(clean(m.value)),"array-128");for(m in spaced32.findAll(text))add(hex(clean(m.value)),"array-256");for(m in b64.findAll(text))try{add(Base64.getDecoder().decode(m.value),"base64")}catch(_:IllegalArgumentException){}
        }
        fun runs(step:Int,wide:Boolean,parity:Int){val run=StringBuilder();var over=false;fun flush(){if(!over&&run.isNotEmpty())accept(run.toString(),if(wide)"UTF-16LE" else "ASCII");run.setLength(0);over=false};var i=parity;while(i<bytes.size){val v:Int;val ok:Boolean;if(wide){if(i+1>=bytes.size){flush();break};val low=bytes[i].toInt() and 255;v=low;ok=(bytes[i+1].toInt() and 255)==0&&low in 32..126}else{v=bytes[i].toInt() and 255;ok=v in 32..126};if(ok){if(run.length<MAX_RUN_CHARS)run.append(v.toChar())else over=true}else flush();i+=step};flush()}
        runs(1,false,0);runs(2,true,0);runs(2,true,1);return Result(unique.values.toList(),truncated)
    }
}
