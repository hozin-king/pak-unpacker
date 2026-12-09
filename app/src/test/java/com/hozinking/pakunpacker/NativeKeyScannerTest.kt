package com.hozinking.pakunpacker

import org.junit.Assert.*
import org.junit.Test

class NativeKeyScannerTest {
    @Test fun findsAndDeduplicatesAesAndSm4() {
        val aes="00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        val sm4="00112233445566778899aabbccddeeff"
        val bytes="aes=$aes;sm4=$sm4\u0000again=$aes".toByteArray()+"wide=$sm4".toByteArray(Charsets.UTF_16LE)
        val result=NativeKeyScanner.scanBytes(bytes,"libgame.so")
        assertEquals(2,result.candidates.size);assertEquals(setOf(NativeKeyScanner.Cipher.AES_256,NativeKeyScanner.Cipher.SM4),result.candidates.map{it.cipher}.toSet());assertFalse(result.truncated)
    }
    @Test fun findsSpacedByteArray(){val text=(0..15).joinToString(", "){"%02x".format(it)};assertEquals(NativeKeyScanner.Cipher.SM4,NativeKeyScanner.scanBytes("key={$text}".toByteArray()).candidates.single().cipher)}
    @Test fun ignoresShortTextAndCapsOversizedInput(){assertTrue(NativeKeyScanner.scanBytes("1234".toByteArray()).candidates.isEmpty());val r=NativeKeyScanner.scanBytes(ByteArray((NativeKeyScanner.MAX_LIBRARY_BYTES+1).toInt()));assertTrue(r.candidates.isEmpty());assertTrue(r.truncated)}
}
