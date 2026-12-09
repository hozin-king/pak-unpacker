package com.hozinking.pakunpacker

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class NativeKeyScannerTest {
    @Test
    fun findsDistinctAesAndSm4CandidatesAcrossAsciiAndUtf16() {
        val aes = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        val sm4 = "00112233445566778899aabbccddeeff"
        val body = "key=$aes\u0000sm4=$sm4".toByteArray() + "aes2=$aes".toByteArray(Charsets.UTF_16LE)
        val result = NativeKeyScanner.scanBytes(body, "libgame.so")
        assertEquals(2, result.candidates.size)
        assertEquals(setOf(NativeKeyScanner.Cipher.AES_256, NativeKeyScanner.Cipher.SM4), result.candidates.map { it.cipher }.toSet())
        assertFalse(result.truncated)
    }

    @Test
    fun ignoresWrongLengthAndNonKeyText() {
        val result = NativeKeyScanner.scanBytes("00112233 not-a-key".toByteArray())
        assertTrue(result.candidates.isEmpty())
    }

    @Test
    fun findsSpacedByteArrayKeys() {
        val sm4 = (0 until 16).joinToString(", ") { "%02x".format(it) }
        val result = NativeKeyScanner.scanBytes("const key = {$sm4};".toByteArray())
        assertEquals(1, result.candidates.size)
        assertEquals(NativeKeyScanner.Cipher.SM4, result.candidates.single().cipher)
    }

    @Test
    fun rejectsOversizedInput() {
        assertThrows(IllegalArgumentException::class.java) {
            NativeKeyScanner.scanBytes(ByteArray((NativeKeyScanner.MAX_LIBRARY_BYTES + 1).toInt()))
        }
    }
}
