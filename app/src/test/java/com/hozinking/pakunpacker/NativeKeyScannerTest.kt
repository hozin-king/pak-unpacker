package com.hozinking.pakunpacker

import org.junit.Assert.*
import org.junit.Test

class NativeKeyScannerTest {
    @Test fun findsAndDeduplicatesAesAndSm4() {
        val aes = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        val sm4 = "00112233445566778899aabbccddeeff"
        val bytes = "aes=$aes;sm4=$sm4\u0000again=$aes".toByteArray() + "wide=$sm4".toByteArray(Charsets.UTF_16LE)
        val result = NativeKeyScanner.scanBytes(bytes, "libgame.so")
        assertEquals(2, result.candidates.size)
        assertEquals(setOf(NativeKeyScanner.Cipher.AES_256, NativeKeyScanner.Cipher.SM4), result.candidates.map { it.cipher }.toSet())
        assertEquals(2, result.candidatesRetained)
    }

    @Test fun findsSpacedByteArray() {
        val text = (0..15).joinToString(", ") { "%02x".format(it) }
        assertEquals(NativeKeyScanner.Cipher.SM4, NativeKeyScanner.scanBytes("key={$text}".toByteArray()).candidates.single().cipher)
    }

    @Test fun scansLargeInputWithoutSizeCap() {
        val key = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        val payload = ByteArray(65 * 1024 * 1024)
        "key=$key".toByteArray().copyInto(payload, payload.size - key.length - 4)
        val result = NativeKeyScanner.scanBytes(payload)
        assertEquals(1, result.candidates.count { it.cipher == NativeKeyScanner.Cipher.AES_256 })
        assertEquals(payload.size.toLong(), result.bytesScanned)
    }

    @Test fun inlineProofStopsAtAcceptedCandidateAndDoesNotRetainCandidates() {
        val first = "11".repeat(32)
        val target = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        val payload = "first=$first\u0000target=$target\u0000${"x".repeat(10000)}".toByteArray()
        val progress = ArrayList<NativeKeyScanner.Progress>()
        var attempted = 0
        val result = NativeKeyScanner.scanUntilVerified(
            java.io.ByteArrayInputStream(payload),
            "fixture",
            NativeKeyScanner.ProgressListener { progress.add(it) },
        ) { candidate ->
            attempted++
            candidate.key.joinToString("") { "%02x".format(it.toInt() and 255) } == target
        }
        assertNotNull(result)
        assertEquals(target, result!!.key.joinToString("") { "%02x".format(it.toInt() and 255) })
        assertEquals(2, attempted)
        assertTrue(progress.isNotEmpty())
    }

    @Test fun stopsAsSoonAsCallerAcceptsCandidate() {
        val payload = ("key=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\u0000" + "x".repeat(10000)).toByteArray()
        val result = NativeKeyScanner.scan(java.io.ByteArrayInputStream(payload), "test") { false }
        assertTrue(result.stoppedEarly)
        assertTrue(result.bytesScanned < payload.size)
    }
}
