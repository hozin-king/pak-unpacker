package com.hozinking.pakunpacker

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test

class AssetTextDocumentTest {
    @Test fun utf8TextRoundTripsIncludingNewlinesAndBom() {
        val bytes = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte()) +
            "-- café\r\nreturn true\n".toByteArray(Charsets.UTF_8)
        assertArrayEquals(bytes, AssetTextDocument.encode(AssetTextDocument.decode(bytes)))
    }

    @Test fun rejectsBinaryNul() {
        assertThrows(IllegalArgumentException::class.java) {
            AssetTextDocument.decode(byteArrayOf(0x61, 0, 0x62))
        }
    }

    @Test fun rejectsMalformedUtf8RatherThanReplacingBytes() {
        assertThrows(IllegalArgumentException::class.java) {
            AssetTextDocument.decode(byteArrayOf(0xC3.toByte(), 0x28))
        }
    }

    @Test fun enforcesEightMiBLimitWhenReading() {
        val input = java.io.ByteArrayInputStream(ByteArray(AssetTextDocument.MAX_BYTES + 1))
        assertThrows(IllegalArgumentException::class.java) {
            AssetTextDocument.readLimited(input)
        }
    }
}
