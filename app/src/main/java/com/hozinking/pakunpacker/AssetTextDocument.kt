package com.hozinking.pakunpacker

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

/** Strict UTF-8 boundary so the text editor never silently rewrites binary data. */
internal object AssetTextDocument {
    const val MAX_BYTES = 8 * 1024 * 1024
    private val utf8Bom = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte())

    fun readLimited(input: InputStream): ByteArray {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(16 * 1024)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            require(output.size().toLong() + count <= MAX_BYTES) {
                "Text file exceeds the 8 MiB editor limit"
            }
            output.write(buffer, 0, count)
        }
        return output.toByteArray()
    }

    fun decode(bytes: ByteArray): String {
        require(bytes.size <= MAX_BYTES) { "Text file exceeds the 8 MiB editor limit" }
        require(bytes.none { it == 0.toByte() }) { "Binary/NUL data is not supported" }
        val hasBom = bytes.size >= 3 && bytes[0] == utf8Bom[0] &&
            bytes[1] == utf8Bom[1] && bytes[2] == utf8Bom[2]
        val payload = if (hasBom) bytes.copyOfRange(3, bytes.size) else bytes
        val decoder = StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        val text = try {
            decoder.decode(ByteBuffer.wrap(payload)).toString()
        } catch (_: CharacterCodingException) {
            throw IllegalArgumentException("Only valid UTF-8 text is supported")
        }
        return if (hasBom) "\uFEFF$text" else text
    }

    fun encode(text: String): ByteArray {
        require('\u0000' !in text) { "NUL data is not supported" }
        val bytes = text.toByteArray(StandardCharsets.UTF_8)
        require(bytes.size <= MAX_BYTES) { "Text file exceeds the 8 MiB editor limit" }
        return bytes
    }
}
