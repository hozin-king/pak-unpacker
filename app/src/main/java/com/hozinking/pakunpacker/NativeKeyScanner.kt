package com.hozinking.pakunpacker

import java.io.File
import java.util.Base64

/** Bounded, read-only string scanner for a user-selected native library. */
object NativeKeyScanner {
    const val MAX_LIBRARY_BYTES = 64L * 1024 * 1024
    const val MAX_CANDIDATES = 512
    private const val MAX_RUN_CHARS = 4096

    enum class Cipher { SM4, AES_256 }
    data class Candidate(val key: ByteArray, val cipher: Cipher, val source: String)
    data class Result(val candidates: List<Candidate>, val truncated: Boolean)

    private val hex16 = Regex("(?i)(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])")
    private val hex32 = Regex("(?i)(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")
    private val base64Key = Regex("(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{22}==|[A-Za-z0-9+/]{43}=)(?![A-Za-z0-9+/=])")
    private val spacedHex16 = Regex("(?i)(?:0x)?[0-9a-f]{2}(?:[ ,:;-](?:0x)?[0-9a-f]{2}){15}")
    private val spacedHex32 = Regex("(?i)(?:0x)?[0-9a-f]{2}(?:[ ,:;-](?:0x)?[0-9a-f]{2}){31}")

    fun scan(file: File): Result {
        if (!file.isFile) return Result(emptyList(), false)
        require(file.length() <= MAX_LIBRARY_BYTES) { "Library exceeds the 64 MiB scan limit" }
        val bytes = file.inputStream().use { input ->
            val out = java.io.ByteArrayOutputStream(minOf(file.length(), MAX_LIBRARY_BYTES).toInt())
            val buffer = ByteArray(16 * 1024)
            var total = 0L
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                total += n
                require(total <= MAX_LIBRARY_BYTES) { "Library exceeds the 64 MiB scan limit" }
                out.write(buffer, 0, n)
            }
            out.toByteArray()
        }
        return scanBytes(bytes, file.name)
    }

    fun scanBytes(bytes: ByteArray, source: String = "library"): Result {
        require(bytes.size <= MAX_LIBRARY_BYTES) { "Library exceeds the 64 MiB scan limit" }
        val unique = LinkedHashMap<String, Candidate>()
        var truncated = false

        fun accept(text: String, encoding: String) {
            if (text.length < 22) return
            fun add(key: ByteArray, label: String) {
                if (key.size != 16 && key.size != 32) return
                val digits = "0123456789abcdef"
                val id = buildString(key.size * 2) {
                    for (byte in key) {
                        val value = byte.toInt() and 0xff
                        append(digits[value ushr 4]); append(digits[value and 0x0f])
                    }
                }
                if (id in unique) return
                if (unique.size >= MAX_CANDIDATES) { truncated = true; return }
                unique[id] = Candidate(key, if (key.size == 16) Cipher.SM4 else Cipher.AES_256, "$source ($encoding/$label)")
            }
            for (m in hex16.findAll(text)) add(decodeHex(m.value), "hex-128")
            for (m in hex32.findAll(text)) add(decodeHex(m.value), "hex-256")
            for (m in spacedHex16.findAll(text)) add(decodeHex(m.value.replace(Regex("(?i)0x|[^0-9a-f]"), "")), "hex-array-128")
            for (m in spacedHex32.findAll(text)) add(decodeHex(m.value.replace(Regex("(?i)0x|[^0-9a-f]"), "")), "hex-array-256")
            for (m in base64Key.findAll(text)) {
                try {
                    val key = Base64.getDecoder().decode(m.value)
                    add(key, if (key.size == 16) "base64-128" else "base64-256")
                } catch (_: IllegalArgumentException) { }
            }
        }

        fun scanRuns(step: Int, utf16: Boolean, parity: Int) {
            val run = StringBuilder()
            var tooLong = false
            fun flush() {
                if (!tooLong && run.isNotEmpty()) accept(run.toString(), if (utf16) "UTF-16LE" else "ASCII")
                run.setLength(0); tooLong = false
            }
            var i = parity
            while (i < bytes.size) {
                val value: Int
                val valid: Boolean
                if (utf16) {
                    if (i + 1 >= bytes.size) { flush(); break }
                    val low = bytes[i].toInt() and 0xff; val high = bytes[i + 1].toInt() and 0xff
                    value = low; valid = high == 0 && low in 0x20..0x7e
                } else {
                    value = bytes[i].toInt() and 0xff; valid = value in 0x20..0x7e
                }
                if (valid) {
                    if (run.length < MAX_RUN_CHARS) run.append(value.toChar()) else tooLong = true
                } else flush()
                i += step
            }
            flush()
        }

        scanRuns(1, false, 0); scanRuns(2, true, 0); scanRuns(2, true, 1)
        return Result(unique.values.toList(), truncated)
    }

    private fun decodeHex(hex: String): ByteArray = ByteArray(hex.length / 2) { i ->
        hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
    }
}
