package com.hozinking.pakunpacker

import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import java.util.Base64

/** Streaming, read-only textual key scanner. File size is not capped. */
object NativeKeyScanner {
    private const val BUFFER_BYTES = 64 * 1024
    private const val MAX_RUN_CHARS = 4096
    private const val DEDUPE_WINDOW = 4096
    const val MAX_RETAINED_CANDIDATES = 4096
    const val MAX_PROOF_ATTEMPTS = 512

    enum class Cipher { SM4, AES_256 }
    data class Candidate(val key: ByteArray, val cipher: Cipher, val source: String)
    data class Result(
        val candidates: List<Candidate> = emptyList(),
        val candidatesEmitted: Long = 0,
        val bytesScanned: Long = 0,
        val stoppedEarly: Boolean = false,
        val candidatesRetained: Int = candidates.size,
        val candidatesTruncated: Boolean = false,
    )

    private val hex16 = Regex("(?i)(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])")
    private val hex32 = Regex("(?i)(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")
    private val b64 = Regex("(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{22}==|[A-Za-z0-9+/]{43}=)(?![A-Za-z0-9+/=])")
    private val spaced16 = Regex("(?i)(?:0x)?[0-9a-f]{2}(?:[ ,:;-](?:0x)?[0-9a-f]{2}){15}")
    private val spaced32 = Regex("(?i)(?:0x)?[0-9a-f]{2}(?:[ ,:;-](?:0x)?[0-9a-f]{2}){31}")

    fun scan(file: File, onCandidate: (Candidate) -> Boolean): Result {
        if (!file.isFile) return Result()
        return file.inputStream().use { scan(it, file.name, onCandidate) }
    }

    fun scan(file: File): Result = scan(file) { true }
    fun scanBytes(bytes: ByteArray, source: String = "library"): Result =
        scan(ByteArrayInputStream(bytes), source) { true }

    /** Direct bounded-memory stream-through verifier. Returns its first accepted AES candidate. */
    fun scanUntilVerified(input: InputStream, source: String = "library", verify: (Candidate) -> Boolean): Candidate? {
        var accepted: Candidate? = null
        scan(input, source) { candidate ->
            if (candidate.cipher == Cipher.AES_256 && verify(candidate)) {
                accepted = candidate.copy(key = candidate.key.copyOf())
                false
            } else true
        }
        return accepted
    }

    /** Callback false stops at once. Scanner keeps only a bounded result sample. */
    fun scan(input: InputStream, source: String = "library", onCandidate: (Candidate) -> Boolean): Result {
        val seen = LinkedHashSet<String>()
        val retained = ArrayList<Candidate>()
        var emitted = 0L
        var aesRetained = 0
        var sm4Retained = 0
        var truncated = false
        var stopped = false
        fun parse(text: String, encoding: String) {
            if (text.length < 22 || stopped) return
            fun hex(value: String) = ByteArray(value.length / 2) { i -> value.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
            fun add(key: ByteArray, label: String) {
                if (stopped || (key.size != 16 && key.size != 32)) return
                val id = buildString(key.size * 2) { for (b in key) append("%02x".format(b.toInt() and 255)) }
                if (seen.contains(id)) return
                if (seen.size >= DEDUPE_WINDOW) seen.remove(seen.first())
                seen.add(id)
                emitted++
                val candidate = Candidate(key.copyOf(), if (key.size == 16) Cipher.SM4 else Cipher.AES_256, "$source ($encoding/$label)")
                if (candidate.cipher == Cipher.AES_256) {
                    if (aesRetained < MAX_RETAINED_CANDIDATES) { retained.add(candidate); aesRetained++ } else truncated = true
                } else {
                    if (sm4Retained < MAX_RETAINED_CANDIDATES) { retained.add(candidate); sm4Retained++ } else truncated = true
                }
                stopped = !onCandidate(candidate)
            }
            fun clean(value: String) = value.replace(Regex("(?i)0x|[^0-9a-f]"), "")
            for (m in hex16.findAll(text)) add(hex(m.value), "hex-128")
            for (m in hex32.findAll(text)) add(hex(m.value), "hex-256")
            for (m in spaced16.findAll(text)) add(hex(clean(m.value)), "array-128")
            for (m in spaced32.findAll(text)) add(hex(clean(m.value)), "array-256")
            for (m in b64.findAll(text)) try { add(Base64.getDecoder().decode(m.value), "base64") } catch (_: IllegalArgumentException) { }
        }
        class Run(private val encoding: String) {
            private val value = StringBuilder()
            fun feed(char: Char?) {
                if (char == null) flush() else {
                    value.append(char)
                    if (value.length >= MAX_RUN_CHARS) {
                        parse(value.toString(), encoding)
                        val overlap = value.substring(value.length - 64)
                        value.setLength(0)
                        value.append(overlap)
                    }
                }
            }
            fun flush() { if (value.isNotEmpty()) parse(value.toString(), encoding); value.setLength(0) }
        }
        val ascii = Run("ASCII")
        val wide0 = Run("UTF-16LE")
        val wide1 = Run("UTF-16LE")
        var low0: Int? = null
        var low1: Int? = null
        var absolute = 0L
        val buffer = ByteArray(BUFFER_BYTES)
        input.use { stream ->
            var stopNow = false
            while (!stopped && !stopNow) {
                val n = stream.read(buffer)
                if (n < 0) break
                for (i in 0 until n) {
                    val b = buffer[i].toInt() and 255
                    ascii.feed(if (b in 0x20..0x7e) b.toChar() else null)
                    if ((absolute and 1L) == 0L) {
                        low0 = b
                        low1?.let { low -> wide1.feed(if (b == 0 && low in 0x20..0x7e) low.toChar() else null) }
                        low1 = null
                    } else {
                        low1 = b
                        low0?.let { low -> wide0.feed(if (b == 0 && low in 0x20..0x7e) low.toChar() else null) }
                        low0 = null
                    }
                    absolute++
                    if (stopped) { stopNow = true; break }
                }
            }
            ascii.flush(); wide0.flush(); wide1.flush()
        }
        return Result(retained, emitted, absolute, stopped, retained.size, truncated)
    }
}
