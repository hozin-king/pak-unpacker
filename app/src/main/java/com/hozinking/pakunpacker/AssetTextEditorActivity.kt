package com.hozinking.pakunpacker

import android.content.ClipData
import android.os.Bundle
import android.view.DragEvent
import android.view.View
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.widget.doAfterTextChanged
import com.hozinking.pakunpacker.databinding.ActivityAssetTextEditorBinding
import java.io.IOException

/** A separate, non-destructive workspace for standalone UTF-8 Lua/TXT files. */
class AssetTextEditorActivity : AppCompatActivity() {
    private lateinit var binding: ActivityAssetTextEditorBinding
    private var sourceName = "asset.txt"
    private var originalDraft = ""
    private var hasDocumentLoaded = false
    private var choosingSave = false

    private val openText = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@registerForActivityResult
        val name = runCatching {
            contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)
                ?.use { if (it.moveToFirst()) it.getString(0) else null }
        }.getOrNull() ?: uri.lastPathSegment?.substringAfterLast('/') ?: "asset.txt"
        if (name.substringAfterLast('.', "").lowercase() !in setOf("lua", "txt")) {
            toast("Editor ini hanya mendukung file .lua dan .txt")
            return@registerForActivityResult
        }
        try {
            val bytes = contentResolver.openInputStream(uri)?.use(AssetTextDocument::readLimited)
                ?: throw IOException("File tidak bisa dibaca")
            val text = AssetTextDocument.decode(bytes)
            sourceName = name
            binding.tvSourceName.text = "Sumber: $name · ${bytes.size} byte · hanya-baca"
            binding.etSource.setText(text)
            binding.etDraft.setText(text)
            originalDraft = text
            hasDocumentLoaded = true
            updateDirty()
        } catch (t: Throwable) {
            toast("Tidak dapat membuka teks: ${t.message ?: "format tidak didukung"}")
        }
    }

    private val saveText = registerForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri ->
        if (uri == null) {
            choosingSave = false
            return@registerForActivityResult
        }
        try {
            val text = binding.etDraft.text.toString()
            val bytes = AssetTextDocument.encode(text)
            contentResolver.openOutputStream(uri, "w")?.use { it.write(bytes) }
                ?: throw IOException("File tujuan tidak bisa ditulis")
            originalDraft = text
            updateDirty()
            toast("Tersimpan sebagai file terpisah; pak asli tidak diubah")
        } catch (t: Throwable) {
            toast("Gagal menyimpan: ${t.message ?: "kesalahan tulis"}")
        } finally {
            choosingSave = false
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityAssetTextEditorBinding.inflate(layoutInflater)
        setContentView(binding.root)
        title = "Editor Teks Aset"
        binding.tvEditorNotice.text =
            "Workspace terpisah untuk teks UTF-8 .lua/.txt. Tidak mengedit atau membangun ulang .pak. Simpan hasil sebagai file baru."
        binding.btnOpenText.setOnClickListener {
            if (!choosingSave) openText.launch(arrayOf("*/*"))
        }
        binding.btnCopyAll.setOnClickListener {
            binding.etDraft.setText(binding.etSource.text)
            binding.etDraft.setSelection(binding.etDraft.text.length)
        }
        binding.btnDragSelection.setOnClickListener { startDragSelection() }
        binding.btnSaveAs.setOnClickListener {
            if (!hasDocumentLoaded) {
                toast("Buka file .lua atau .txt terlebih dahulu")
            } else if (!choosingSave) {
                choosingSave = true
                saveText.launch("edited_$sourceName")
            }
        }
        binding.etSource.apply {
            keyListener = null
            isFocusable = false
            isFocusableInTouchMode = false
            isCursorVisible = false
        }
        binding.etDraft.doAfterTextChanged { updateDirty() }
        binding.etDraft.setOnDragListener { _, event ->
            when (event.action) {
                DragEvent.ACTION_DRAG_STARTED -> event.clipDescription?.hasMimeType("text/plain") == true
                DragEvent.ACTION_DROP -> {
                    val text = event.clipData?.getItemAt(0)?.coerceToText(this)?.toString().orEmpty()
                    val edit = binding.etDraft
                    val layout = edit.layout
                    val offset = if (layout == null) edit.text.length else {
                        val line = layout.getLineForVertical(
                            (event.y + edit.scrollY - edit.totalPaddingTop).toInt().coerceAtLeast(0)
                        )
                        layout.getOffsetForHorizontal(
                            line,
                            (event.x + edit.scrollX - edit.totalPaddingLeft).coerceAtLeast(0f)
                        )
                    }.coerceIn(0, edit.text.length)
                    edit.text?.insert(offset, text)
                    edit.setSelection((offset + text.length).coerceAtMost(edit.text.length))
                    true
                }
                DragEvent.ACTION_DRAG_ENDED -> event.result
                else -> true
            }
        }
    }

    private fun startDragSelection() {
        val source = binding.etSource
        val start = source.selectionStart.coerceAtLeast(0)
        val end = source.selectionEnd.coerceAtLeast(0)
        if (start == end) {
            toast("Pilih teks pada panel sumber dahulu")
            return
        }
        val text = source.text.subSequence(minOf(start, end), maxOf(start, end)).toString()
        val clip = ClipData.newPlainText("selected asset text", text)
        @Suppress("DEPRECATION")
        source.startDragAndDrop(clip, View.DragShadowBuilder(source), null, 0)
    }

    private fun updateDirty() {
        val dirty = binding.etDraft.text.toString() != originalDraft
        binding.tvDirty.text = if (dirty) "Belum disimpan · perubahan hanya di workspace" else "Belum ada perubahan"
    }

    private fun toast(message: String) = Toast.makeText(this, message, Toast.LENGTH_LONG).show()
}
