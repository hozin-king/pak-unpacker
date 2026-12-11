package com.hozinking.pakunpacker

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView

class EntriesAdapter : ListAdapter<PakEntry, EntriesAdapter.EntryViewHolder>(DIFF) {

    /** Dipanggil saat satu baris diketuk (detail + pratinjau entri). */
    var onItemClick: ((PakEntry) -> Unit)? = null

    companion object {
        private val DIFF = object : DiffUtil.ItemCallback<PakEntry>() {
            override fun areItemsTheSame(old: PakEntry, new: PakEntry) = old.name == new.name
            override fun areContentsTheSame(old: PakEntry, new: PakEntry) = old == new
        }
    }

    class EntryViewHolder(view: View) : RecyclerView.ViewHolder(view) {
        val tvBadge: TextView = view.findViewById(R.id.tvEntryBadge)
        val tvName: TextView = view.findViewById(R.id.tvEntryName)
        val tvDetail: TextView = view.findViewById(R.id.tvEntryDetail)
        val tvHash: TextView = view.findViewById(R.id.tvEntryHash)
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): EntryViewHolder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_entry, parent, false)
        return EntryViewHolder(view)
    }

    override fun onBindViewHolder(holder: EntryViewHolder, position: Int) {
        val entry = getItem(position)
        val category = GtaDeCategoryOf.categoryOf(entry.name)
        holder.tvBadge.text = category.shortCode
        holder.tvBadge.backgroundTintList = android.content.res.ColorStateList.valueOf(
            androidx.core.content.ContextCompat.getColor(holder.itemView.context, category.colorRes),
        )
        holder.tvName.text = entry.fileName
        holder.tvDetail.text = buildString {
            append(formatSize(entry.size))
            append("  •  ")
            append(entry.compressionLabel)
            append("  •  ")
            append(category.label)
            if (entry.encrypted == 1) append("  •  Terenkripsi")
            if (entry.directory.isNotEmpty()) {
                append("\n")
                append(entry.directory)
            }
        }
        holder.tvHash.text = if (entry.hash.isEmpty()) "SHA-1: —"
            else "SHA-1: ${entry.hash.take(16)}…"
        holder.itemView.setOnClickListener { onItemClick?.invoke(entry) }
    }

    private fun formatSize(bytes: Long): String = when {
        bytes >= 1_048_576 -> "%.2f MB".format(bytes / 1_048_576.0)
        bytes >= 1024 -> "%.1f KB".format(bytes / 1024.0)
        else -> "$bytes B"
    }
}
