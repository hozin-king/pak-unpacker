package com.hozinking.pakunpacker.gtade

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract
import androidx.documentfile.provider.DocumentFile
import com.hozinking.pakunpacker.NativeLib
import org.json.JSONObject

/**
 * Installer mod .pak GTA DE — TRANSPORT SAF + KEPUTUSAN DI C++.
 *
 * Pembagian kerja (lihat DESIGN-GTA-DE.md):
 * - C++ (gtade_pak.cpp / gtade_games.cpp) memutuskan: nama file aman
 *   atau tidak, nama toggle enable/disable, package target DE / Classic
 *   / bukan DE, copy streaming + verifikasi SHA-1, dan fail-fast guard.
 * - Kotlin di sini HANYA: navigasi SAF tree (DocumentFile — API ini
 *   memang hanya ada di Java), buka fd, teruskan fd ke native, dan
 *   tampilkan hasil. Tidak ada keputusan validasi di Kotlin.
 *
 * Target: Android/data/<package>/paks/ per game.
 *
 * Kenapa SAF, bukan akses File langsung / MANAGE_EXTERNAL_STORAGE:
 * - Android 11+ memblokir akses File langsung ke Android/data/<paket
 *   aplikasi lain> (scoped storage). Aplikasi TIDAK BISA membaca atau
 *   menulis folder itu lewat java.io.File.
 * - MANAGE_EXTERNAL_STORAGE adalah izin berat yang ditolak Play Store
 *   untuk aplikasi seperti ini, dan tetap tidak menjamin akses
 *   Android/data milik aplikasi lain.
 * - SAF (ACTION_OPEN_DOCUMENT_TREE) adalah jalur resmi: user sendiri
 *   yang memilih folder Android/data/<package>/paks/, lalu aplikasi
 *   menyimpan izin itu (takePersistableUriPermission).
 *
 * Guard diulang di setiap operasi (C++ — gagal = crash total):
 * install / enable-disable / hapus / backup / list semua memanggil
 * gtaDeGuardEnforceForOp() dulu.
 */
object GtaDeModInstaller {

    private const val PREFS = "gta_de_mods"
    private const val KEY_TREE_PREFIX = "tree_"

    /** Nama file tujuan — KEPUTUSAN DI C++ (gtade_pak.cpp::SafeTargetName). */
    fun safeTargetFileName(raw: String): String {
        val json = JSONObject(NativeLib.engineSafeTargetName(raw))
        if (!json.optBoolean("ok")) error(json.optString("error", "Nama file tidak aman."))
        return json.getString("name")
    }

    /** Nama setelah toggle — KEPUTUSAN DI C++ (gtade_pak.cpp::ToggleName). */
    fun toggleFileName(name: String, enable: Boolean): String {
        val json = JSONObject(NativeLib.engineToggleName(name, enable))
        if (!json.optBoolean("ok")) error(json.optString("error", "Nama mod tidak sesuai."))
        return json.getString("name")
    }

    /**
     * Validasi package target — KEPUTUSAN DI C++ (gtade_games.cpp).
     * Mengembalikan game bila package adalah DE resmi; throw bila
     * Classic (pesan jelas) atau bukan DE.
     */
    fun requireDeGame(packageName: String): GtaDeGame {
        val json = JSONObject(NativeLib.engineCheckTargetPackage(packageName))
        if (!json.optBoolean("ok")) {
            error(json.optString("error", "Package bukan GTA DE resmi."))
        }
        return GtaDeGame.byId(
            when (json.optInt("gameId")) {
                0 -> "gta3"
                1 -> "gtavc"
                else -> "gtasa"
            },
        ) ?: error("Profil game tidak tersedia.")
    }

    /**
     * Petunjuk package dari Uri tree SAF (heuristik dari document ID,
     * mis. "primary:Android/data/<pkg>/paks"). BUKAN keputusan —
     * keputusan tetap di native via requireDeGame(). Null bila tidak
     * bisa ditebak (user wajib cek folder manual).
     */
    fun packageHintFromTreeUri(treeUri: Uri): String? {
        val decoded = Uri.decode(treeUri.toString())
        val marker = "Android/data/"
        val idx = decoded.indexOf(marker)
        if (idx < 0) return null
        val rest = decoded.substring(idx + marker.length)
        val pkg = rest.substringBefore('/').substringBefore('%')
        if (pkg.isBlank() || !pkg.startsWith("com.rockstargames.")) return null
        return pkg
    }

    /** Uri tree yang sudah di-grant user untuk game ini, bila ada. */
    fun grantedTreeUri(context: Context, game: GtaDeGame): Uri? {
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_TREE_PREFIX + game.packageName, null) ?: return null
        val uri = Uri.parse(raw)
        val hasPerm = context.contentResolver.persistedUriPermissions.any {
            it.uri == uri && it.isWritePermission
        }
        return if (hasPerm) uri else null
    }

    /**
     * Simpan grant tree dari user. Harus dipanggil dari hasil
     * ACTION_OPEN_DOCUMENT_TREE. Folder WAJIB package game ini —
     * dicek di NATIVE (requireDeGame) bila package bisa ditebak dari
     * Uri; bila tidak bisa ditebak, grant tetap disimpan tapi UI wajib
     * menampilkan peringatan folder.
     */
    fun saveTreeGrant(context: Context, game: GtaDeGame, treeUri: Uri): Boolean {
        val hint = packageHintFromTreeUri(treeUri)
        if (hint != null && hint != game.packageName) {
            // Folder milik game lain / Classic — tolak di sini, dengan
            // keputusan package dari native.
            return try {
                requireDeGame(hint)
                false // paket DE lain, bukan game yang dipilih
            } catch (_: Throwable) {
                false
            }
        }
        val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or
            Intent.FLAG_GRANT_WRITE_URI_PERMISSION
        try {
            context.contentResolver.takePersistableUriPermission(treeUri, flags)
        } catch (_: Throwable) {
            return false
        }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(KEY_TREE_PREFIX + game.packageName, treeUri.toString())
            .apply()
        return true
    }

    /** DocumentFile untuk folder paks game ini, bila grant tersedia. */
    fun paksFolder(context: Context, game: GtaDeGame): DocumentFile? {
        val uri = grantedTreeUri(context, game) ?: return null
        return DocumentFile.fromTreeUri(context, uri)
    }

    data class InstalledMod(
        val name: String,
        val enabled: Boolean,
        val size: Long,
        val uri: Uri,
    )

    /**
     * Daftar mod terpasang di folder paks game ini.
     * Guard C++ diulang sebelum list. List kosong bila belum ada grant.
     */
    fun listInstalled(context: Context, game: GtaDeGame): List<InstalledMod> {
        NativeLib.engineGuardEnforceForOp(NativeLib.OP_LIST)
        val folder = paksFolder(context, game) ?: return emptyList()
        val out = ArrayList<InstalledMod>()
        for (f in folder.listFiles()) {
            val n = f.name ?: continue
            val isPak = n.lowercase().endsWith(".pak")
            val isDisabled = n.lowercase().endsWith(".pak.disabled")
            if (!isPak && !isDisabled) continue
            if (!f.isFile) continue
            out += InstalledMod(
                name = n,
                enabled = isPak,
                size = f.length(),
                uri = f.uri,
            )
        }
        return out.sortedBy { it.name.lowercase() }
    }

    /**
     * Install .pak ke folder paks game — copy STREAMING via NATIVE
     * (fd -> fd, gtade_pak.cpp::CopyFd + verifikasi SHA-1 kedua sisi
     * di C++). TIDAK ADA copy ke cacheDir di antaranya.
     * @return Uri file tujuan yang berhasil di-install.
     */
    fun install(
        context: Context,
        game: GtaDeGame,
        sourceUri: Uri,
        sourceFileName: String,
        sourceSize: Long,
        sourceSha1: String,
        overwrite: Boolean = false,
        onProgress: ((copied: Long, total: Long) -> Unit)? = null,
    ): Uri {
        NativeLib.engineGuardEnforceForOp(NativeLib.OP_INSTALL)
        requireDeGame(game.packageName)
        val folder = paksFolder(context, game)
            ?: error(
                "Folder paks ${game.displayName} belum dipilih. " +
                    "Tekan 'Pilih folder paks' dan pilih " +
                    "Android/data/${game.packageName}/paks/.",
            )
        val targetName = safeTargetFileName(sourceFileName)
        val existing = folder.findFile(targetName)
        if (existing != null && existing.exists()) {
            if (!overwrite) {
                error("File $targetName sudah ada di folder paks. Hapus dulu atau centang 'Timpa'.")
            }
            if (!existing.delete()) {
                error("Tidak bisa menimpa $targetName (gagal hapus file lama).")
            }
        }
        // Pre-check free space (transport precondition — StatFs Java);
        // keputusan copy + verifikasi tetap di native.
        val free = GtaDePakStream.freeSpaceBytes(context.filesDir)
        if (free >= 0 && sourceSize > 0 && sourceSize > free) {
            error(
                "Storage tidak cukup: butuh ${GtaDePakValidator.formatSize(sourceSize)}, " +
                    "sisa ${GtaDePakValidator.formatSize(free)}. Kosongkan dulu.",
            )
        }
        val target = folder.createFile("application/octet-stream", targetName)
            ?: error("Tidak bisa membuat file $targetName di folder paks.")
        onProgress?.invoke(0, sourceSize)
        val srcFd = GtaDePakStream.openReadFd(context, sourceUri)
        val dstFd = GtaDePakStream.openWriteFd(context, target.uri)
        try {
            val json = JSONObject(NativeLib.engineCopyFd(srcFd, dstFd, sourceSize))
            if (!json.optBoolean("ok")) {
                runCatching { DocumentsContract.deleteDocument(context.contentResolver, target.uri) }
                error(json.optString("error", "Install gagal di tengah copy."))
            }
            // Verifikasi di native sudah termasuk SHA-1 kedua sisi;
            // di sini hanya cocokkan dengan SHA-1 sumber dari validasi.
            val copiedSha1 = json.optString("sha1", "")
            if (!copiedSha1.equals(sourceSha1, ignoreCase = true)) {
                runCatching { DocumentsContract.deleteDocument(context.contentResolver, target.uri) }
                error(
                    "SHA-1 salinan tidak cocok dengan sumber — copy corrupt. " +
                        "File tujuan sudah dihapus, coba install lagi.",
                )
            }
            onProgress?.invoke(sourceSize, sourceSize)
        } catch (t: Throwable) {
            runCatching { DocumentsContract.deleteDocument(context.contentResolver, target.uri) }
            throw t
        } finally {
            GtaDePakStream.closeFd(srcFd)
            GtaDePakStream.closeFd(dstFd)
        }
        return target.uri
    }

    /**
     * Enable/disable mod: rename .pak <-> .pak.disabled.
     * Nama tujuan diputuskan NATIVE. Rename SAF murah — tanpa copy.
     * Fallback: copy via native + delete bila rename ditolak perangkat.
     */
    fun setEnabled(context: Context, game: GtaDeGame, mod: InstalledMod, enable: Boolean): Boolean {
        NativeLib.engineGuardEnforceForOp(NativeLib.OP_EDIT)
        val targetName = toggleFileName(mod.name, enable)
        val renamed = try {
            DocumentsContract.renameDocument(context.contentResolver, mod.uri, targetName)
        } catch (_: Throwable) {
            null
        }
        if (renamed != null) return true
        val folder = paksFolder(context, game) ?: return false
        val copy = folder.createFile("application/octet-stream", targetName) ?: return false
        val srcFd = GtaDePakStream.openReadFd(context, mod.uri)
        val dstFd = GtaDePakStream.openWriteFd(context, copy.uri)
        return try {
            val json = JSONObject(NativeLib.engineCopyFd(srcFd, dstFd, mod.size))
            if (!json.optBoolean("ok")) {
                runCatching { DocumentsContract.deleteDocument(context.contentResolver, copy.uri) }
                return false
            }
            DocumentsContract.deleteDocument(context.contentResolver, mod.uri)
            true
        } catch (_: Throwable) {
            runCatching { DocumentsContract.deleteDocument(context.contentResolver, copy.uri) }
            false
        } finally {
            GtaDePakStream.closeFd(srcFd)
            GtaDePakStream.closeFd(dstFd)
        }
    }

    /** Hapus mod terpasang. */
    fun delete(context: Context, mod: InstalledMod): Boolean {
        NativeLib.engineGuardEnforceForOp(NativeLib.OP_EDIT)
        return try {
            DocumentsContract.deleteDocument(context.contentResolver, mod.uri)
        } catch (_: Throwable) {
            false
        }
    }

    /**
     * Backup mod terpasang ke folder pilihan user (SAF tree).
     * Copy streaming via NATIVE. Mengembalikan Uri tujuan.
     */
    fun backup(
        context: Context,
        mod: InstalledMod,
        backupFolderUri: Uri,
        onProgress: ((copied: Long, total: Long) -> Unit)? = null,
    ): Uri {
        NativeLib.engineGuardEnforceForOp(NativeLib.OP_SAVE)
        val folder = DocumentFile.fromTreeUri(context, backupFolderUri)
            ?: error("Folder backup tidak bisa dibuka.")
        val existing = folder.findFile(mod.name)
        if (existing != null && existing.exists()) existing.delete()
        val target = folder.createFile("application/octet-stream", mod.name)
            ?: error("Tidak bisa membuat file backup ${mod.name}.")
        val srcFd = GtaDePakStream.openReadFd(context, mod.uri)
        val dstFd = GtaDePakStream.openWriteFd(context, target.uri)
        try {
            val json = JSONObject(NativeLib.engineCopyFd(srcFd, dstFd, mod.size))
            if (!json.optBoolean("ok")) {
                runCatching { DocumentsContract.deleteDocument(context.contentResolver, target.uri) }
                error(json.optString("error", "Backup gagal."))
            }
            onProgress?.invoke(mod.size, mod.size)
        } finally {
            GtaDePakStream.closeFd(srcFd)
            GtaDePakStream.closeFd(dstFd)
        }
        return target.uri
    }

    /** Nama folder paks yang harus dipilih user (untuk ditampilkan). */
    fun expectedPaksPath(game: GtaDeGame): String =
        "Android/data/${game.packageName}/paks/"
}
