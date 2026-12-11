package com.hozinking.pakunpacker

/**
 * Kategori isi .pak GTA DE — dipakai penampil daftar utama (v1.4.0),
 * menggantikan kategori PUBGM (Gambar, Suara, Lua, dsb.) yang tidak
 * cocok untuk isi pak GTA DE (tekstur, model, audio, script, config,
 * data UE).
 *
 * Urutan pemeriksaan (seperti PubgPak.categoryOf):
 * 1. ekstensi tekstur / audio / script / config;
 * 2. jalur/nama model 3D — SEBELUM Data UE, karena aset mesh UE
 *    berakhiran .uexp/.uasset juga;
 * 3. ekstensi Data UE (.uasset/.uexp/.umap/dsb.);
 * 4. selainnya LAINNYA.
 */
enum class GtaDeCategory(val label: String, val shortCode: String, val colorRes: Int) {
    SEMUA("Semua", "ALL", R.color.istana_text),
    TEKSTUR("Tekstur", "TEX", R.color.cat_texture),
    MODEL("Model", "MDL", R.color.cat_model),
    AUDIO("Audio", "AUD", R.color.cat_audio),
    SCRIPT("Script", "SCR", R.color.cat_script),
    CONFIG("Config", "CFG", R.color.cat_config),
    DATA_UE("Data UE", "UE", R.color.istana_teal),
    LAINNYA("Lainnya", "•••", R.color.istana_muted),
}

object GtaDeCategoryOf {

    private val TEKSTUR_EXT = setOf(
        "png", "jpg", "jpeg", "tga", "dds", "bmp", "webp", "astc", "ktx", "exr", "hdr",
    )
    private val AUDIO_EXT = setOf("wav", "mp3", "ogg", "wma", "bnk", "pck", "wem", "flac")
    private val SCRIPT_EXT = setOf("lua", "cs", "cpp", "h", "py", "js", "asi", "dll")
    private val CONFIG_EXT = setOf(
        "ini", "cfg", "config", "json", "xml", "txt", "csv", "locres", "md", "log",
    )
    private val DATA_UE_EXT = setOf(
        "uasset", "uexp", "umap", "ubulk", "uptnl", "ushaderbytecode",
    )

    /** Segmen jalur (huruf kecil) yang menandakan aset 3D. */
    private val MODEL_SEGMENTS = setOf(
        "mesh", "meshes", "meshs",
        "model", "models",
        "character", "characters",
        "vehicle", "vehicles",
        "weapon", "weapons",
        "skeletalmesh", "staticmesh",
    )

    /** Awalan nama berkas mesh UE yang baku. */
    private val MODEL_PREFIXES = listOf("M_PROXY", "SK_", "SM_")

    private fun extensionOf(entryName: String): String {
        val fileName = entryName.substringAfterLast('/')
        val dot = fileName.lastIndexOf('.')
        if (dot < 0 || dot == fileName.length - 1) return ""
        return fileName.substring(dot + 1).lowercase()
    }

    fun categoryOf(entryName: String): GtaDeCategory {
        val ext = extensionOf(entryName)
        when (ext) {
            in TEKSTUR_EXT -> return GtaDeCategory.TEKSTUR
            in AUDIO_EXT -> return GtaDeCategory.AUDIO
            in SCRIPT_EXT -> return GtaDeCategory.SCRIPT
            in CONFIG_EXT -> return GtaDeCategory.CONFIG
        }
        val lower = entryName.lowercase()
        val segments = lower.split('/', '\\')
        if (segments.any { it in MODEL_SEGMENTS }) return GtaDeCategory.MODEL
        val fileNameUpper = entryName.substringAfterLast('/').uppercase()
        if (MODEL_PREFIXES.any { fileNameUpper.startsWith(it) }) {
            return GtaDeCategory.MODEL
        }
        if (ext in DATA_UE_EXT) return GtaDeCategory.DATA_UE
        return GtaDeCategory.LAINNYA
    }

    /**
     * Saring daftar entri: [query] = substring nama tanpa peduli huruf
     * besar/kecil (kosong = semua lolos), [category] SEMUA = semua
     * lolos; keduanya digabung AND. Urutan daftar asal dipertahankan.
     */
    fun filter(
        entries: List<PakEntryInfo>,
        query: String,
        category: GtaDeCategory,
    ): List<PakEntryInfo> {
        val q = query.trim().lowercase()
        return entries.filter { e ->
            (category == GtaDeCategory.SEMUA || categoryOf(e.name) == category) &&
                (q.isEmpty() || e.name.lowercase().contains(q))
        }
    }
}
