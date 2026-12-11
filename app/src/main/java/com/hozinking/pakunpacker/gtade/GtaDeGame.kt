package com.hozinking.pakunpacker.gtade

import com.hozinking.pakunpacker.NativeLib
import org.json.JSONObject

/**
 * Profil game GTA Trilogy: The Definitive Edition (Android, resmi Rockstar).
 *
 * SUMBER KEBENARAN TUNGGAL ada di C++ (gtade_games.cpp) — Kotlin TIDAK
 * menyimpan tabel ini. Daftar di bawah dimuat dari native lewat JNI
 * saat pertama diakses; bila native lib tidak tersedia, error
 * (fail-closed, jangan pakai tabel cadangan di Kotlin).
 *
 * Nilai yang diverifikasi dari listing Google Play (cek 11 Des 2026,
 * hanya sebagai catatan audit — bukan logika):
 * - GTA III DE:        com.rockstargames.gta3.de   v1.84.3, update 5 Nov 2025
 * - GTA Vice City DE:  com.rockstargames.gtavc.de  v1.90.0, update 4 Sep 2025
 * - GTA San Andreas DE: com.rockstargames.gtasa.de v1.87.0, update 4 Nov 2025
 * Ketiganya: Android 11+, arm64-v8a, Unreal Engine 4.
 *
 * PENTING — bedakan dengan game Classic (bukan DE), yang package-nya
 * TANPA akhiran ".de". Mod .pak DE TIDAK jalan di game Classic, dan
 * sebaliknya. Keputusan Classic vs DE dibuat di C++
 * (gtade_games.cpp::IsClassicPackage), bukan di sini.
 */
class GtaDeGame private constructor(
    val id: String,
    val displayName: String,
    val shortName: String,
    val packageName: String,
    val supportedVersion: String,
    val updatedOn: String,
    val playStoreUrl: String,
) {
    /** Folder mod di dalam data game: Android/data/<package>/paks/ */
    val paksRelativePath: String
        get() = "Android/data/$packageName/paks/"

    /** Package game Classic (BUKAN DE). Dipakai hanya untuk tampilan. */
    val classicPackageName: String
        get() = packageName.removeSuffix(".de")

    companion object {
        /** Daftar game, dimuat dari C++ (gtade_games.cpp) saat pertama diakses. */
        val ALL: List<GtaDeGame> by lazy { loadFromNative() }

        val GTA_III: GtaDeGame get() = ALL[0]
        val GTA_VC: GtaDeGame get() = ALL[1]
        val GTA_SA: GtaDeGame get() = ALL[2]

        private val IDS = arrayOf("gta3", "gtavc", "gtasa")

        private fun loadFromNative(): List<GtaDeGame> {
            if (!NativeLib.isLoaded) {
                error("Native library unavailable — profil game GTA DE tidak bisa dimuat.")
            }
            return IDS.mapIndexed { index, id ->
                val json = JSONObject(NativeLib.gtaDeGameProfile(index))
                if (!json.optBoolean("ok")) {
                    error("Profil game GTA DE id=$index tidak tersedia dari native lib.")
                }
                GtaDeGame(
                    id = id,
                    displayName = json.getString("displayName"),
                    shortName = json.getString("shortName"),
                    packageName = json.getString("packageName"),
                    supportedVersion = json.getString("supportedVersion"),
                    updatedOn = json.getString("updatedOn"),
                    playStoreUrl = json.getString("playStoreUrl"),
                )
            }
        }

        fun byId(id: String): GtaDeGame? = ALL.firstOrNull { it.id == id }

        fun byPackage(packageName: String): GtaDeGame? =
            ALL.firstOrNull { it.packageName == packageName }

        /**
         * True kalau package ini adalah game Classic (tanpa ".de").
         * Keputusan dibuat di C++ — fungsi ini hanya memanggil tabel
         * yang sudah dimuat dari native (bukan tabel Kotlin sendiri).
         */
        fun isClassicPackage(packageName: String): Boolean =
            ALL.any { it.classicPackageName == packageName }
    }
}
