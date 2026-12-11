package com.hozinking.pakunpacker.gtade

/**
 * Catatan repack — FAIL-CLOSED, HANYA DOKUMENTASI, tanpa kode aktif.
 *
 * Kenapa file ini tidak berisi implementasi repack:
 * - Engine native sudah punya PakRepackAll / PakRepackConfig dan JNI
 *   Java_com_hozinking_pakunpacker_NativeLib_repackAll, tapi TIDAK
 *   di-wire ke Kotlin (tidak ada wrapper repackAll di NativeLib.kt).
 *   Sengaja begitu: konfigurasi native itu (compressionMethod 1=zlib,
 *   level 9, encryptionFlag 1, keyId 52, mode 17) berorientasi PUBGM,
 *   BELUM terverifikasi untuk GTA DE (UE4.26).
 * - Membuat JNI class baru dengan nama lain akan CRASH: nama symbol
 *   JNI harus persis Java_com_hozinking_pakunpacker_NativeLib_repackAll.
 *   Satu-satunya wiring yang aman adalah SATU BARIS di NativeLib.kt
 *   yang sudah ada:
 *
 *       external fun repackAll(pakPath: String, outDir: String): String
 *
 *   — dan itu pun TIDAK BOLEH diaktifkan tanpa verifikasi dulu.
 *
 * Peringatan versi .pak (wajib dibaca sebelum repack apa pun):
 * - Mod .pak lama (pre-1.112, sebelum Nov 2024) TIDAK LANGSUNG bisa
 *   dipakai di GTA DE terbaru — harus dikonversi dulu dengan
 *   "SA DE Pak Updater 1.1.1" (alat PC), bukan dengan repack buta.
 *   Repack buta terhadap pak lama = pak rusak / game crash.
 * - Membuat .pak mod sendiri yang benar butuh PC + Unreal Engine
 *   4.26 + UnrealPak (atau GTA DE Modding Utility / GTAModTools),
 *   lalu cook + repack di PC. Bukan dari HP.
 * - Stock GTA DE TIDAK memuat folder paks/ sendiri. Mod .pak baru
 *   aktif bila game dipatch Morphe ("Load pak mods"). Aplikasi ini
 *   TIDAK berisi Morphe dan TIDAK mem-patch game.
 *
 * Jadi: repack tetap DITUTUP di aplikasi ini sampai ada verifikasi
 * terpisah. File ini hanya catatan agar keputusan itu tidak hilang.
 *
 * Catatan guard: simbol JNI repackAll yang sudah ada tetap dijaga
 * fail-fast gate C++ (gtade_guard.cpp) di pak_jni.cpp, sama seperti
 * entry point native lain. Tidak ada jalur repack dari UI.
 */
object GtaDeRepackNotes {

    /** Teks peringatan yang ditampilkan di UI (Bahasa Indonesia). */
    const val WARNING_TEXT: String =
        "Repack TIDAK tersedia di aplikasi ini. " +
            "Mod .pak lama (sebelum update 1.112 / Nov 2024) harus dikonversi " +
            "dulu dengan SA DE Pak Updater 1.1.1 di PC — jangan repack buta. " +
            "Membuat .pak baru butuh PC + Unreal Engine 4.26 + UnrealPak."

    /** Pesan Morphe — syarat mutlak agar mod .pak aktif di game. */
    const val MORPHE_TEXT: String =
        "Penting: game GTA DE bawaan TIDAK memuat folder paks/ sendiri. " +
            "Mod .pak baru aktif bila game dipatch Morphe (\"Load pak mods\", " +
            "lihat morphe.software). Aplikasi ini hanya meng-install file " +
            "ke folder paks/ — patch gamenya terpisah."
}
