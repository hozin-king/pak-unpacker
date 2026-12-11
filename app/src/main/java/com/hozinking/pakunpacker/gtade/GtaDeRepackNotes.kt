package com.hozinking.pakunpacker.gtade

/**
 * Catatan repack — REPACK GTA DE SUDAH DIAKTIFKAN (v1.2.0).
 *
 * Repack GTA DE diimplementasikan di C++ (`gtade_repack.cpp`, format
 * Epic/UE4.26) dan di-wire ke Kotlin lewat `GtaDeRepack.kt` +
 * `NativeLib.gtaDeRepackList/Replace/Add/Remove`. Tab "Edit .pak" di
 * `GtaDeModActivity` adalah UI-nya.
 *
 * Yang TETAP DINONAKTIFKAN (v1.3.0, Single Engine) — BUKAN dihapus:
 * - JNI `repackAll` lama di `pak_jni.cpp` (`PakRepackAll`) — itu
 *   menulis footer PUBGM (magic 0x506E0406) + enkripsi SM4, format
 *   yang SALAH untuk GTA DE. Sejak v1.3.0 fungsinya mengembalikan
 *   error dan TIDAK memanggil PakRepackAll; implementasi
 *   PakRepackAll di engine.cpp tetap ada sebagai backup di repo,
 *   tidak dihapus. Repack GTA DE hanya lewat Single Engine
 *   (engineRepackReplace/Add/Remove).
 * - Repack GTA DE di-wire ke Kotlin lewat `GtaDeRepack.kt` +
 *   `SingleEngine` (v1.3.0, sebelumnya `NativeLib.gtaDeRepack*` —
 *   fungsi lama itu tetap ada di NativeLib.kt sebagai backup).
 *
 * Batasan repack GTA DE (lihat DESIGN-GTA-DE.md §8):
 * - Pak Epic standar versi 8..11 (GTA DE = versi 11, UE 4.26).
 *   Pak dengan index terenkripsi butuh kunci AES-256 (v1.4.0:
 *   dialog kunci + auto-simpan ke SQL); entri terenkripsi per-entri
 *   ditolak.
 * - Versi pak, mount point, GUID, dan daftar metode kompresi
 *   dipertahankan dari pak sumber.
 * - File pengganti: metode asli None -> mentah; Zlib -> zlib
 *   level 6 blok 64 KB independen; Zstd/Oodle -> disimpan mentah
 *   (None) dengan warning (zstd di repo ini hanya decompress,
 *   Oodle dilarang).
 * - .pak hasil SELALU diverifikasi di C++ (parse ulang + SHA-1)
 *   sebelum sukses dilaporkan — tapi itu verifikasi internal.
 *   SEBELUM dipakai di game, verifikasi dulu dengan UnrealPak di
 *   PC terhadap .pak GTA DE asli (lihat DESIGN-GTA-DE.md §8).
 *
 * Peringatan versi .pak (wajib dibaca sebelum repack apa pun):
 * - Mod .pak lama (pre-1.112, sebelum Nov 2024) TIDAK LANGSUNG bisa
 *   dipakai di GTA DE terbaru — harus dikonversi dulu dengan
 *   "SA DE Pak Updater 1.1.1" (alat PC), bukan dengan repack buta.
 *   Repack buta terhadap pak lama = pak rusak / game crash.
 * - Stock GTA DE TIDAK memuat folder paks/ sendiri. Mod .pak baru
 *   aktif bila game dipatch Morphe ("Load pak mods"). Aplikasi ini
 *   TIDAK berisi Morphe dan TIDAK mem-patch game.
 */
object GtaDeRepackNotes {

    /** Teks peringatan yang ditampilkan di UI (Bahasa Indonesia). */
    const val WARNING_TEXT: String =
        "Repack GTA DE aktif (format Epic/UE4.26, versi pak dipertahankan). " +
            "Mod .pak lama (sebelum update 1.112 / Nov 2024) harus dikonversi " +
            "dulu dengan SA DE Pak Updater 1.1.1 di PC — jangan repack buta. " +
            "Verifikasi .pak hasil dengan UnrealPak di PC sebelum dipakai di game."

    /** Pesan Morphe — syarat mutlak agar mod .pak aktif di game. */
    const val MORPHE_TEXT: String =
        "Penting: game GTA DE bawaan TIDAK memuat folder paks/ sendiri. " +
            "Mod .pak baru aktif bila game dipatch Morphe (\"Load pak mods\", " +
            "lihat morphe.software). Aplikasi ini hanya meng-install file " +
            "ke folder paks/ — patch gamenya terpisah."
}
