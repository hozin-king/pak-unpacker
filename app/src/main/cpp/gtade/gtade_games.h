#pragma once
// gtade_games.h — Profil game GTA DE di C++ (sumber kebenaran tunggal).
//
// Package name + versi DIVERIFIKASI dari listing Google Play
// (cek 11 Des 2026). Kotlin TIDAK menyimpan tabel ini — UI meminta
// profil dari sini lewat JNI. Classic (tanpa ".de") ditolak.
#include <cstddef>

namespace gtade {

struct GameProfile {
    int id;                    // 0 = III, 1 = VC, 2 = SA
    const char* displayName;
    const char* shortName;
    const char* packageName;   // paket DE resmi
    const char* supportedVersion;
    const char* updatedOn;
    const char* playStoreUrl;
};

// Profil berdasarkan id (0/1/2). nullptr bila id tidak dikenal.
const GameProfile* GameById(int id);

// Profil berdasarkan package name DE. nullptr bila bukan paket DE.
const GameProfile* GameByPackage(const char* packageName);

// True bila package adalah game Classic (BUKAN DE): sama dengan
// paket DE tanpa akhiran ".de". Mod .pak DE tidak jalan di Classic.
bool IsClassicPackage(const char* packageName);

// True bila package adalah salah satu paket DE resmi.
bool IsDePackage(const char* packageName);

// Folder mod: "Android/data/<package>/paks/". Mengembalikan 0 bila
// package adalah DE yang dikenal, selain itu -1.
int PaksRelativePath(const char* packageName, char* out, size_t outSize);

} // namespace gtade
