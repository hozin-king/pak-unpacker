// gtade_games.cpp — tabel profil GTA DE (sumber kebenaran tunggal).
#include "gtade_games.h"

#include <cstdio>
#include <cstring>

namespace gtade {
namespace {

const GameProfile kGames[] = {
    {0, "GTA III — Definitive Edition", "GTA III DE",
     "com.rockstargames.gta3.de", "1.84.3", "5 Nov 2025",
     "https://play.google.com/store/apps/details?id=com.rockstargames.gta3.de"},
    {1, "GTA Vice City — Definitive Edition", "GTA VC DE",
     "com.rockstargames.gtavc.de", "1.90.0", "4 Sep 2025",
     "https://play.google.com/store/apps/details?id=com.rockstargames.gtavc.de"},
    {2, "GTA San Andreas — Definitive Edition", "GTA SA DE",
     "com.rockstargames.gtasa.de", "1.87.0", "4 Nov 2025",
     "https://play.google.com/store/apps/details?id=com.rockstargames.gtasa.de"},
};

} // namespace

const GameProfile* GameById(int id) {
    for (size_t i = 0; i < sizeof(kGames) / sizeof(kGames[0]); ++i) {
        if (kGames[i].id == id) return &kGames[i];
    }
    return nullptr;
}

const GameProfile* GameByPackage(const char* packageName) {
    if (!packageName) return nullptr;
    for (size_t i = 0; i < sizeof(kGames) / sizeof(kGames[0]); ++i) {
        if (strcmp(kGames[i].packageName, packageName) == 0) return &kGames[i];
    }
    return nullptr;
}

bool IsClassicPackage(const char* packageName) {
    if (!packageName) return false;
    for (size_t i = 0; i < sizeof(kGames) / sizeof(kGames[0]); ++i) {
        const char* de = kGames[i].packageName;
        const size_t len = strlen(de);
        // Paket Classic = paket DE tanpa akhiran ".de".
        if (len > 3 && strcmp(de + len - 3, ".de") == 0) {
            if (strlen(packageName) == len - 3 &&
                strncmp(packageName, de, len - 3) == 0) {
                return true;
            }
        }
    }
    return false;
}

bool IsDePackage(const char* packageName) {
    return GameByPackage(packageName) != nullptr;
}

int PaksRelativePath(const char* packageName, char* out, size_t outSize) {
    if (!GameByPackage(packageName)) return -1;
    const int n = snprintf(out, outSize, "Android/data/%s/paks/", packageName);
    return (n > 0 && (size_t)n < outSize) ? 0 : -1;
}

} // namespace gtade
