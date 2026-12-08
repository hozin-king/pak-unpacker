#pragma once
// Plain C++ API over the vendored PR-Pak-Tool engine (prpak/).
// ... (pertahankan komentar dan definisi error yang sudah ada) ...

// --- TAMBAHAN: REPACK / INJECT API ---
struct PakRepackConfig {
    int compressionMethod = 1; // 0=none, 1=zlib, 6=zstd
    int compressionLevel = 9;
    int encryptionFlag = 1;    // 1 = encrypted
    int encryptionKeyId = 52;  // Default SM4-52 salt
};

// Repack semua file dari injectDir ke outPakPath, menggunakan refPakPath 
// sebagai template untuk mount point, versi, dan parameter kriptografi.
int PakRepackAll(const char* refPakPath, const char* injectDir, const char* outPakPath,
                 const PakRepackConfig* config, std::string* outError);
