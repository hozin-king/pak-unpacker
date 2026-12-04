#pragma once
// Plain C++ API over the vendored PR-Pak-Tool engine (prpak/).
// No JNI types here, so the same code is testable on Linux with a
// small harness. The JNI layer (pak_jni.cpp) is a thin wrapper that
// converts these structs to JSON / Java calls.
//
// UNPACK ONLY. There is no pack/repack/write-back path anywhere.

#include <cstdint>
#include <string>
#include <vector>

// Error codes (negative). Mapped to Indonesian messages in Kotlin.
#define PAK_OK                  1
#define PAK_ERR_OPEN           -1  // file .pak tidak bisa dibuka
#define PAK_ERR_SMALL          -2  // file terlalu kecil, bukan .pak
#define PAK_ERR_MAGIC          -3  // magic tidak dikenal (bukan PUBG Mobile)
#define PAK_ERR_INDEX_DECRYPT  -4  // index gagal di-decrypt (kunci tidak cocok)
#define PAK_ERR_INDEX_HASH     -5  // hash index tidak cocok (file rusak)
#define PAK_ERR_ENTRIES        -6  // jumlah entri tidak valid
#define PAK_ERR_INDEX_ENTRIES  -7  // gagal membaca daftar entri
#define PAK_ERR_TEXT_SECTION   -8  // text section tidak ditemukan
#define PAK_ERR_OUTDIR         -9  // folder output tidak bisa dibuat
#define PAK_ERR_EXTRACT        -10 // ekstraksi gagal di tengah jalan
#define PAK_ERR_SETUP          -11 // gagal membaca footer .pak

struct PakEntryInfo {
    std::string name;           // full path inside the pak, e.g. ShadowTrackerExtra/Content/...
    int64_t offset = 0;         // byte offset of the entry's stored data in the .pak
    int64_t size = 0;           // uncompressed size
    int64_t compressedSize = 0; // stored size
    std::string hashHex;        // 20-byte entry Hash as 40 hex chars (SHA-1 of content)
    int compressionMethod = 0;  // 0=none, 1=zlib, 6=zstd, 7=oodle, 8=zstd-dict
    int encrypted = 0;          // 1 = block terenkripsi
    int encryptionFlag = 0;
    int encryptionKeyId = -1;
};

struct PakHeaderInfo {
    uint32_t version = 0;
    std::string mountPoint;     // e.g. ShadowTrackerExtra/
    uint32_t numEntries = 0;
    int64_t fileSize = 0;
    std::string gameId;         // PUBGM_GLOBAL / PUBGM_LITE / PUBGM_CN
};

// Log sink: receives every PRINT line from the engine (already
// formatted, with trailing "\n"). The JNI layer installs a callback
// that forwards to Java + logcat; without one, lines go to stdout
// (used by the Linux test harness).
typedef void (*PakLogCallback)(int type, const char* msg);
void PakSetLogCallback(PakLogCallback cb);

// Load the pak, decrypt + parse the index, resolve entry names.
// Returns PAK_OK and fills outInfo/outEntries, or a negative code
// (outError gets an English technical detail for the log; the UI
// shows its own Indonesian message per code).
int PakListEntries(const char* pakPath, PakHeaderInfo* outInfo,
                   std::vector<PakEntryInfo>* outEntries,
                   std::string* outError);

// Extract ALL entries. outDir must be a writable plain directory
// (the app passes its own cache dir). Extracted files land in
//   outDir/Output/Unpack/<pakname>_<uid>/
// and that absolute path is returned in outExtractRoot.
// Returns PAK_OK (all entries) or a negative code.
int PakExtractAll(const char* pakPath, const char* outDir,
                  std::string* outExtractRoot, std::string* outError);

// One stored-bytes SHA-1 check result, collected during extraction
// (see PakRecordVerify). status: 1 = cocok, 0 = tidak cocok, -1 = gagal baca.
struct PakVerifyResult {
    std::string name;
    int status = 0;
};

// Results of the last PakExtractAll call (cleared at its start).
const std::vector<PakVerifyResult>& PakGetVerifyResults();

// Human-readable English detail for an error code (for logs).
const char* PakErrorString(int code);
