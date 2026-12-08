#pragma once
#include <cstdint>
#include <string>
#include <vector>

#define PAK_OK                  1
#define PAK_ERR_OPEN           -1
#define PAK_ERR_SMALL          -2
#define PAK_ERR_MAGIC          -3
#define PAK_ERR_INDEX_DECRYPT  -4
#define PAK_ERR_INDEX_HASH     -5
#define PAK_ERR_ENTRIES        -6
#define PAK_ERR_INDEX_ENTRIES  -7
#define PAK_ERR_TEXT_SECTION   -8
#define PAK_ERR_OUTDIR         -9
#define PAK_ERR_EXTRACT        -10
#define PAK_ERR_SETUP          -11
#define PAK_ERR_REPACK         -12

struct PakEntryInfo {
    std::string name;
    int64_t offset = 0;
    int64_t size = 0;
    int64_t compressedSize = 0;
    std::string hashHex;
    int compressionMethod = 0;
    int encrypted = 0;
    int encryptionFlag = 0;
    int encryptionKeyId = -1;
};

struct PakHeaderInfo {
    uint32_t version = 0;
    std::string mountPoint;
    uint32_t numEntries = 0;
    int64_t fileSize = 0;
    std::string gameId;
};

typedef void (*PakLogCallback)(int type, const char* msg);
void PakSetLogCallback(PakLogCallback cb);

int PakListEntries(const char* pakPath, PakHeaderInfo* outInfo,
                   std::vector<PakEntryInfo>* outEntries, std::string* outError);

int PakExtractAll(const char* pakPath, const char* outDir,
                  std::string* outExtractRoot, std::string* outError);

struct PakVerifyResult {
    std::string name;
    int status = 0;
};

const std::vector<PakVerifyResult>& PakGetVerifyResults();
const char* PakErrorString(int code);

// === REPACK / INJECT API ===
struct PakRepackConfig {
    int compressionMethod = 1;   // 0=none, 1=zlib (Zstd dihapus karena tidak ada source compress)
    int compressionLevel = 9;
    int encryptionFlag = 1;      
    int encryptionKeyId = 52;    
    int encryptionMode = 17;     
};

int PakRepackAll(const char* refPakPath, const char* injectDir,
                 const char* outPakPath, const PakRepackConfig* config,
                 std::string* outError);
