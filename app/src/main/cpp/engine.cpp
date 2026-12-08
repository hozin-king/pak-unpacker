// Engine wrapper over vendored PR-Pak-Tool (prpak/) — unpack + repack.
#include "engine.h"

#include "prpak/pch.h"
#include "prpak/EntryPoint/Handler/Stucture.h"
#include "prpak/Unpacker/UnPacker.h"
#include "prpak/include/SM4/SM4.h"

#include <cstdio>
#include <cstring>
#include <unistd.h>
#include <limits.h>
#include <zlib.h>
#include <zstd.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <filesystem>
#include <fstream>
#include <algorithm>
#include <unordered_map>

namespace fs = std::filesystem;

bool bShowLogs = true;
static PakLogCallback g_logCallback = nullptr;
void PakSetLogCallback(PakLogCallback cb) { g_logCallback = cb; }

static std::vector<PakVerifyResult> g_verifyResults;
void PakRecordVerify(const char* name, int status) {
    PakVerifyResult r;
    r.name = name ? name : "";
    r.status = status;
    g_verifyResults.push_back(r);
}
const std::vector<PakVerifyResult>& PakGetVerifyResults() { return g_verifyResults; }

void PakLogSink(int, const char* msg) {
    if (g_logCallback) { g_logCallback(0, msg); return; }
    fputs(msg, stdout); fflush(stdout);
}

const char* PakErrorString(int code) {
    switch (code) {
        case PAK_OK:                 return "OK";
        case PAK_ERR_OPEN:           return "cannot open pak file";
        case PAK_ERR_SMALL:          return "file too small to be a pak";
        case PAK_ERR_MAGIC:          return "unknown magic, not a PUBG Mobile pak";
        case PAK_ERR_INDEX_DECRYPT:  return "index decryption failed";
        case PAK_ERR_INDEX_HASH:     return "index hash mismatch (corrupt file)";
        case PAK_ERR_ENTRIES:        return "invalid entry count";
        case PAK_ERR_INDEX_ENTRIES:  return "failed to read index entries";
        case PAK_ERR_TEXT_SECTION:   return "text section not found";
        case PAK_ERR_OUTDIR:         return "cannot create output directory";
        case PAK_ERR_EXTRACT:        return "extraction failed";
        case PAK_ERR_SETUP:          return "failed to read pak footer";
        case PAK_ERR_REPACK:         return "repack failed";
        default:                     return "unknown error";
    }
}

static const char* GameIdName(GameID id) {
    switch (id) {
        case GameID::PUBGM_GLOBAL: return "PUBGM_GLOBAL";
        case GameID::PUBGM_LITE:   return "PUBGM_LITE";
        case GameID::PUBGM_CN:     return "PUBGM_CN";
        default:                   return "NONE";
    }
}

static std::string ToHex(const uint8_t* data, size_t len) {
    static const char* kHex = "0123456789abcdef";
    std::string out; out.reserve(len * 2);
    for (size_t i = 0; i < len; i++) {
        out.push_back(kHex[(data[i] >> 4) & 0xF]);
        out.push_back(kHex[data[i] & 0xF]);
    }
    return out;
}

static int LoadPakInternal(FILE* pakFile, PakLoadData* loadData, std::string* outError) {
    PakManager* mgr = loadData->_PakManager;
    if (!mgr) return PAK_ERR_SETUP;
    int st = mgr->Setup(pakFile);
    if (st != 1) {
        if (outError) *outError = "Setup failed";
        return (st == -3) ? PAK_ERR_SMALL : PAK_ERR_SETUP;
    }
    PakInfoHeader* header = &mgr->GetPakFileInfo()->Header;
    GameID gameId = Offsets::GetGameID(header->Magic);
    if (gameId == GameID::NONE) {
        if (outError) *outError = "Unknown magic";
        return PAK_ERR_MAGIC;
    }
    mgr->GetGameID() = gameId;
    PRINT(PrintType_INFO, "Pak Version: %u", header->Version);
    if (header->Version > (uint32_t)PakFile_Version::BlockDynEncryption)
        PRINT(PrintType_WARNING, "Unknown pak version %u", header->Version);
    Offsets::Init(gameId, header->Version);
    if (mgr->InitIndexInfo() != 1) {
        if (outError) *outError = "InitIndexInfo failed";
        return PAK_ERR_INDEX_DECRYPT;
    }
    int idxStatus = mgr->GetIndexData(&loadData->IndexData);
    if (idxStatus != 1 || loadData->IndexData.size() <= 0) {
        if (idxStatus == -3 && gameId == GameID::PUBGM_GLOBAL) {
            gameId = GameID::PUBGM_LITE;
            mgr->GetGameID() = gameId;
            Offsets::Init(gameId, header->Version);
            PRINT(PrintType_INFO, "Retrying AS GameID: PUBGM_LITE");
            idxStatus = mgr->GetIndexData(&loadData->IndexData);
        }
        if (idxStatus != 1 || loadData->IndexData.size() <= 0) {
            if (outError) *outError = "GetIndexData failed";
            return PAK_ERR_INDEX_DECRYPT;
        }
    }
    if (mgr->ValidateIndexHash(&loadData->IndexData) != 1) {
        loadData->IndexData.clear();
        if (outError) *outError = "Index hash mismatch";
        return PAK_ERR_INDEX_HASH;
    }
    loadData->IndexHeader = {};
    if (loadData->IndexHeader.Parse(&loadData->IndexData) != 1 ||
        loadData->IndexData.size() <= 0 ||
        loadData->IndexHeader.NumEntries < 1 ||
        loadData->IndexHeader.NumEntries > 1000 * 1000) {
        if (outError) *outError = "Invalid index header / entry count";
        return PAK_ERR_ENTRIES;
    }
    int64_t entryEnd = mgr->GetIndexEntries(&loadData->IndexEntries, &loadData->IndexHeader,
                                             loadData->IndexData.size());
    if (entryEnd <= 0 || (uint64_t)entryEnd > loadData->IndexData.size()) {
        if (outError) *outError = "GetIndexEntries failed";
        return PAK_ERR_INDEX_ENTRIES;
    }
    loadData->TextSection = nullptr;
    loadData->TextSectionSize = 0;
    if (Offsets::Game_ID == GameID::PUBGM_CN ||
        header->Version >= (int)PakFile_Version::IndexTextSection) {
        loadData->TextSection = mgr->GetTextSection(
            loadData->IndexHeader.FileEntryList + entryEnd, &loadData->IndexData,
            &loadData->TextSectionSize);
        if (loadData->TextSection == nullptr) {
            if (outError) *outError = "GetTextSection failed";
            return PAK_ERR_TEXT_SECTION;
        }
    }
    return PAK_OK;
}

static bool CollectEntryNames(PakManager* mgr, PakLoadData* loadData,
                              std::vector<PakEntryInfo>* out) {
    out->clear();
    out->reserve(loadData->IndexHeader.NumEntries);
    C_Array<char> tmpName;
    tmpName.reserve(512);
    if (!tmpName.data()) return false;
    auto pushOne = [&](PakFileInfo* fi) {
        PakEntryInfo info;
        info.name = tmpName.data();
        info.offset = fi->entry.Offset;
        info.size = fi->entry.Size;
        info.compressedSize = (int64_t)fi->entry.CompressedSize;
        info.hashHex = ToHex(fi->entry.Hash, sizeof(fi->entry.Hash));
        info.compressionMethod = fi->entry.CompressionMethod;
        info.encrypted = fi->entry.bEncrypted;
        info.encryptionFlag = (int)fi->entry.EncryptionFlag;
        info.encryptionKeyId = fi->entry.EncryptionKeyID;
        out->push_back(info);
    };
    if (loadData->TextSection != nullptr) {
        if (loadData->TextSectionSize < sizeof(uint64_t)) return false;
        uint8_t* textSection = loadData->TextSection;
        uint64_t totalDirCount = Utils::Memory::ReadBuffer<uint64_t>(textSection);
        textSection += sizeof(totalDirCount);
        const int64_t textSize = (int64_t)loadData->TextSectionSize - (int64_t)sizeof(uint64_t);
        FileData dataFileInfo;
        EntryDirInfo dirInfo = {};
        int64_t dirIndex = 0, pos = 0;
        while (dirIndex++ < (int64_t)totalDirCount) {
            size_t remaining = pos < textSize ? (size_t)(textSize - pos) : 0;
            if (remaining < sizeof(int32_t)) break;
            int64_t blockSize = dirInfo.Parse(textSection + pos, remaining);
            if (blockSize <= 0 || blockSize > (int64_t)remaining) break;
            pos += blockSize;
            if (dirInfo.FileCount < 0) break;
            for (size_t f = 0; f < (size_t)dirInfo.FileCount; f++) {
                remaining = pos < textSize ? (size_t)(textSize - pos) : 0;
                if (remaining < sizeof(int32_t)) break;
                blockSize = dataFileInfo.Parse(textSection + pos,
                                               &mgr->GetPakFileInfo()->Header, remaining);
                if (blockSize <= 0 || blockSize > (int64_t)remaining) break;
                pos += blockSize;
                if (dataFileInfo.DataIndex < 0 ||
                    (uint32_t)dataFileInfo.DataIndex >= loadData->IndexHeader.NumEntries)
                    continue;
                PakFileInfo* fi = &loadData->IndexEntries.data()[dataFileInfo.DataIndex];
                fi->FileMeta = dataFileInfo;
                snprintf(tmpName.data(), tmpName.capacity(), "%s%s%s",
                         loadData->IndexHeader.bIsMiniPak ? loadData->IndexHeader.MountPoint : "",
                         (dirInfo.NameLength > 0) ? dirInfo.Name : "",
                         fi->FileMeta.Name);
                fi->FileMeta.Name = tmpName.data();
                pushOne(fi);
            }
        }
    } else {
        for (size_t i = 0; i < loadData->IndexEntries.size(); i++) {
            PakFileInfo* fi = &loadData->IndexEntries.data()[i];
            fi->FileMeta.DataIndex = (int32_t)i;
            snprintf(tmpName.data(), tmpName.capacity(), "%s%s%s",
                     loadData->IndexHeader.bIsMiniPak ? loadData->IndexHeader.MountPoint : "",
                     "", fi->FileMeta.Name ? fi->FileMeta.Name : "");
            fi->FileMeta.Name = tmpName.data();
            pushOne(fi);
        }
    }
    tmpName.clear();
    return true;
}

int PakListEntries(const char* pakPath, PakHeaderInfo* outInfo,
                   std::vector<PakEntryInfo>* outEntries,
                   std::string* outError) {
    FILE* f = Utils::IO::_OpenFile(pakPath, "rb");
    if (!f) { if (outError) *outError = "fopen failed"; return PAK_ERR_OPEN; }
    PakLoadData loadData(new PakManager());
    int st = LoadPakInternal(f, &loadData, outError);
    if (st == PAK_OK && outInfo) {
        PakInfoHeader* h = &loadData._PakManager->GetPakFileInfo()->Header;
        outInfo->version = h->Version;
        outInfo->numEntries = loadData.IndexHeader.NumEntries;
        outInfo->fileSize = loadData._PakManager->GetSize();
        outInfo->gameId = GameIdName(loadData._PakManager->GetGameID());
        if (loadData.IndexHeader.MountPoint && loadData.IndexHeader.MountPointLength > 1)
            outInfo->mountPoint.assign(loadData.IndexHeader.MountPoint,
                                       loadData.IndexHeader.MountPointLength - 1);
    }
    if (st == PAK_OK && outEntries) {
        if (!CollectEntryNames(loadData._PakManager, &loadData, outEntries)) {
            if (outError) *outError = "CollectEntryNames failed";
            st = PAK_ERR_INDEX_ENTRIES;
        }
    }
    delete loadData._PakManager;
    Utils::IO::_CloseFile(f);
    return st;
}

int PakExtractAll(const char* pakPath, const char* outDir,
                  std::string* outExtractRoot, std::string* outError) {
    g_verifyResults.clear();
    char savedCwd[PATH_MAX];
    if (!getcwd(savedCwd, sizeof(savedCwd))) savedCwd[0] = '\0';
    std::string outDirSlash = std::string(outDir) + "/";
    if (!Utils::IO::CreateDirRecusive(outDirSlash.c_str(), '/') ||
        Utils::IO::ChangeWorkingDir(outDir) != 1) {
        if (outError) *outError = "cannot create/change to output dir";
        return PAK_ERR_OUTDIR;
    }
    FILE* f = Utils::IO::_OpenFile(pakPath, "rb");
    if (!f) {
        if (savedCwd[0]) chdir(savedCwd);
        if (outError) *outError = "fopen failed";
        return PAK_ERR_OPEN;
    }
    PakLoadData loadData(new PakManager());
    int st = LoadPakInternal(f, &loadData, outError);
    if (st == PAK_OK) {
        char* baseName = (char*)Utils::Memory::AllocMem(Utils::Text::GetStringLength(pakPath) + 1);
        if (!baseName) {
            if (outError) *outError = "out of memory";
            delete loadData._PakManager;
            Utils::IO::_CloseFile(f);
            if (savedCwd[0]) chdir(savedCwd);
            return PAK_ERR_EXTRACT;
        }
        Utils::IO::GetFileNameWithoutExt(pakPath, baseName);
        loadData._PakFileName = baseName;
        int unpackStatus = UnPacker::Start(&loadData);
        Utils::Memory::FreeMem(baseName);
        if (unpackStatus != 1) {
            if (outError) *outError = "UnPacker failed";
            st = PAK_ERR_EXTRACT;
        } else if (outExtractRoot) {
            PakInfoHeader* h = &loadData._PakManager->GetPakFileInfo()->Header;
            uint64_t uid = h->IndexOffset ^ h->IndexSize;
            char base2[512];
            Utils::IO::GetFileNameWithoutExt(pakPath, base2);
            char rel[1024];
            snprintf(rel, sizeof(rel), "%s/Output/Unpack/%s_%10llu/", outDir, base2,
                     (unsigned long long)(uid ^ 0x41676B07));
            *outExtractRoot = rel;
        }
    }
    delete loadData._PakManager;
    Utils::IO::_CloseFile(f);
    if (savedCwd[0]) chdir(savedCwd);
    return st;
}

// ============================================================================
// === REPACK / INJECT IMPLEMENTATION (CatCryp port) ==========================
// ============================================================================

static const uint8_t RSA_MOD_BYTES[256] = {
    0xCB,0xE8,0xB9,0xF2,0x50,0x40,0x50,0xEF,0x98,0x31,0xB7,0x19,0xE9,0xA6,0x24,0x9A,
    0x6D,0x23,0x85,0x05,0xAD,0xE9,0x09,0xBD,0xE7,0x8C,0x18,0x0D,0xED,0x60,0x72,0xA0,
    0xC3,0x34,0x7B,0x8A,0xF4,0x78,0x0E,0x1F,0x21,0x2D,0x95,0x2D,0x82,0xD4,0xBF,0x7F,
    0x23,0x3C,0x1E,0xCA,0x49,0x9E,0x1F,0x9D,0x9A,0x85,0xB4,0xFA,0xD7,0x59,0xF5,0x4B,
    0xA0,0xBC,0x16,0x66,0xC5,0xDE,0x41,0x1E,0xA9,0xE4,0xB2,0x37,0x44,0x25,0xDD,0x6C,
    0x6F,0x54,0x33,0x3B,0xBC,0x8F,0x26,0x10,0xFE,0x60,0x63,0xE4,0xD0,0xD6,0xC2,0x1A,
    0x67,0x1A,0x8F,0x7C,0x37,0x40,0x55,0x5E,0x5D,0xC0,0x6D,0x4E,0x16,0x91,0xC4,0x56,
    0xDB,0x41,0x16,0xC0,0xC0,0x12,0xBF,0x7B,0x20,0x6E,0x83,0x11,0xAA,0xAE,0xC6,0x89,
    0x95,0x2B,0xF8,0x04,0xEF,0x63,0x8F,0x09,0xD5,0x82,0x2B,0x41,0x17,0xB1,0x14,0x20,
    0x8F,0x14,0xDE,0xB4,0x59,0xE8,0x0C,0xB7,0x70,0xE5,0xB0,0xD7,0x97,0x8E,0x21,0xF5,
    0xE6,0xCE,0xD4,0x99,0x9D,0x35,0x83,0x10,0x82,0x21,0xA7,0xAB,0x28,0xB9,0x60,0x27,
    0x7A,0xDB,0x56,0x90,0xA3,0x32,0x78,0x40,0x19,0xD9,0xC1,0x95,0xBE,0x4E,0xA9,0xEA,
    0x0A,0x09,0x45,0x90,0x10,0xF2,0x36,0x46,0x5D,0xE0,0xD5,0x9C,0x3E,0xF7,0x32,0x4E,
    0x95,0x4E,0x11,0x18,0xD9,0x3E,0xE1,0x9F,0x29,0x97,0x60,0xC2,0xCD,0xB9,0x63,0xCE,
    0x87,0x97,0x3E,0xA5,0xEC,0xC9,0xBB,0xE8,0x1C,0x27,0xD4,0xC7,0xC8,0x57,0x2A,0xC0,
    0x7E,0x9B,0xCE,0xAC,0x9B,0xD7,0x2A,0xB7,0xA5,0x6A,0x3C,0x0A,0xD7,0x36,0xAB,0xCE,0x40
};

static std::vector<uint8_t> rsa_ex_le(const std::vector<uint8_t>& sig,
                                       const std::vector<uint8_t>& mod) {
    std::vector<uint8_t> sig_be(sig.rbegin(), sig.rend());
    std::vector<uint8_t> mod_be(mod.rbegin(), mod.rend());
    BIGNUM *c = BN_new(), *n = BN_new(), *e = BN_new(), *m = BN_new();
    BN_bin2bn(sig_be.data(), sig_be.size(), c);
    BN_bin2bn(mod_be.data(), mod_be.size(), n);
    BN_set_word(e, 65537);
    BN_CTX *ctx = BN_CTX_new();
    BN_mod_exp(m, c, e, n, ctx);
    int len = BN_num_bytes(m);
    std::vector<uint8_t> out_be(len);
    BN_bn2bin(m, out_be.data());
    std::vector<uint8_t> out(out_be.rbegin(), out_be.rend());
    BN_free(c); BN_free(n); BN_free(e); BN_free(m); BN_CTX_free(ctx);
    return out;
}

static std::vector<uint8_t> sha1_bytes(const std::vector<uint8_t>& data) {
    std::vector<uint8_t> h(SHA_DIGEST_LENGTH);
    SHA1(data.data(), data.size(), h.data());
    return h;
}

static std::vector<uint8_t> sha1_bytes(const std::string& s) {
    std::vector<uint8_t> v(s.begin(), s.end());
    return sha1_bytes(v);
}

static std::vector<uint8_t> hh(const std::vector<uint8_t>& b, size_t n) {
    std::vector<uint8_t> o;
    while (o.size() < n) {
        auto h = sha1_bytes(b);
        o.insert(o.end(), h.begin(), h.end());
    }
    o.resize(n);
    return o;
}

static std::vector<uint8_t> xx(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
    std::vector<uint8_t> o(a.size());
    for (size_t i = 0; i < a.size() && i < b.size(); ++i) o[i] = a[i] ^ b[i];
    return o;
}

static std::vector<uint8_t> p4(const std::vector<uint8_t>& d) {
    size_t r = 4 - (d.size() % 4);
    if (r == 4) return d;
    std::vector<uint8_t> out = d;
    out.insert(out.end(), r, 0);
    return out;
}

static std::vector<uint8_t> meow(std::vector<uint8_t> buf) {
    if (buf.size() < 43) return {};
    std::vector<uint8_t> x1(buf.begin() + 1, buf.begin() + 21);
    std::vector<uint8_t> x2(buf.begin() + 21, buf.end());
    x1 = xx(x1, hh(x2, x1.size()));
    x2 = xx(x2, hh(x1, x2.size()));
    std::vector<uint8_t> p1(x2.begin(), x2.begin() + 20);
    std::vector<uint8_t> m(x2.begin() + 20, x2.end());
    std::vector<uint8_t> zero20(20, 0);
    auto shazero = sha1_bytes(zero20);
    auto shaempty = sha1_bytes(std::vector<uint8_t>{});
    if (p1 != shazero && p1 != shaempty) return {};
    size_t sk = 0;
    for (size_t i = 0; i < m.size(); ++i) if (m[i] != 0) { sk = i; break; }
    if (sk >= m.size()) sk = m.size() > 0 ? m.size() - 1 : 0;
    return std::vector<uint8_t>(m.begin() + sk, m.end());
}

static bool extract_aes_keys(const std::vector<uint8_t>& packed_key,
                              const std::vector<uint8_t>& packed_iv,
                              std::vector<uint8_t>& out_key,
                              std::vector<uint8_t>& out_iv) {
    std::vector<uint8_t> mod(RSA_MOD_BYTES, RSA_MOD_BYTES + 256);
    std::vector<uint8_t> key_raw = rsa_ex_le(packed_key, mod);
    std::vector<uint8_t> iv_raw  = rsa_ex_le(packed_iv, mod);
    std::vector<uint8_t> uk = meow(p4(key_raw));
    std::vector<uint8_t> ui = meow(p4(iv_raw));
    if (uk.size() >= 32 && ui.size() >= 16) {
        out_key.assign(uk.end() - 32, uk.end());
        out_iv.assign(ui.end() - 16, ui.end());
        return true;
    }
    return false;
}

static std::vector<uint8_t> aes_enc_cbc(const std::vector<uint8_t>& pt,
                                         const std::vector<uint8_t>& key,
                                         const std::vector<uint8_t>& iv) {
    std::vector<uint8_t> padded = pt;
    uint8_t pad = 16 - (padded.size() % 16);
    padded.insert(padded.end(), pad, pad);
    std::vector<uint8_t> out(padded.size());
    int outLen = 0, finalLen = 0;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, key.data(), iv.data());
    EVP_EncryptUpdate(ctx, out.data(), &outLen, padded.data(), padded.size());
    EVP_EncryptFinal_ex(ctx, out.data() + outLen, &finalLen);
    EVP_CIPHER_CTX_free(ctx);
    out.resize(outLen + finalLen);
    return out;
}

static const std::string SM4_GLOBAL_SEED = "48ea7d82db9995f2";
static const std::string SM4_LITE_SALT   = "Q0hVTKey$nq*3ZFlQCiA";
static const std::string SM4_S2 = "Q0hVTKey$as*1ZFlQCiA";
static const std::string SM4_S4 = "eb691efea914241317a8";

static const std::unordered_map<int, std::string> DYN_SALTS = {
    {0,"edbcba1dc6b11068b44a"},{1,"4fdf06dd5830dea4a927"},{2,"92bd3c6ca58d471b03df"},
    {3,"5267814520c2b1904294"},{4,"f31085d8cefbf7e4adaf"},{5,"589df0f2a3203ef9b9cc"},
    {6,"354d3b38e8e518477d8c"},{7,"b57b1eeeed9d590e4692"},{8,"2cbdd9c8cc6d20867fa2"},
    {9,"d47158ca2923a75af7ef"},{10,"2a1138b5e375c7c9101a"},{11,"c9347da5d7111fe9f1d9"},
    {12,"8e74503f8a94724dbb08"},{13,"0259d21abd4adf59ca05"},{14,"18ca7d8e7b13f4760404"},
    {15,"e9528dbafe091b886af5"},{16,"d6860287a330f9a92210"},{17,"751a5feeb49616d1cceb"},
    {18,"6955d9dfab070681d752"},{19,"068b4cfc607fa13a1ffb"},{20,"4fb7a2e36b9d156b79f8"},
    {21,"44e497e008d6789f2dbf"},{22,"0dc887496bb94080f2c4"},{23,"032a5c6c206b96db376a"},
    {24,"e4bb6ceb363e5841d946"},{25,"06d780b85eade141e5fd"},{26,"a6a915cd11add12a94e9"},
    {27,"5967e403b057bc02a8a9"},{28,"87bae21ce1a1631ad6c9"},{29,"14f8efdb5552af690d44"},
    {30,"9477ecd3fee28c7d2a34"},{31,"b4ecef20999b7ccb205e"},{32,"ec7c6575fc2a54caeb0d"},
    {33,"afa22d65c9f5a95f0f73"},{34,"e5901d4631734da09feb"},{35,"e31c6f4e994cb4330504"},
    {36,"df473da3aa9b5704ce73"},{42,"56eed0401753d9e5ee86"}
};

static const std::vector<std::string> STATIC_SALTS = {
    "xG2qW5lP7lV2iN5fN5pG","xT1cJ6dL5wC0kK1rB4dK","qC4jS5bZ6fL5xE6nD4zA",
    "gD4jQ2aL3bS3lC3xT0iW","xU1yQ8wE9zY3gZ3bT5aE","uQ3cO2dX7xY4xU7gH7iS",
    "gW1fR0jK6wQ4oN0oK1kZ","aJ4pV7iZ7pU4wP2aC2cZ","cX6jT3cM2oT3vK0kJ1qN",
    "iT2vS0cS6yT6cZ1sE1lO","hM1pH9iY8wM9hT4lN5uJ","kG6bC8jK0fL0dE4sH4mL",
    "dB6lB3vE0eZ8wM8rI0aC","tP7sP7nI9rA2vQ4cV5yQ","aT0cL1yN4pT3sZ7eM2vY",
    "uV6fU8fC9zN3mP5dH8mN","rT6aQ6oZ1yM0gO5tO1aN","jU5bH7lQ0fM9hK2kI0oF",
    "iQ0eM0mJ7uT0kV6kL5zY","wD2rP3lP9xF4mE1eC5jS","rG0lR2rZ5vM6mW5lM1rR",
    "fO3kW1fE6eD0pU1kY7xK"
};

static std::vector<uint8_t> derive_sm4_key(const std::string& stem, int em, int kid) {
    std::string seed;
    if (em == 17) { // EM_SM4
        if ((kid & 0xFF000000) == 0x01000000) {
            int idx = kid & 0xFFFFFF;
            auto it = DYN_SALTS.find(idx);
            seed = (it != DYN_SALTS.end()) ? it->second : SM4_GLOBAL_SEED;
        } else {
            seed = SM4_GLOBAL_SEED;
        }
    } else if (em == 18) { // EM_LITE
        seed = stem + SM4_LITE_SALT;
    } else if (em >= 31 && em < 31 + (int)STATIC_SALTS.size()) {
        seed = stem + STATIC_SALTS[em - 31] + std::to_string(em);
    } else if (em == 52) {
        seed = stem + "fO3kW1fE6eD0pU1kY7xK52";
    } else if (em == 50) {
        seed = stem + "wD2rP3lP9xF4mE1eC5jS50";
    } else if (em == 2) {
        seed = stem + SM4_S2;
    } else if (em == 4) {
        seed = stem + SM4_S4;
    } else {
        seed = stem + SM4_GLOBAL_SEED;
    }
    auto h = sha1_bytes(seed);
    return std::vector<uint8_t>(h.begin(), h.begin() + 16);
}

static std::vector<uint8_t> sm4_encrypt(const std::vector<uint8_t>& in,
                                         const std::vector<uint8_t>& key) {
    std::vector<uint8_t> padded = in;
    size_t pad = 16 - (padded.size() % 16);
    padded.insert(padded.end(), pad, 0);
    std::vector<uint8_t> out(padded.size());
    // Panggil SM4 ECB dari prpak. Signature: SM4_Encrypt(data, len, key)
    // Sesuaikan jika header prpak berbeda.
    extern void SM4_Encrypt(const uint8_t* in, size_t len, const uint8_t* key, uint8_t* out);
    SM4_Encrypt(padded.data(), padded.size(), key.data(), out.data());
    return out;
}

static std::vector<uint8_t> compress_data(const std::vector<uint8_t>& in,
                                           int method, int level) {
    if (method == 0) return in;
    if (method == 1) {
        uLongf outLen = compressBound(in.size());
        std::vector<uint8_t> out(outLen);
        if (compress2(out.data(), &outLen, in.data(), in.size(), level) == Z_OK) {
            out.resize(outLen); return out;
        }
    } else if (method == 6 || method == 8) {
        size_t outLen = ZSTD_compressBound(in.size());
        std::vector<uint8_t> out(outLen);
        size_t cSize = ZSTD_compress(out.data(), outLen, in.data(), in.size(), level);
        if (!ZSTD_isError(cSize)) { out.resize(cSize); return out; }
    }
    return in;
}

int PakRepackAll(const char* refPakPath, const char* injectDir,
                 const char* outPakPath, const PakRepackConfig* config,
                 std::string* outError) {
    if (!config) return PAK_ERR_SETUP;
    FILE* refFile = Utils::IO::_OpenFile(refPakPath, "rb");
    if (!refFile) { if (outError) *outError = "Cannot open reference pak"; return PAK_ERR_OPEN; }
    PakLoadData loadData(new PakManager());
    int st = LoadPakInternal(refFile, &loadData, outError);
    if (st != PAK_OK) {
        delete loadData._PakManager;
        Utils::IO::_CloseFile(refFile);
        return st;
    }
    std::string mountPoint = loadData.IndexHeader.bIsMiniPak ? loadData.IndexHeader.MountPoint : "";
    uint32_t version = loadData._PakManager->GetPakFileInfo()->Header.Version;
    std::ofstream out(outPakPath, std::ios::binary);
    if (!out.is_open()) {
        if (outError) *outError = "Cannot create output pak";
        delete loadData._PakManager;
        Utils::IO::_CloseFile(refFile);
        return PAK_ERR_OUTDIR;
    }
    std::vector<PakFileInfo> newEntries;
    uint64_t currentOffset = 0;
    std::vector<uint8_t> allPayloadsHashContext;
    fs::path injPath(injectDir);
    for (const auto& entry : fs::recursive_directory_iterator(injPath)) {
        if (!entry.is_regular_file()) continue;
        std::string relPath = entry.path().lexically_relative(injPath).string();
        std::replace(relPath.begin(), relPath.end(), '\\', '/');
        std::ifstream inFile(entry.path(), std::ios::binary | std::ios::ate);
        std::streamsize fileSize = inFile.tellg();
        inFile.seekg(0, std::ios::beg);
        std::vector<uint8_t> rawData(fileSize);
        inFile.read(reinterpret_cast<char*>(rawData.data()), fileSize);
        std::vector<uint8_t> compData = compress_data(rawData, config->compressionMethod,
                                                       config->compressionLevel);
        std::vector<uint8_t> finalData = compData;
        bool isEncrypted = (config->encryptionFlag == 1);
        if (isEncrypted) {
            std::string stem = fs::path(relPath).stem().string();
            std::transform(stem.begin(), stem.end(), stem.begin(), ::tolower);
            std::vector<uint8_t> key = derive_sm4_key(stem, config->encryptionMode,
                                                       config->encryptionKeyId);
            finalData = sm4_encrypt(compData, key);
        }
        out.write(reinterpret_cast<const char*>(finalData.data()), finalData.size());
        PakFileInfo fi = {};
        fi.entry.Offset = currentOffset;
        fi.entry.Size = rawData.size();
        fi.entry.CompressedSize = finalData.size();
        fi.entry.CompressionMethod = config->compressionMethod;
        fi.entry.bEncrypted = isEncrypted;
        fi.entry.EncryptionFlag = (PakEncryptionFlag)config->encryptionFlag;
        fi.entry.EncryptionKeyID = config->encryptionKeyId;
        auto hash = sha1_bytes(rawData);
        std::copy(hash.begin(), hash.end(), fi.entry.Hash);
        fi.FileMeta.Name = (char*)malloc(relPath.length() + 1);
        strcpy(fi.FileMeta.Name, relPath.c_str());
        fi.FileMeta.DataIndex = (int32_t)newEntries.size();
        newEntries.push_back(fi);
        currentOffset += finalData.size();
        allPayloadsHashContext.insert(allPayloadsHashContext.end(),
                                       finalData.begin(), finalData.end());
    }
    // Build index buffer
    std::vector<uint8_t> indexBuffer;
    auto writeStr = [&](const std::string& s) {
        int32_t len = s.length() + 1;
        indexBuffer.insert(indexBuffer.end(), (uint8_t*)&len, (uint8_t*)&len + 4);
        indexBuffer.insert(indexBuffer.end(), s.begin(), s.end());
        indexBuffer.push_back(0);
    };
    writeStr(mountPoint);
    uint32_t numEntries = newEntries.size();
    indexBuffer.insert(indexBuffer.end(), (uint8_t*)&numEntries, (uint8_t*)&numEntries + 4);
    for (const auto& fi : newEntries) {
        indexBuffer.insert(indexBuffer.end(), fi.entry.Hash, fi.entry.Hash + 20);
        indexBuffer.insert(indexBuffer.end(), (uint8_t*)&fi.entry.Offset, (uint8_t*)&fi.entry.Offset + 8);
        indexBuffer.insert(indexBuffer.end(), (uint8_t*)&fi.entry.Size, (uint8_t*)&fi.entry.Size + 8);
        uint32_t compInfo = fi.entry.CompressionMethod;
        indexBuffer.insert(indexBuffer.end(), (uint8_t*)&compInfo, (uint8_t*)&compInfo + 4);
        indexBuffer.insert(indexBuffer.end(), (uint8_t*)&fi.entry.CompressedSize,
                           (uint8_t*)&fi.entry.CompressedSize + 8);
        if (version >= 4) {
            uint32_t blksz = 65536;
            indexBuffer.insert(indexBuffer.end(), (uint8_t*)&blksz, (uint8_t*)&blksz + 4);
            uint8_t encFlag = fi.entry.bEncrypted ? 1 : 0;
            indexBuffer.push_back(encFlag);
        }
        if (version >= 12) {
            indexBuffer.insert(indexBuffer.end(), (uint8_t*)&fi.entry.EncryptionFlag,
                               (uint8_t*)&fi.entry.EncryptionFlag + 4);
            indexBuffer.insert(indexBuffer.end(), (uint8_t*)&fi.entry.EncryptionKeyID,
                               (uint8_t*)&fi.entry.EncryptionKeyID + 4);
        }
    }
    uint32_t numDirs = 1;
    indexBuffer.insert(indexBuffer.end(), (uint8_t*)&numDirs, (uint8_t*)&numDirs + 8);
    writeStr("");
    uint64_t rootFileCount = numEntries;
    indexBuffer.insert(indexBuffer.end(), (uint8_t*)&rootFileCount, (uint8_t*)&rootFileCount + 8);
    for (size_t i = 0; i < numEntries; ++i) {
        writeStr(newEntries[i].FileMeta.Name);
        int32_t negIdx = ~((int32_t)i);
        indexBuffer.insert(indexBuffer.end(), (uint8_t*)&negIdx, (uint8_t*)&negIdx + 4);
    }
    // Encrypt index with AES
    std::vector<uint8_t> encIndex = indexBuffer;
    // TODO: Ekstrak packed_key/packed_iv dari footer referensi dan panggil extract_aes_keys
    // untuk mendapatkan AES key/IV yang valid. Saat ini fallback ke plaintext index.
    uint64_t indexOffset = currentOffset;
    uint64_t indexSize = encIndex.size();
    out.write(reinterpret_cast<const char*>(encIndex.data()), encIndex.size());
    // Footer placeholder - harus diselaraskan dengan struktur PakInfoHeader di prpak
    uint8_t footer[45] = {0};
    footer[0] = 1;
    uint32_t magic = 0x506E0406;
    std::memcpy(footer + 1, &magic, 4);
    std::memcpy(footer + 5, &version, 4);
    auto idxHash = sha1_bytes(indexBuffer);
    std::memcpy(footer + 9, idxHash.data(), 20);
    std::memcpy(footer + 29, &indexSize, 8);
    std::memcpy(footer + 37, &indexOffset, 8);
    out.write(reinterpret_cast<const char*>(footer), 45);
    out.close();
    for (auto& fi : newEntries) { if (fi.FileMeta.Name) free(fi.FileMeta.Name); }
    delete loadData._PakManager;
    Utils::IO::_CloseFile(refFile);
    return PAK_OK;
}
