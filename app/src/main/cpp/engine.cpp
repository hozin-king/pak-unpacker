// Engine wrapper over vendored PR-Pak-Tool (prpak/) — unpack only.
// Mirrors the upstream CLI flow (PakHandler::LoadPakFile + UnPacker::Start)
// but exposes list/extract as callable functions instead of main().
// See prpak/README-PATCHES.md for the patches applied to the vendored code.

#include "engine.h"

#include "prpak/pch.h"
#include "prpak/EntryPoint/Handler/Stucture.h"
#include "prpak/Unpacker/UnPacker.h"

#include <cstdio>
#include <cstring>
#include <unistd.h>
#include <limits.h>

// bShowLogs is declared extern in prpak/Utils/Custom/PRLog.h (the CLI
// defined it in PR_Pak_Tool.cpp, which we do not compile). We always
// want LOG lines: they carry the per-entry progress.
bool bShowLogs = true;

static PakLogCallback g_logCallback = nullptr;

void PakSetLogCallback(PakLogCallback cb) { g_logCallback = cb; }

// Collected by PakRecordVerify (called from Handler::HandleEntryEx).
static std::vector<PakVerifyResult> g_verifyResults;

void PakRecordVerify(const char* name, int status) {
    PakVerifyResult r;
    r.name = name ? name : "";
    r.status = status;
    g_verifyResults.push_back(r);
}

const std::vector<PakVerifyResult>& PakGetVerifyResults() {
    return g_verifyResults;
}

void PakLogSink(int /*type*/, const char* msg) {
    if (g_logCallback) {
        g_logCallback(0, msg);
        return;
    }
    fputs(msg, stdout);
    fflush(stdout);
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
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; i++) {
        out.push_back(kHex[(data[i] >> 4) & 0xF]);
        out.push_back(kHex[data[i] & 0xF]);
    }
    return out;
}

// Shared load step (same as upstream PakHandler::LoadPakFile, which is
// private, so it is re-implemented here from the public PakManager API).
// Returns PAK_OK or a negative code. On success _LoadData holds the
// parsed index; the caller owns _LoadData->_PakManager and must delete
// it, and must fclose() the FILE*.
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
    // The manager's own Game_ID member drives its decrypt branches
    // (GetIndexData / GetBlockEncryptionMethod / DecryptBlockPH2) —
    // upstream sets it here, so must we.
    mgr->GetGameID() = gameId;

    PRINT(PrintType_INFO, "Pak Version: %u", header->Version);
    // Versi di atas yang dikenal parser (0x0E, BlockDynEncryption):
    // layout bisa berbeda — tidak langsung ditolak (cabang versi di parser
    // bersifat >= sehingga versi baru yang kompatibel tetap jalan), tapi
    // dicatat supaya misparse bisa dilacak. Bounds check di bawah mengubah
    // misparse jadi error bersih, bukan crash.
    if (header->Version > (uint32_t)PakFile_Version::BlockDynEncryption)
        PRINT(PrintType_WARNING, "Unknown pak version %u (newer than 0x0E), layout may differ", header->Version);
    Offsets::Init(gameId, header->Version);

    if (mgr->InitIndexInfo() != 1) {
        if (outError) *outError = "InitIndexInfo failed";
        return PAK_ERR_INDEX_DECRYPT;
    }

    int idxStatus = mgr->GetIndexData(&loadData->IndexData);
    if (idxStatus != 1 || loadData->IndexData.size() <= 0) {
        // Same retry as upstream: Global and Lite share a layout.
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
    // Entri yang ter-parse tidak boleh melewati akhir buffer index:
    // kalau iya, layout index tidak seperti yang diharapkan parser
    // (file korup / format versi baru) — tolak bersih.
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

// Resolve full entry names the same way Unpacker/Handler.hpp does
// (text-section loop for v>=10, data-section loop for older paks),
// but collect them instead of writing files.
// Returns false kalau alokasi nama gagal (jangan kembalikan daftar kosong
// yang dikira sukses).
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
        // Text section dibatasi ukurannya (lihat GetTextSection): tanpa
        // batas, record korup / layout versi baru bikin parse jalan
        // melewati akhir buffer (heap OOB read -> SIGSEGV).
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
                // Off-by-one: DataIndex == NumEntries lolos cek ">" lalu
                // data()[NumEntries] baca satu elemen melewati akhir array.
                if (dataFileInfo.DataIndex < 0 ||
                    (uint32_t)dataFileInfo.DataIndex >= loadData->IndexHeader.NumEntries)
                    continue;
                PakFileInfo* fi = &loadData->IndexEntries.data()[dataFileInfo.DataIndex];
                fi->FileMeta = dataFileInfo;
                // Same path building as Handler::GetEntryFullPath.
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
    if (!f) {
        if (outError) *outError = "fopen failed";
        return PAK_ERR_OPEN;
    }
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

    // NOTE: Utils::IO::CreateDirRecusive(path) creates only the PARENT
    // directories of `path` (it is written for file paths). A trailing
    // '/' makes it create the directory itself as well.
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
        // Pak file name without extension, like upstream PakHandler.
        // +1 untuk NUL terminator; AllocMem bisa gagal -> cek NULL.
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
            // Same format as UnPacker::SetupOutputWD ("%s_%10llu").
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
