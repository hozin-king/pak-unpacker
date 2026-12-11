// single_engine.cpp — SATU ENGINE .pak (v1.3.0). Implementasi facade
// tipis: guard sekali di awal tiap operasi, lalu delegasi ke SATU
// parser Epic (gtade_repack.cpp) / utilitas gtade yang sudah ada.
// TIDAK ada logika .pak kedua di file ini — hanya penerusan.
//
// Jalur lama (engine.cpp/prpak PUBGM, gtade_pak.cpp, gtade_jni.cpp,
// pak_jni.cpp, UePak.kt) TETAP ADA di repo sebagai backup dan tidak
// dipakai di sini; tidak ada file yang dihapus untuk penyatuan ini.
#include "single_engine.h"

#include <cstring>
#include <string>

#include "gtade_games.h"
#include "gtade_guard.h"
#include "gtade_pak.h"
#include "gtade_repack.h"

namespace engine {

void GuardForOp(int op) {
    gtade::GuardEnforceForOp(op);
}

int GuardCheck() {
    return gtade::GuardCheck();
}

int VerifySoDir(const char* nativeLibDir) {
    gtade::GuardEnforce();
    return gtade::GuardVerifySoDir(nativeLibDir);
}

int ValidatePakFd(int fd, int64_t fileSize, const char* fileName,
                  const char* aesKeyHex, char* outJson, size_t outJsonSize) {
    gtade::GuardEnforceForOp(gtade::kOpOpen);
    return gtade::EpicValidateFd(fd, fileSize, fileName, aesKeyHex, outJson, outJsonSize);
}

int ListPakFd(int fd, int64_t fileSize, const char* fileName,
              const char* aesKeyHex, char* outJson, size_t outJsonSize) {
    gtade::GuardEnforceForOp(gtade::kOpOpen);
    return gtade::RepackListEpicFd(fd, fileSize, fileName, aesKeyHex, outJson, outJsonSize);
}

int ExtractPakFd(int fd, int64_t fileSize, const char* fileName,
                 const char* outDir, const char* aesKeyHex,
                 char* outJson, size_t outJsonSize) {
    gtade::GuardEnforceForOp(gtade::kOpSave);
    return gtade::EpicExtractAllFd(fd, fileSize, fileName, outDir, aesKeyHex, outJson, outJsonSize);
}

int RepackReplaceFd(int srcFd, int64_t srcSize, const char* srcName,
                    const char* entryPath, int replFd, int64_t replSize,
                    int outFd, const char* aesKeyHex,
                    char* outJson, size_t outJsonSize) {
    gtade::GuardEnforceForOp(gtade::kOpSave);
    return gtade::RepackReplaceFd(srcFd, srcSize, srcName, entryPath,
                                  replFd, replSize, outFd, aesKeyHex, outJson, outJsonSize);
}

int RepackAddFd(int srcFd, int64_t srcSize, const char* srcName,
                const char* entryPath, int replFd, int64_t replSize,
                int outFd, const char* aesKeyHex,
                char* outJson, size_t outJsonSize) {
    gtade::GuardEnforceForOp(gtade::kOpSave);
    return gtade::RepackAddFd(srcFd, srcSize, srcName, entryPath,
                              replFd, replSize, outFd, aesKeyHex, outJson, outJsonSize);
}

int RepackRemoveFd(int srcFd, int64_t srcSize, const char* srcName,
                   const char* entryPath, int outFd, const char* aesKeyHex,
                   char* outJson, size_t outJsonSize) {
    gtade::GuardEnforceForOp(gtade::kOpSave);
    return gtade::RepackRemoveFd(srcFd, srcSize, srcName, entryPath,
                                 outFd, aesKeyHex, outJson, outJsonSize);
}

int CopyPakFd(int srcFd, int dstFd, int64_t size,
              char* outJson, size_t outJsonSize) {
    gtade::GuardEnforceForOp(gtade::kOpSave);
    return gtade::CopyFd(srcFd, dstFd, size, outJson, outJsonSize);
}

int Sha1PakFd(int fd, int64_t fileSize, char* outHex41) {
    gtade::GuardEnforceForOp(gtade::kOpOpen);
    return gtade::Sha1Fd(fd, fileSize, outHex41);
}

int SafeTargetName(const char* raw, char* out, size_t outSize) {
    gtade::GuardEnforceForOp(gtade::kOpInstall);
    return gtade::SafeTargetName(raw, out, outSize);
}

int TogglePakName(const char* name, bool enable, char* out, size_t outSize) {
    gtade::GuardEnforceForOp(gtade::kOpEdit);
    return gtade::ToggleName(name, enable, out, outSize);
}

int GameProfile(int id, char* outJson, size_t outJsonSize) {
    gtade::GuardEnforce();
    const gtade::GameProfile* g = gtade::GameById(id);
    if (!g || !outJson || outJsonSize == 0) return -1;
    std::string json = "{\"ok\":true,\"id\":";
    json += std::to_string(g->id);
    json += ",\"displayName\":\"";
    json += g->displayName;
    json += "\",\"shortName\":\"";
    json += g->shortName;
    json += "\",\"packageName\":\"";
    json += g->packageName;
    json += "\",\"supportedVersion\":\"";
    json += g->supportedVersion;
    json += "\",\"updatedOn\":\"";
    json += g->updatedOn;
    json += "\",\"playStoreUrl\":\"";
    json += g->playStoreUrl;
    json += "\"}";
    const size_t n = json.size() < outJsonSize - 1 ? json.size() : outJsonSize - 1;
    memcpy(outJson, json.data(), n);
    outJson[n] = '\0';
    return 0;
}

int CheckTargetPackage(const char* packageName, char* outJson, size_t outJsonSize) {
    gtade::GuardEnforce();
    if (!packageName || !outJson || outJsonSize == 0) return -1;
    const gtade::GameProfile* g = gtade::GameByPackage(packageName);
    std::string json;
    if (g) {
        json = "{\"ok\":true,\"gameId\":";
        json += std::to_string(g->id);
        json += ",\"packageName\":\"";
        json += g->packageName;
        json += "\"}";
    } else if (gtade::IsClassicPackage(packageName)) {
        json = "{\"ok\":false,\"classic\":true,\"error\":\"Itu paket game Classic "
               "(bukan DE). Mod .pak DE tidak jalan di game Classic.\"}";
    } else {
        json = "{\"ok\":false,\"classic\":false,\"error\":\"Package bukan GTA DE resmi.\"}";
    }
    const size_t n = json.size() < outJsonSize - 1 ? json.size() : outJsonSize - 1;
    memcpy(outJson, json.data(), n);
    outJson[n] = '\0';
    return 0;
}

} // namespace engine
