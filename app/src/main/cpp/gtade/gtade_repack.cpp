// gtade_repack.cpp — implementasi repack / edit-save .pak Epic (lihat gtade_repack.h).
//
// PERINGATAN KEJUJURAN (baca sebelum memakai di game):
// Implementasi ini mengikuti tata letak FPakEntry / FPakInfo /
// FPakDirectory UE4.26 (pak versi 3..8) seperti yang dipakai
// UnrealPak. Kode ini BELUM di-build / diuji terhadap .pak GTA DE
// asli (sesuai batasan tugas ini). Sebelum .pak hasil repack dipakai
// di game, WAJIB diverifikasi dulu dengan UnrealPak di PC terhadap
// .pak GTA DE asli (lihat DESIGN-GTA-DE.md §8): buka .pak hasil
// dengan UnrealPak, pastikan daftar isinya sama dan file pengganti
// terbaca. Jangan distribusikan .pak hasil repack sebelum verifikasi
// itu lolos. Fungsi di sini memverifikasi konsistensi internal
// (parse ulang + SHA-1), tapi itu TIDAK menggantikan verifikasi
// terhadap game/UnrealPak yang sebenarnya.
#include "gtade_repack.h"

#include <openssl/evp.h>
#include <zlib.h>
#include "zstd.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>
#include <utility>
#include <vector>

#include <unistd.h>

#include "gtade_guard.h"
#include "gtade_pak.h"

namespace gtade {
namespace {

const size_t kChunk = 64 * 1024;
const int kMaxDirDepth = 32;

// ---------- util kecil ----------

bool EndsWithPak(const char* s) {
    if (!s) return false;
    const size_t n = strlen(s);
    if (n < 4) return false;
    const char* ext = s + n - 4;
    return ext[0] == '.' &&
           (ext[1] == 'p' || ext[1] == 'P') &&
           (ext[2] == 'a' || ext[2] == 'A') &&
           (ext[3] == 'k' || ext[3] == 'K');
}

std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += (char)c;
                }
        }
    }
    return out;
}

std::string HexOf(const unsigned char* digest, size_t len) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out += kHex[(digest[i] >> 4) & 0xF];
        out += kHex[digest[i] & 0xF];
    }
    return out;
}

int WriteJson(char* out, size_t outSize, const std::string& json) {
    if (outSize == 0) return -1;
    const size_t n = json.size() < outSize - 1 ? json.size() : outSize - 1;
    memcpy(out, json.data(), n);
    out[n] = '\0';
    return 0;
}

std::string ErrJson(const std::string& message) {
    return std::string("{\"ok\":false,\"error\":\"") + JsonEscape(message) + "\"}";
}

ssize_t PreadFull(int fd, void* buf, size_t len, int64_t offset) {
    size_t done = 0;
    while (done < len) {
        const ssize_t n = pread(fd, (char*)buf + done, len - done, offset + (int64_t)done);
        if (n < 0) return -1;
        if (n == 0) break;
        done += (size_t)n;
    }
    return (ssize_t)done;
}

bool PwriteFull(int fd, const void* buf, size_t len, int64_t offset) {
    size_t done = 0;
    while (done < len) {
        const ssize_t n = pwrite(fd, (const char*)buf + done, len - done, offset + (int64_t)done);
        if (n <= 0) return false;
        done += (size_t)n;
    }
    return true;
}

uint32_t ReadU32Le(const unsigned char* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

int64_t ReadI64Le(const unsigned char* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= (uint64_t)p[i] << (8 * i);
    return (int64_t)v;
}

void AppendU32(std::vector<unsigned char>* out, uint32_t v) {
    out->push_back((unsigned char)(v & 0xFF));
    out->push_back((unsigned char)((v >> 8) & 0xFF));
    out->push_back((unsigned char)((v >> 16) & 0xFF));
    out->push_back((unsigned char)((v >> 24) & 0xFF));
}

void AppendI32(std::vector<unsigned char>* out, int32_t v) {
    AppendU32(out, (uint32_t)v);
}

void AppendI64(std::vector<unsigned char>* out, int64_t v) {
    const uint64_t x = (uint64_t)v;
    for (int i = 0; i < 8; ++i) out->push_back((unsigned char)((x >> (8 * i)) & 0xFF));
}

void AppendU64(std::vector<unsigned char>* out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out->push_back((unsigned char)((v >> (8 * i)) & 0xFF));
}

void AppendBytes(std::vector<unsigned char>* out, const void* data, size_t len) {
    const unsigned char* p = (const unsigned char*)data;
    out->insert(out->end(), p, p + len);
}

// SHA-1 streaming atas range fd [offset, offset+len).
bool Sha1RangeFd(int fd, int64_t offset, int64_t len, std::string* outHex) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return false;
    bool ok = false;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digestLen = 0;
    std::vector<unsigned char> buf(kChunk);
    if (EVP_DigestInit_ex(ctx, EVP_sha1(), nullptr) == 1) {
        ok = true;
        int64_t remaining = len;
        int64_t pos = offset;
        while (remaining > 0 && ok) {
            const size_t want = (size_t)(remaining < (int64_t)kChunk ? remaining : (int64_t)kChunk);
            if (PreadFull(fd, buf.data(), want, pos) != (ssize_t)want) { ok = false; break; }
            if (EVP_DigestUpdate(ctx, buf.data(), want) != 1) { ok = false; break; }
            pos += (int64_t)want;
            remaining -= (int64_t)want;
        }
        if (ok && EVP_DigestFinal_ex(ctx, digest, &digestLen) == 1) {
            *outHex = HexOf(digest, digestLen);
        } else {
            ok = false;
        }
    }
    EVP_MD_CTX_free(ctx);
    return ok;
}

bool Sha1Bytes(const unsigned char* data, size_t len, std::string* outHex) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digestLen = 0;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return false;
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha1(), nullptr) == 1 &&
              EVP_DigestUpdate(ctx, data, len) == 1 &&
              EVP_DigestFinal_ex(ctx, digest, &digestLen) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok) return false;
    *outHex = HexOf(digest, digestLen);
    return true;
}

// Path di dalam .pak harus aman: tidak ada "..", backslash, NUL,
// tidak kosong, tidak diawali "/" ganda. Mengembalikan path yang
// sudah dinormalisasi (diawali "/" bila belum), atau "" bila tidak aman.
std::string NormalizePakPath(const std::string& raw) {
    if (raw.empty() || raw.size() > 512) return "";
    if (raw.find('\0') != std::string::npos) return "";
    if (raw.find('\\') != std::string::npos) return "";
    if (raw.find("..") != std::string::npos) return "";
    std::string p = raw;
    // Hapus "/" ganda di dalam path.
    std::string clean;
    for (size_t i = 0; i < p.size(); ++i) {
        if (p[i] == '/' && !clean.empty() && clean.back() == '/') continue;
        clean += p[i];
    }
    p = clean;
    while (!p.empty() && p.back() == '/') p.pop_back();
    if (p.empty()) return "";
    if (p[0] != '/') p = "/" + p;
    if (p == "/") return "";
    return p;
}

// ---------- struktur index Epic ----------

struct EpicEntry {
    std::string path;  // path lengkap (direktori + nama file)
    int64_t offset = 0;
    int64_t size = 0;            // ukuran terkompresi
    int64_t uncompressedSize = 0;
    uint32_t methodIndex = 0;    // versi>=8: FName index
    uint32_t methodNumber = 0;   // versi>=8: FName number (selalu 0)
    uint32_t legacyMethod = 0;   // versi<8
    unsigned char hash[20] = {0};
    unsigned char guid[16] = {0};
    std::vector<std::pair<int64_t, int64_t>> blocks;  // start/end relatif (versi>=5)
    uint8_t flags = 0;           // bit 0 = terenkripsi, bit 1 = delete record
    uint32_t blockSize = 0;      // versi>=5
};

struct EpicDir {
    std::map<std::string, int32_t> files;  // nama file -> index entri
    std::map<std::string, EpicDir> subdirs;  // nama direktori -> subdir
};

struct EpicPak {
    int version = 0;
    std::string mountPoint;
    std::vector<EpicEntry> entries;
    std::vector<std::string> methods;  // 5 slot footer (bisa kosong)
    std::vector<unsigned char> methodsBlock;  // 5 x 32 byte verbatim dari footer sumber
    unsigned char guid[16] = {0};
    int64_t indexOffset = 0;
    int64_t indexSize = 0;
    EpicDir root;
};

// ---------- parser ----------

// Cursor baca di atas buffer index (di RAM, index dibatasi 64 MB).
struct Cursor {
    const unsigned char* data = nullptr;
    size_t size = 0;
    size_t pos = 0;
    bool ok = true;

    bool Need(size_t n) {
        if (!ok) return false;
        if (pos + n > size) { ok = false; return false; }
        return true;
    }
    int32_t I32() {
        if (!Need(4)) return 0;
        const int32_t v = (int32_t)ReadU32Le(data + pos);
        pos += 4;
        return v;
    }
    uint32_t U32() { return (uint32_t)I32(); }
    int64_t I64() {
        if (!Need(8)) return 0;
        const int64_t v = ReadI64Le(data + pos);
        pos += 8;
        return v;
    }
    uint64_t U64() { return (uint64_t)I64(); }
    uint8_t U8() {
        if (!Need(1)) return 0;
        return data[pos++];
    }
    bool Bytes(void* dst, size_t n) {
        if (!Need(n)) return false;
        memcpy(dst, data + pos, n);
        pos += n;
        return true;
    }
};

// Parse FString UE: i32 len; len==0 -> ""; len<0 -> UTF-16LE (ASCII);
// len>0 -> len byte termasuk NUL akhir (dihapus).
bool ParseFString(Cursor* c, std::string* out) {
    const int32_t len = c->I32();
    if (!c->ok) return false;
    if (len == 0) { *out = ""; return true; }
    if (len < 0) {
        const size_t n = (size_t)(-len);
        if (n > 1024 * 1024) return false;
        if (!c->Need(n * 2)) return false;
        std::string s;
        for (size_t i = 0; i < n; ++i) {
            const unsigned char ch = c->data[c->pos + i * 2];
            if (ch == 0) break;
            s += (char)ch;
        }
        c->pos += n * 2;
        *out = s;
        return true;
    }
    if (len < 0 || (size_t)len > 1024 * 1024) return false;
    if (!c->Need((size_t)len)) return false;
    std::string s((const char*)c->data + c->pos, (size_t)len);
    c->pos += (size_t)len;
    while (!s.empty() && s.back() == '\0') s.pop_back();
    *out = s;
    return true;
}

void WriteFString(std::vector<unsigned char>* out, const std::string& s) {
    AppendI32(out, (int32_t)(s.size() + 1));
    AppendBytes(out, s.data(), s.size());
    out->push_back(0);
}

bool ParseEntry(Cursor* c, int version, EpicEntry* e) {
    e->offset = c->I64();
    e->size = c->I64();
    e->uncompressedSize = c->I64();
    if (!c->ok) return false;
    if (version >= 8) {
        e->methodIndex = c->U32();
        e->methodNumber = c->U32();
    } else {
        e->legacyMethod = c->U32();
    }
    if (!c->Bytes(e->hash, 20)) return false;
    if (version >= 7) {
        if (!c->Bytes(e->guid, 16)) return false;
    }
    if (version >= 3) {
        const int32_t blockCount = c->I32();
        if (!c->ok || blockCount < 0 || blockCount > 100000) return false;
        e->blocks.clear();
        for (int32_t i = 0; i < blockCount; ++i) {
            const int64_t start = c->I64();
            const int64_t end = c->I64();
            if (!c->ok) return false;
            if (end < start) return false;
            e->blocks.push_back(std::make_pair(start, end));
        }
        e->flags = c->U8();
    }
    if (version >= 5) {
        e->blockSize = c->U32();
    }
    if (!c->ok) return false;
    if (e->offset < 0 || e->size < 0 || e->uncompressedSize < 0) return false;
    return true;
}

void WriteEntry(std::vector<unsigned char>* out, int version, const EpicEntry& e) {
    AppendI64(out, e.offset);
    AppendI64(out, e.size);
    AppendI64(out, e.uncompressedSize);
    if (version >= 8) {
        AppendU32(out, e.methodIndex);
        AppendU32(out, e.methodNumber);
    } else {
        AppendU32(out, e.legacyMethod);
    }
    AppendBytes(out, e.hash, 20);
    if (version >= 7) AppendBytes(out, e.guid, 16);
    if (version >= 3) {
        AppendI32(out, (int32_t)e.blocks.size());
        for (const auto& b : e.blocks) {
            AppendI64(out, b.first);
            AppendI64(out, b.second);
        }
        out->push_back(e.flags);
    }
    if (version >= 5) AppendU32(out, e.blockSize);
}

bool ParseDir(Cursor* c, EpicDir* dir, int depth) {
    if (depth > kMaxDirDepth) return false;
    const int32_t fileCount = c->I32();
    if (!c->ok || fileCount < 0 || fileCount > kRepackMaxEntries) return false;
    for (int32_t i = 0; i < fileCount; ++i) {
        std::string name;
        if (!ParseFString(c, &name)) return false;
        const int32_t idx = c->I32();
        if (!c->ok || idx < 0) return false;
        if (name.empty() || name.find('/') != std::string::npos) return false;
        dir->files[name] = idx;
    }
    const int32_t dirCount = c->I32();
    if (!c->ok || dirCount < 0 || dirCount > 100000) return false;
    for (int32_t i = 0; i < dirCount; ++i) {
        std::string name;
        if (!ParseFString(c, &name)) return false;
        if (name.empty() || name.find('/') != std::string::npos) return false;
        EpicDir sub;
        if (!ParseDir(c, &sub, depth + 1)) return false;
        dir->subdirs[name] = std::move(sub);
    }
    return c->ok;
}

void WriteDir(std::vector<unsigned char>* out, const EpicDir& dir) {
    AppendI32(out, (int32_t)dir.files.size());
    for (const auto& kv : dir.files) {
        WriteFString(out, kv.first);
        AppendI32(out, kv.second);
    }
    AppendI32(out, (int32_t)dir.subdirs.size());
    for (const auto& kv : dir.subdirs) {
        WriteFString(out, kv.first);
        WriteDir(out, kv.second);
    }
}

// Bangun path lengkap tiap entri dari directory tree.
bool BuildPaths(const EpicDir& dir, const std::string& prefix,
                std::vector<EpicEntry>* entries) {
    for (const auto& kv : dir.files) {
        if (kv.second < 0 || (size_t)kv.second >= entries->size()) return false;
        const std::string full = prefix + "/" + kv.first;
        if (!(*entries)[kv.second].path.empty()) return false;  // index ganda
        (*entries)[kv.second].path = full;
    }
    for (const auto& kv : dir.subdirs) {
        if (!BuildPaths(kv.second, prefix + "/" + kv.first, entries)) return false;
    }
    return true;
}

// Sisipkan path baru ke tree (buat direktori perantara bila perlu).
// Mengembalikan false bila path sudah ada.
bool InsertPath(EpicDir* root, const std::string& fullPath, int32_t index) {
    std::vector<std::string> parts;
    size_t start = 1;  // lewati "/" awal
    while (start < fullPath.size()) {
        const size_t slash = fullPath.find('/', start);
        if (slash == std::string::npos) {
            parts.push_back(fullPath.substr(start));
            break;
        }
        if (slash > start) parts.push_back(fullPath.substr(start, slash - start));
        start = slash + 1;
    }
    if (parts.empty()) return false;
    EpicDir* dir = root;
    for (size_t i = 0; i + 1 < parts.size(); ++i) {
        dir = &dir->subdirs[parts[i]];  // buat bila belum ada
    }
    const std::string& fileName = parts.back();
    if (dir->files.count(fileName)) return false;
    dir->files[fileName] = index;
    return true;
}

// ---------- footer ----------

struct StdFooter {
    int version = 0;
    int64_t indexOffset = 0;
    int64_t indexSize = 0;
    std::string indexHashHex;
    bool indexEncrypted = false;
    unsigned char guid[16] = {0};
    std::vector<unsigned char> methodsBlock;  // 5 x 32 byte verbatim (versi>=8)
    std::vector<std::string> methods;         // nama metode (tanpa NUL)
};

// Cari magic Epic di tail, parse footer (sama seperti gtade_pak.cpp).
bool ParseStdFooter(const unsigned char* tail, size_t tailSize, StdFooter* out) {
    static const unsigned char kMagic[4] = {0xE1, 0x12, 0x6F, 0x5A};
    for (size_t i = 0; i + 4 <= tailSize; ++i) {
        if (memcmp(tail + i, kMagic, 4) != 0) continue;
        if (i < 16 + 1) continue;  // butuh GUID + bEncryptedIndex sebelum magic
        if (i + 4 + 4 + 8 + 8 + 20 > tailSize) continue;
        const unsigned char* p = tail + i + 4;
        StdFooter f;
        memcpy(f.guid, tail + i - 17, 16);
        f.indexEncrypted = (tail[i - 1] == 1);
        f.version = (int)ReadU32Le(p); p += 4;
        f.indexOffset = ReadI64Le(p); p += 8;
        f.indexSize = ReadI64Le(p); p += 8;
        f.indexHashHex = HexOf(p, 20); p += 20;
        if (f.version >= 8) {
            if ((size_t)(p - tail) + 160 > tailSize) continue;
            f.methodsBlock.assign(p, p + 160);
            for (int m = 0; m < 5; ++m) {
                std::string s((const char*)p + m * 32, 32);
                while (!s.empty() && (s.back() == '\0' || s.back() == ' ')) s.pop_back();
                f.methods.push_back(s);
            }
        }
        *out = f;
        return true;
    }
    return false;
}

// Muat + parse index Epic lengkap dari fd. Mengisi pak + error (bila gagal).
bool LoadEpicPak(int fd, int64_t fileSize, const char* fileName,
                 EpicPak* pak, std::string* error) {
    if (fd < 0 || !fileName || fileSize <= 0) {
        *error = "File .pak tidak bisa dibuka.";
        return false;
    }
    if (!EndsWithPak(fileName)) {
        *error = "Bukan file .pak: nama harus berakhiran .pak.";
        return false;
    }
    const size_t tailLen = (size_t)(fileSize < 8192 ? fileSize : 8192);
    std::vector<unsigned char> tail(tailLen);
    if (PreadFull(fd, tail.data(), tailLen, fileSize - (int64_t)tailLen) != (ssize_t)tailLen) {
        *error = "Tidak bisa membaca ekor file.";
        return false;
    }
    StdFooter footer;
    if (!ParseStdFooter(tail.data(), tailLen, &footer)) {
        *error = "Bukan file .pak Unreal standar (Epic): magic/footer tidak ditemukan. "
                 "Pak PUBGM / pak lain tidak didukung repack GTA DE.";
        return false;
    }
    if (footer.version < kRepackMinVersion || footer.version > kRepackMaxVersion) {
        *error = "Versi pak " + std::to_string(footer.version) +
                 " tidak didukung repack (didukung versi " +
                 std::to_string(kRepackMinVersion) + ".." +
                 std::to_string(kRepackMaxVersion) + "). GTA DE memakai versi 8.";
        return false;
    }
    if (footer.indexEncrypted) {
        *error = "Index .pak terenkripsi — repack tidak bisa tanpa kunci. "
                 "Buktikan dulu kunci AES-256 di layar Unpack utama.";
        return false;
    }
    if (footer.indexOffset < 0 || footer.indexSize <= 0 ||
        footer.indexOffset + footer.indexSize > fileSize) {
        *error = "Index pak di luar ukuran file. File corrupt.";
        return false;
    }
    if (footer.indexSize > kRepackMaxIndexBytes) {
        *error = "Index pak terlalu besar (> 64 MB). File ditolak.";
        return false;
    }
    // SHA-1 index vs footer.
    std::string indexSha1;
    if (!Sha1RangeFd(fd, footer.indexOffset, footer.indexSize, &indexSha1)) {
        *error = "Tidak bisa membaca index pak.";
        return false;
    }
    if (indexSha1 != footer.indexHashHex) {
        *error = "SHA-1 index tidak cocok dengan footer — index corrupt. File ditolak.";
        return false;
    }
    std::vector<unsigned char> index((size_t)footer.indexSize);
    if (PreadFull(fd, index.data(), (size_t)footer.indexSize, footer.indexOffset) !=
        (ssize_t)footer.indexSize) {
        *error = "Tidak bisa membaca index pak.";
        return false;
    }
    Cursor c;
    c.data = index.data();
    c.size = index.size();
    c.pos = 0;
    EpicPak p;
    p.version = footer.version;
    memcpy(p.guid, footer.guid, 16);
    p.indexOffset = footer.indexOffset;
    p.indexSize = footer.indexSize;
    p.methods = footer.methods;
    p.methodsBlock = footer.methodsBlock;
    if (!ParseFString(&c, &p.mountPoint)) {
        *error = "Mount point index tidak bisa dibaca. File corrupt.";
        return false;
    }
    const int32_t numEntries = c.I32();
    if (!c.ok || numEntries < 0 || numEntries > kRepackMaxEntries) {
        *error = "Jumlah entri index tidak valid.";
        return false;
    }
    // Versi>=10 punya pathHashSeed — sudah ditolak di atas (maks 8).
    p.entries.resize((size_t)numEntries);
    for (int32_t i = 0; i < numEntries; ++i) {
        if (!ParseEntry(&c, p.version, &p.entries[i])) {
            *error = "Record entri index #" + std::to_string(i) + " tidak bisa dibaca. File corrupt.";
            return false;
        }
        if (p.entries[i].flags & 0x01) {
            *error = "Entri #" + std::to_string(i) + " terenkripsi — repack tidak mendukung entri terenkripsi.";
            return false;
        }
    }
    if (!ParseDir(&c, &p.root, 0)) {
        *error = "Directory index tidak bisa dibaca. File corrupt.";
        return false;
    }
    if (c.pos != c.size) {
        *error = "Sisa byte di index tidak sesuai ukuran index. File corrupt.";
        return false;
    }
    if (!BuildPaths(p.root, "", &p.entries)) {
        *error = "Directory index tidak konsisten dengan daftar entri.";
        return false;
    }
    for (size_t i = 0; i < p.entries.size(); ++i) {
        if (p.entries[i].path.empty()) {
            *error = "Entri #" + std::to_string(i) + " tidak ada di directory index.";
            return false;
        }
    }
    *pak = std::move(p);
    return true;
}

std::string MethodNameOf(const EpicPak& pak, const EpicEntry& e) {
    uint32_t idx = 0;
    if (pak.version >= 8) {
        idx = e.methodIndex;
    } else {
        idx = e.legacyMethod;
    }
    if (idx < pak.methods.size() && !pak.methods[idx].empty()) return pak.methods[idx];
    switch (idx) {
        case 0: return "None";
        case 1: return "Zlib";
        case 2: return "Gzip";
        case 3: return "Oodle";
        case 4: return "Zstd";
        case 5: return "LZ4";
        default: return "Unknown";
    }
}

// Cari index metode kompresi berdasarkan nama di daftar footer.
// -1 bila tidak ada.
int FindMethodIndex(const EpicPak& pak, const std::string& name) {
    for (size_t i = 0; i < pak.methods.size(); ++i) {
        if (pak.methods[i] == name) return (int)i;
    }
    return -1;
}

std::string EntriesJson(const EpicPak& pak) {
    std::string json = "{\"ok\":true,\"pakVersion\":" + std::to_string(pak.version);
    json += ",\"mountPoint\":\"" + JsonEscape(pak.mountPoint) + "\"";
    json += ",\"numEntries\":" + std::to_string(pak.entries.size());
    json += ",\"entries\":[";
    for (size_t i = 0; i < pak.entries.size(); ++i) {
        const EpicEntry& e = pak.entries[i];
        if (i) json += ",";
        json += "{\"path\":\"" + JsonEscape(e.path) + "\"";
        json += ",\"size\":" + std::to_string(e.uncompressedSize);
        json += ",\"compressedSize\":" + std::to_string(e.size);
        json += ",\"methodIndex\":" + std::to_string(pak.version >= 8 ? e.methodIndex : e.legacyMethod);
        json += ",\"methodName\":\"" + JsonEscape(MethodNameOf(pak, e)) + "\"";
        json += ",\"hash\":\"" + HexOf(e.hash, 20) + "\"";
        json += ",\"encrypted\":" + std::to_string((e.flags & 0x01) ? 1 : 0);
        json += ",\"flags\":" + std::to_string((int)e.flags);
        json += ",\"offset\":" + std::to_string(e.offset);
        json += "}";
    }
    json += "]}";
    return json;
}

// ---------- penulisan .pak ----------

// Salin payload entri lama (chunk 64 KB) dari src ke out.
bool CopyPayload(int srcFd, int64_t srcOffset, int64_t size,
                 int outFd, int64_t outOffset) {
    std::vector<unsigned char> buf(kChunk);
    int64_t remaining = size;
    int64_t srcPos = srcOffset;
    int64_t dstPos = outOffset;
    while (remaining > 0) {
        const size_t want = (size_t)(remaining < (int64_t)kChunk ? remaining : (int64_t)kChunk);
        if (PreadFull(srcFd, buf.data(), want, srcPos) != (ssize_t)want) return false;
        if (!PwriteFull(outFd, buf.data(), want, dstPos)) return false;
        srcPos += (int64_t)want;
        dstPos += (int64_t)want;
        remaining -= (int64_t)want;
    }
    return true;
}

// Tulis data pengganti ke outFd (streaming).
// method: "None" = mentah, "Zlib" = zlib level 6 blok 64 KB.
// Mengisi: outCompressedSize, outHashHex (SHA-1 data asli),
// blocks (start/end relatif), warnings bila metode jatuh ke None.
// Mengembalikan false + error bila gagal.
bool WriteReplacement(int replFd, int64_t replSize, const std::string& method,
                      int outFd, int64_t outOffset,
                      int64_t* outCompressedSize, std::string* outHashHex,
                      std::vector<std::pair<int64_t, int64_t>>* blocks,
                      std::string* error) {
    // PENTING: tiap blok 64 KB dikompresi sebagai stream zlib
    // INDEPENDEN (deflateInit/deflate(Z_FINISH)/deflateEnd per blok),
    // persis seperti UnrealPak/UE4. Game me-decompress tiap blok
    // sendiri-sendiri — satu stream panjang dengan Z_SYNC_FLUSH
    // TIDAK bisa di-decompress per blok, jadi tidak dipakai di sini.
    EVP_MD_CTX* shaCtx = EVP_MD_CTX_new();
    if (!shaCtx) { *error = "Gagal siapkan SHA-1."; return false; }
    const bool useZlib = (method == "Zlib");
    std::vector<unsigned char> inBuf(kChunk);
    std::vector<unsigned char> outBuf(kChunk);
    int64_t remaining = replSize;
    int64_t replPos = 0;
    int64_t written = 0;  // byte terkompresi yang sudah ditulis
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digestLen = 0;
    bool ok = false;
    if (EVP_DigestInit_ex(shaCtx, EVP_sha1(), nullptr) != 1) {
        EVP_MD_CTX_free(shaCtx);
        *error = "Gagal siapkan SHA-1.";
        return false;
    }
    ok = true;
    while (remaining > 0 && ok) {
        const size_t want = (size_t)(remaining < (int64_t)kChunk ? remaining : (int64_t)kChunk);
        if (PreadFull(replFd, inBuf.data(), want, replPos) != (ssize_t)want) {
            ok = false; *error = "Tidak bisa membaca file pengganti."; break;
        }
        if (EVP_DigestUpdate(shaCtx, inBuf.data(), want) != 1) {
            ok = false; *error = "Gagal hitung SHA-1 file pengganti."; break;
        }
        replPos += (int64_t)want;
        remaining -= (int64_t)want;
        const int64_t blockStart = written;
        if (!useZlib) {
            if (!PwriteFull(outFd, inBuf.data(), want, outOffset + written)) {
                ok = false; *error = "Gagal menulis file pengganti ke .pak tujuan."; break;
            }
            written += (int64_t)want;
        } else {
            z_stream zs;
            memset(&zs, 0, sizeof(zs));
            if (deflateInit(&zs, 6) != Z_OK) {
                ok = false; *error = "Gagal siapkan kompresi zlib."; break;
            }
            zs.next_in = inBuf.data();
            zs.avail_in = (uInt)want;
            int ret = Z_OK;
            while (ret != Z_STREAM_END) {
                zs.next_out = outBuf.data();
                zs.avail_out = (uInt)outBuf.size();
                ret = deflate(&zs, Z_FINISH);
                const size_t produced = outBuf.size() - zs.avail_out;
                if (produced > 0) {
                    if (!PwriteFull(outFd, outBuf.data(), produced, outOffset + written)) {
                        ok = false; *error = "Gagal menulis file pengganti ke .pak tujuan."; break;
                    }
                    written += (int64_t)produced;
                }
                if (ret != Z_OK && ret != Z_STREAM_END && ret != Z_BUF_ERROR) {
                    ok = false; *error = "Kompresi zlib gagal."; break;
                }
                if (!ok) break;
            }
            deflateEnd(&zs);
            if (!ok) break;
            if (ret != Z_STREAM_END) {
                ok = false; *error = "Kompresi zlib tidak selesai."; break;
            }
            blocks->push_back(std::make_pair(blockStart, written));
        }
    }
    if (ok) {
        if (EVP_DigestFinal_ex(shaCtx, digest, &digestLen) != 1) {
            ok = false; *error = "Gagal hitung SHA-1 file pengganti.";
        } else {
            *outHashHex = HexOf(digest, digestLen);
            *outCompressedSize = written;
            if (!useZlib) {
                // Entri tanpa kompresi: array blok kosong (seperti UE4).
                blocks->clear();
            }
        }
    }
    EVP_MD_CTX_free(shaCtx);
    return ok;
}

// Tulis index + footer ke outFd di posisi indexOffset. Mengisi
// indexHashHex hasil. Mengembalikan false + error bila gagal.
bool WriteIndexAndFooter(int outFd, int64_t indexOffset,
                         const EpicPak& srcPak, const std::vector<EpicEntry>& entries,
                         const EpicDir& root, std::string* outIndexHashHex,
                         int64_t* outTotalSize, std::string* error) {
    std::vector<unsigned char> index;
    WriteFString(&index, srcPak.mountPoint);
    AppendI32(&index, (int32_t)entries.size());
    // Versi>=10 punya pathHashSeed — sudah ditolak di LoadEpicPak.
    for (const auto& e : entries) WriteEntry(&index, srcPak.version, e);
    WriteDir(&index, root);
    std::string hashHex;
    if (!Sha1Bytes(index.data(), index.size(), &hashHex)) {
        *error = "Gagal hitung SHA-1 index baru.";
        return false;
    }
    if (!PwriteFull(outFd, index.data(), index.size(), indexOffset)) {
        *error = "Gagal menulis index baru.";
        return false;
    }
    // Footer: GUID + bEncryptedIndex(0) + magic + versi + indexOffset +
    // indexSize + indexHash + [versi>=8: blok metode verbatim].
    std::vector<unsigned char> footer;
    AppendBytes(&footer, srcPak.guid, 16);
    footer.push_back(0);  // index tidak terenkripsi
    const unsigned char magic[4] = {0xE1, 0x12, 0x6F, 0x5A};
    AppendBytes(&footer, magic, 4);
    AppendU32(&footer, (uint32_t)srcPak.version);
    AppendI64(&footer, indexOffset);
    AppendI64(&footer, (int64_t)index.size());
    unsigned char hashBytes[20];
    for (int i = 0; i < 20; ++i) {
        unsigned int v = 0;
        sscanf(hashHex.c_str() + i * 2, "%02x", &v);
        hashBytes[i] = (unsigned char)v;
    }
    AppendBytes(&footer, hashBytes, 20);
    if (srcPak.version >= 8) {
        // Blok metode 5x32 byte disalin VERBATIM dari pak sumber
        // (byte-per-byte, termasuk padding) — bukan direkonstruksi
        // dari nama, supaya footer hasil identik dengan sumber.
        if (srcPak.methodsBlock.size() == 160) {
            AppendBytes(&footer, srcPak.methodsBlock.data(), 160);
        } else {
            for (int m = 0; m < 5; ++m) {
                std::vector<unsigned char> slot(32, 0);
                const std::string name = (m < (int)srcPak.methods.size()) ? srcPak.methods[m] : "";
                const size_t n = name.size() < 32 ? name.size() : 32;
                memcpy(slot.data(), name.data(), n);
                AppendBytes(&footer, slot.data(), 32);
            }
        }
    }
    if (!PwriteFull(outFd, footer.data(), footer.size(), indexOffset + (int64_t)index.size())) {
        *error = "Gagal menulis footer baru.";
        return false;
    }
    *outIndexHashHex = hashHex;
    *outTotalSize = indexOffset + (int64_t)index.size() + (int64_t)footer.size();
    return true;
}

// Verifikasi .pak hasil: parse ulang dari outFd dan bandingkan
// dengan yang diharapkan (nama, ukuran asli, hash).
bool VerifyOutput(int outFd, int64_t outSize,
                  const std::vector<std::pair<std::string, std::string>>& expectedHashByPath,
                  int expectedVersion, const std::string& expectedMount,
                  std::string* error) {
    EpicPak out;
    std::string loadError;
    if (!LoadEpicPak(outFd, outSize, "output.pak", &out, &loadError)) {
        *error = "Verifikasi gagal — .pak hasil tidak bisa dibaca ulang: " + loadError;
        return false;
    }
    if (out.version != expectedVersion) {
        *error = "Verifikasi gagal — versi pak hasil berubah.";
        return false;
    }
    if (out.mountPoint != expectedMount) {
        *error = "Verifikasi gagal — mount point pak hasil berubah.";
        return false;
    }
    if (out.entries.size() != expectedHashByPath.size()) {
        *error = "Verifikasi gagal — jumlah entri pak hasil tidak sesuai.";
        return false;
    }
    // Payload tidak boleh tumpang tindih dengan index.
    std::vector<std::pair<int64_t, int64_t>> ranges;
    for (const auto& e : out.entries) {
        if (e.flags & 0x02) continue;  // delete record: tanpa payload
        if (e.offset < 0 || e.size < 0 || e.offset + e.size > out.indexOffset) {
            *error = "Verifikasi gagal — payload entri di luar batas file.";
            return false;
        }
        ranges.push_back(std::make_pair(e.offset, e.offset + e.size));
    }
    // Cek tumpang tindih (diurutkan offset).
    std::sort(ranges.begin(), ranges.end());
    for (size_t i = 1; i < ranges.size(); ++i) {
        if (ranges[i].first < ranges[i - 1].second) {
            *error = "Verifikasi gagal — payload entri tumpang tindih.";
            return false;
        }
    }
    for (size_t i = 0; i < out.entries.size(); ++i) {
        const EpicEntry& e = out.entries[i];
        const std::string& wantHash = expectedHashByPath[i].second;
        if (e.path != expectedHashByPath[i].first) {
            *error = "Verifikasi gagal — urutan/nama entri berubah.";
            return false;
        }
        if (HexOf(e.hash, 20) != wantHash) {
            *error = "Verifikasi gagal — hash entri '" + e.path + "' tidak cocok.";
            return false;
        }
    }
    return true;
}

// ---------- operasi ----------

enum class OpKind { kReplace, kAdd, kRemove };

int DoRepack(int srcFd, int64_t srcSize, const char* srcName,
             const char* entryPathRaw, int replFd, int64_t replSize,
             int outFd, OpKind op, char* outJson, size_t outJsonSize) {
    // Guard sudah dipanggil pemanggil JNI (GuardEnforceForOp OP_SAVE);
    // di sini hanya logika repack.
    const std::string targetPath = NormalizePakPath(entryPathRaw ? entryPathRaw : "");
    if (targetPath.empty()) {
        return WriteJson(outJson, outJsonSize, ErrJson(
            "Path file di dalam .pak tidak aman / kosong. Path tidak boleh "
            "mengandung \"..\" atau \"\\\" dan harus seperti "
            "/Game/SanAndreas/... ."));
    }
    EpicPak src;
    std::string error;
    if (!LoadEpicPak(srcFd, srcSize, srcName, &src, &error)) {
        return WriteJson(outJson, outJsonSize, ErrJson(error));
    }
    if ((op == OpKind::kReplace || op == OpKind::kAdd) && replSize < 0) {
        return WriteJson(outJson, outJsonSize, ErrJson("Ukuran file pengganti tidak diketahui."));
    }
    if ((op == OpKind::kReplace || op == OpKind::kAdd) && replSize > kRepackMaxReplacementBytes) {
        return WriteJson(outJson, outJsonSize, ErrJson("File pengganti terlalu besar (> 1 GB)."));
    }

    // Cari entri target (replace/remove) atau cek duplikat (add).
    int targetIdx = -1;
    for (size_t i = 0; i < src.entries.size(); ++i) {
        if (src.entries[i].path == targetPath) { targetIdx = (int)i; break; }
    }
    if (op == OpKind::kReplace || op == OpKind::kRemove) {
        if (targetIdx < 0) {
            return WriteJson(outJson, outJsonSize, ErrJson(
                "File '" + targetPath + "' tidak ditemukan di dalam .pak ini. "
                "Muat dulu daftar isi (Epic) dan pilih dari daftar."));
        }
    } else {  // Add
        if (targetIdx >= 0) {
            return WriteJson(outJson, outJsonSize, ErrJson(
                "File '" + targetPath + "' sudah ada di dalam .pak. Pakai Ganti, bukan Tambah."));
        }
        // Path baru harus di bawah mount point pak.
        if (!src.mountPoint.empty()) {
            std::string mount = src.mountPoint;
            while (!mount.empty() && mount.back() == '/') mount.pop_back();
            if (targetPath.size() <= mount.size() ||
                targetPath.compare(0, mount.size(), mount) != 0 ||
                targetPath[mount.size()] != '/') {
                return WriteJson(outJson, outJsonSize, ErrJson(
                    "Path baru harus di bawah mount point pak (" + mount +
                    "/). Contoh: " + mount + "/Textures/file.uasset"));
            }
        }
    }

    std::vector<EpicEntry> newEntries = src.entries;
    EpicDir newRoot = src.root;
    std::vector<std::string> warnings;

    // Siapkan entri hasil (untuk add: entri baru di akhir).
    EpicEntry resultEntry;
    std::string resultMethod = "None";
    if (op == OpKind::kAdd) {
        resultEntry = EpicEntry();
        resultEntry.path = targetPath;
        resultEntry.methodIndex = 0;
        resultEntry.methodNumber = 0;
        resultEntry.legacyMethod = 0;
        newEntries.push_back(resultEntry);
        targetIdx = (int)newEntries.size() - 1;
    } else if (op == OpKind::kRemove) {
        EpicEntry& e = newEntries[targetIdx];
        memset(e.hash, 0, 20);
        memset(e.guid, 0, 16);
        e.offset = 0;
        e.size = 0;
        e.uncompressedSize = 0;
        e.blocks.clear();
        e.blockSize = 0;
        e.flags = (uint8_t)(e.flags | 0x02);  // delete record
        // Metode dipertahankan apa adanya (tidak relevan untuk delete).
    }

    // Tentukan metode kompresi file pengganti (replace/add).
    if (op == OpKind::kReplace || op == OpKind::kAdd) {
        std::string origMethod = "None";
        if (op == OpKind::kReplace) {
            origMethod = MethodNameOf(src, src.entries[targetIdx]);
        }
        if (origMethod == "Zlib") {
            resultMethod = "Zlib";
        } else if (origMethod == "None") {
            resultMethod = "None";
        } else {
            resultMethod = "None";
            warnings.push_back("Metode asli '" + origMethod +
                "' tidak bisa dipakai untuk kompresi di HP (zstd hanya "
                "decompress, Oodle dilarang) — file pengganti disimpan "
                "tanpa kompresi (None).");
        }
        // Pastikan metode target ada di daftar footer.
        int methodIdx = FindMethodIndex(src, resultMethod);
        if (methodIdx < 0) {
            return WriteJson(outJson, outJsonSize, ErrJson(
                "Metode kompresi '" + resultMethod + "' tidak ada di daftar "
                "metode footer pak ini. Repack dibatalkan."));
        }
        resultEntry.methodIndex = (uint32_t)methodIdx;
        resultEntry.methodNumber = 0;
        resultEntry.legacyMethod = (uint32_t)methodIdx;
    }

    // --- Fase payload: tulis payload ke outFd secara streaming ---
    int64_t outOffset = 0;
    for (size_t i = 0; i < newEntries.size(); ++i) {
        EpicEntry& e = newEntries[i];
        const bool isTarget = (op != OpKind::kRemove && (int)i == targetIdx &&
                               (op == OpKind::kReplace || op == OpKind::kAdd));
        if (op == OpKind::kRemove && (int)i == targetIdx) {
            e.offset = 0;  // delete record: tanpa payload
            continue;
        }
        if (isTarget) {
            int64_t compSize = 0;
            std::string hashHex;
            std::vector<std::pair<int64_t, int64_t>> blocks;
            if (!WriteReplacement(replFd, replSize, resultMethod, outFd, outOffset,
                                  &compSize, &hashHex, &blocks, &error)) {
                return WriteJson(outJson, outJsonSize, ErrJson(error));
            }
            e.offset = outOffset;
            e.size = compSize;
            e.uncompressedSize = replSize;
            for (int b = 0; b < 20; ++b) {
                unsigned int v = 0;
                sscanf(hashHex.c_str() + b * 2, "%02x", &v);
                e.hash[b] = (unsigned char)v;
            }
            memset(e.guid, 0, 16);
            e.blocks = blocks;
            e.flags = 0;
            e.blockSize = (resultMethod == "Zlib") ? (uint32_t)kRepackBlockSize : 0;
            if (src.version >= 8) {
                e.methodIndex = resultEntry.methodIndex;
                e.methodNumber = 0;
            } else {
                e.legacyMethod = resultEntry.legacyMethod;
            }
            outOffset += compSize;
        } else {
            const EpicEntry& orig = src.entries[i];
            if (orig.size > 0) {
                if (orig.offset < 0 || orig.offset + orig.size > src.indexOffset) {
                    return WriteJson(outJson, outJsonSize, ErrJson(
                        "Payload entri '" + orig.path + "' di luar batas file. File corrupt."));
                }
                if (!CopyPayload(srcFd, orig.offset, orig.size, outFd, outOffset)) {
                    return WriteJson(outJson, outJsonSize, ErrJson(
                        "Gagal menyalin payload entri '" + orig.path + "'."));
                }
            }
            e.offset = outOffset;
            outOffset += orig.size;
        }
    }
    if (op == OpKind::kAdd) {
        if (!InsertPath(&newRoot, targetPath, targetIdx)) {
            return WriteJson(outJson, outJsonSize, ErrJson(
                "Gagal memasukkan '" + targetPath + "' ke directory index."));
        }
    }

    // --- Fase index + footer ---
    const int64_t indexOffset = outOffset;
    std::string indexHashHex;
    int64_t totalSize = 0;
    if (!WriteIndexAndFooter(outFd, indexOffset, src, newEntries, newRoot,
                             &indexHashHex, &totalSize, &error)) {
        return WriteJson(outJson, outJsonSize, ErrJson(error));
    }
    fsync(outFd);

    // --- Verifikasi: baca ulang .pak hasil ---
    std::vector<std::pair<std::string, std::string>> expected;
    for (size_t i = 0; i < newEntries.size(); ++i) {
        expected.push_back(std::make_pair(newEntries[i].path, HexOf(newEntries[i].hash, 20)));
    }
    if (!VerifyOutput(outFd, totalSize, expected, src.version, src.mountPoint, &error)) {
        return WriteJson(outJson, outJsonSize, ErrJson(error));
    }

    std::string warningsJson = "[";
    for (size_t i = 0; i < warnings.size(); ++i) {
        if (i) warningsJson += ",";
        warningsJson += "\"" + JsonEscape(warnings[i]) + "\"";
    }
    warningsJson += "]";
    std::string json = "{\"ok\":true";
    if (op == OpKind::kReplace) json += ",\"replaced\":\"" + JsonEscape(targetPath) + "\"";
    if (op == OpKind::kAdd) json += ",\"added\":\"" + JsonEscape(targetPath) + "\"";
    if (op == OpKind::kRemove) json += ",\"removed\":\"" + JsonEscape(targetPath) + "\"";
    json += ",\"method\":\"" + JsonEscape(resultMethod) + "\"";
    json += ",\"newSize\":" + std::to_string(totalSize);
    json += ",\"entries\":" + std::to_string(newEntries.size());
    json += ",\"pakVersion\":" + std::to_string(src.version);
    json += ",\"warnings\":" + warningsJson;
    json += "}";
    return WriteJson(outJson, outJsonSize, json);
}

} // namespace

int RepackListEpicFd(int fd, int64_t fileSize, const char* fileName,
                     char* outJson, size_t outJsonSize) {
    gtade::GuardEnforceForOp(gtade::kOpOpen);
    if (fd < 0 || !fileName || !outJson || outJsonSize == 0) return -1;
    EpicPak pak;
    std::string error;
    if (!LoadEpicPak(fd, fileSize, fileName, &pak, &error)) {
        return WriteJson(outJson, outJsonSize, ErrJson(error));
    }
    return WriteJson(outJson, outJsonSize, EntriesJson(pak));
}

int RepackReplaceFd(int srcFd, int64_t srcSize, const char* srcName,
                    const char* entryPath, int replFd, int64_t replSize,
                    int outFd, char* outJson, size_t outJsonSize) {
    gtade::GuardEnforceForOp(gtade::kOpSave);
    if (srcFd < 0 || replFd < 0 || outFd < 0 || !srcName || !entryPath ||
        !outJson || outJsonSize == 0) {
        return WriteJson(outJson, outJsonSize, ErrJson("Argumen repack tidak valid."));
    }
    return DoRepack(srcFd, srcSize, srcName, entryPath, replFd, replSize,
                    outFd, OpKind::kReplace, outJson, outJsonSize);
}

int RepackAddFd(int srcFd, int64_t srcSize, const char* srcName,
                const char* entryPath, int replFd, int64_t replSize,
                int outFd, char* outJson, size_t outJsonSize) {
    gtade::GuardEnforceForOp(gtade::kOpSave);
    if (srcFd < 0 || replFd < 0 || outFd < 0 || !srcName || !entryPath ||
        !outJson || outJsonSize == 0) {
        return WriteJson(outJson, outJsonSize, ErrJson("Argumen repack tidak valid."));
    }
    return DoRepack(srcFd, srcSize, srcName, entryPath, replFd, replSize,
                    outFd, OpKind::kAdd, outJson, outJsonSize);
}

int RepackRemoveFd(int srcFd, int64_t srcSize, const char* srcName,
                   const char* entryPath, int outFd,
                   char* outJson, size_t outJsonSize) {
    gtade::GuardEnforceForOp(gtade::kOpSave);
    if (srcFd < 0 || outFd < 0 || !srcName || !entryPath ||
        !outJson || outJsonSize == 0) {
        return WriteJson(outJson, outJsonSize, ErrJson("Argumen repack tidak valid."));
    }
    return DoRepack(srcFd, srcSize, srcName, entryPath, -1, 0,
                    outFd, OpKind::kRemove, outJson, outJsonSize);
}

// ---------- Single Engine: validasi + extract (parser Epic yang sama) ----------

int EpicValidateFd(int fd, int64_t fileSize, const char* fileName,
                   char* outJson, size_t outJsonSize) {
    gtade::GuardEnforceForOp(gtade::kOpOpen);
    if (fd < 0 || !fileName || !outJson || outJsonSize == 0) return -1;
    const std::string name = fileName;
    if (!EndsWithPak(fileName)) {
        return WriteJson(outJson, outJsonSize,
            "{\"ok\":false,\"status\":\"INVALID\",\"message\":\"Bukan file .pak: "
            "nama harus berakhiran .pak (contoh: mod lambo.pak). Nama file bebas, "
            "yang penting ekstensinya .pak.\"}");
    }
    if (fileSize <= 0) {
        return WriteJson(outJson, outJsonSize,
            "{\"ok\":false,\"status\":\"INVALID\",\"message\":\"File kosong (ukuran 0).\"}");
    }
    if (fileSize >= 4LL * 1024 * 1024 * 1024) {
        return WriteJson(outJson, outJsonSize,
            "{\"ok\":false,\"status\":\"INVALID\",\"message\":\"File terlalu besar (>= 4 GB).\"}");
    }
    EpicPak pak;
    std::string error;
    if (!LoadEpicPak(fd, fileSize, fileName, &pak, &error)) {
        return WriteJson(outJson, outJsonSize,
            "{\"ok\":false,\"status\":\"INVALID\",\"message\":\"" + JsonEscape(error) + "\"}");
    }
    std::string sha1;
    if (!Sha1RangeFd(fd, 0, fileSize, &sha1)) {
        return WriteJson(outJson, outJsonSize,
            "{\"ok\":false,\"status\":\"INVALID\",\"message\":\"Tidak bisa membaca file.\"}");
    }
    std::string methodsJson = "[";
    for (size_t i = 0; i < pak.methods.size(); ++i) {
        if (i) methodsJson += ",";
        methodsJson += "\"" + JsonEscape(pak.methods[i]) + "\"";
    }
    methodsJson += "]";
    std::string json = "{\"ok\":true,\"status\":\"VALID\",\"message\":\"";
    json += JsonEscape("Struktur .pak valid (Single Engine, parser Epic): versi pak " +
        std::to_string(pak.version) + ", " +
        std::to_string(pak.entries.size()) + " entri, SHA-1 index cocok dengan footer.");
    json += "\",\"fileName\":\"" + JsonEscape(name) + "\",\"fileSize\":" + std::to_string(fileSize);
    json += ",\"sha1\":\"" + sha1 + "\",\"pakVersion\":" + std::to_string(pak.version);
    json += ",\"mountPoint\":\"" + JsonEscape(pak.mountPoint) + "\"";
    json += ",\"numEntries\":" + std::to_string(pak.entries.size());
    json += ",\"compressionMethods\":" + methodsJson;
    json += ",\"indexEncrypted\":false,\"method\":\"SINGLE_ENGINE_EPIC\"}";
    return WriteJson(outJson, outJsonSize, json);
}

namespace {

// Buat direktori secara rekursif (abaikan bila sudah ada).
bool MkdirRecursive(const std::string& path) {
    if (path.empty()) return false;
    std::string cur;
    size_t i = 0;
    if (path[0] == '/') { cur = "/"; i = 1; }
    while (i <= path.size()) {
        const size_t slash = path.find('/', i);
        const std::string part = (slash == std::string::npos)
            ? path.substr(i) : path.substr(i, slash - i);
        if (!part.empty() && part != ".") {
            if (!cur.empty() && cur.back() != '/') cur += '/';
            cur += part;
            if (mkdir(cur.c_str(), 0755) != 0 && errno != EEXIST) return false;
        }
        if (slash == std::string::npos) break;
        i = slash + 1;
    }
    return true;
}

// Path relatif output yang aman dari path entri .pak ("/Game/..."):
// buang "/" awal, tolak komponen ".." / kosong ganda. "" = tidak aman.
std::string SafeRelPath(const std::string& entryPath) {
    if (entryPath.empty()) return "";
    std::string p = entryPath;
    while (!p.empty() && p[0] == '/') p.erase(0, 1);
    if (p.empty()) return "";
    std::string out;
    size_t start = 0;
    while (start <= p.size()) {
        const size_t slash = p.find('/', start);
        const std::string part = (slash == std::string::npos)
            ? p.substr(start) : p.substr(start, slash - start);
        if (part.empty() || part == "." || part == "..") return "";
        if (!out.empty()) out += '/';
        out += part;
        if (slash == std::string::npos) break;
        start = slash + 1;
    }
    return out;
}

// Tulis semua byte ke fd (loop write). false bila gagal.
bool WriteFullFd(int fd, const unsigned char* data, size_t len) {
    size_t done = 0;
    while (done < len) {
        const ssize_t n = write(fd, data + done, len - done);
        if (n <= 0) return false;
        done += (size_t)n;
    }
    return true;
}

// Inflate SATU stream zlib dari fd (offset + panjang terkompresi),
// input dibaca per chunk 64 KB (kChunk) — tidak pernah memuat
// seluruh payload/blok terkompresi ke RAM. Menggantikan pola lama
// (seluruh input di memori) untuk jalur Extract Semua.
// Mengembalikan false bila stream rusak / I/O gagal.
bool InflateStreamFd(int fd, int64_t offset, int64_t compLen, int outFd,
                     EVP_MD_CTX* shaCtx) {
    if (compLen < 0) return false;
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    if (inflateInit(&zs) != Z_OK) return false;
    std::vector<unsigned char> in(kChunk);
    std::vector<unsigned char> out(kChunk);
    int64_t remaining = compLen;
    int64_t pos = offset;
    int ret = Z_OK;
    bool ok = true;
    while (ret != Z_STREAM_END) {
        if (zs.avail_in == 0) {
            if (remaining <= 0) { ok = false; break; }  // input habis, stream belum selesai
            const size_t want = (size_t)(remaining < (int64_t)kChunk
                ? remaining : (int64_t)kChunk);
            if (PreadFull(fd, in.data(), want, pos) != (ssize_t)want) { ok = false; break; }
            zs.next_in = in.data();
            zs.avail_in = (uInt)want;
            pos += (int64_t)want;
            remaining -= (int64_t)want;
        }
        const uInt availInBefore = zs.avail_in;
        zs.next_out = out.data();
        zs.avail_out = (uInt)out.size();
        ret = inflate(&zs, Z_NO_FLUSH);
        const size_t produced = out.size() - zs.avail_out;
        if (produced > 0) {
            if (!WriteFullFd(outFd, out.data(), produced) ||
                EVP_DigestUpdate(shaCtx, out.data(), produced) != 1) {
                ok = false;
                break;
            }
        }
        if (ret != Z_OK && ret != Z_STREAM_END && ret != Z_BUF_ERROR) { ok = false; break; }
        if (produced == 0 && zs.avail_in == availInBefore && ret != Z_STREAM_END) {
            // Tanpa progres: kalau input habis di fd tapi masih tersisa
            // di stream, isi ulang dulu; selain itu stream rusak.
            if (zs.avail_in == 0 && remaining > 0) continue;
            ok = false;
            break;
        }
    }
    inflateEnd(&zs);
    return ok && ret == Z_STREAM_END;
}

// Dekompresi SATU frame zstd dari fd (offset + panjang terkompresi),
// input dibaca per chunk 64 KB via ZSTD streaming — tidak pernah
// memuat seluruh payload/blok ke RAM. Satu frame per panggilan
// (tiap blok UE4 maupun entri tanpa daftar blok = satu frame).
// Mengembalikan false bila frame rusak / I/O gagal.
bool ZstdDecompressStreamFd(int fd, int64_t offset, int64_t compLen, int outFd,
                            EVP_MD_CTX* shaCtx) {
    if (compLen < 0) return false;
    ZSTD_DStream* ds = ZSTD_createDStream();
    if (!ds) return false;
    if (ZSTD_isError(ZSTD_initDStream(ds))) { ZSTD_freeDStream(ds); return false; }
    std::vector<unsigned char> in(kChunk);
    std::vector<unsigned char> out(kChunk);
    ZSTD_inBuffer input = { in.data(), 0, 0 };
    int64_t remaining = compLen;
    int64_t pos = offset;
    bool ok = true;
    bool frameDone = false;
    while (!frameDone) {
        if (input.pos == input.size) {
            if (remaining <= 0) { ok = false; break; }  // input habis, frame belum selesai
            const size_t want = (size_t)(remaining < (int64_t)kChunk
                ? remaining : (int64_t)kChunk);
            if (PreadFull(fd, in.data(), want, pos) != (ssize_t)want) { ok = false; break; }
            input.src = in.data();
            input.size = want;
            input.pos = 0;
            pos += (int64_t)want;
            remaining -= (int64_t)want;
        }
        ZSTD_outBuffer output = { out.data(), out.size(), 0 };
        const size_t ret = ZSTD_decompressStream(ds, &output, &input);
        if (ZSTD_isError(ret)) { ok = false; break; }
        if (output.pos > 0) {
            if (!WriteFullFd(outFd, out.data(), output.pos) ||
                EVP_DigestUpdate(shaCtx, out.data(), output.pos) != 1) {
                ok = false;
                break;
            }
        }
        if (ret == 0) { frameDone = true; break; }  // satu frame selesai
        if (input.pos == input.size && remaining <= 0) { ok = false; break; }  // input habis, frame belum selesai
    }
    ZSTD_freeDStream(ds);
    return ok && frameDone;
}

} // namespace

int EpicExtractAllFd(int fd, int64_t fileSize, const char* fileName,
                     const char* outDir, char* outJson, size_t outJsonSize) {
    gtade::GuardEnforceForOp(gtade::kOpSave);
    if (fd < 0 || !fileName || !outDir || !outJson || outJsonSize == 0) return -1;
    EpicPak pak;
    std::string error;
    if (!LoadEpicPak(fd, fileSize, fileName, &pak, &error)) {
        return WriteJson(outJson, outJsonSize, ErrJson(error));
    }
    const std::string root = outDir;
    if (!MkdirRecursive(root)) {
        return WriteJson(outJson, outJsonSize,
            ErrJson("Tidak bisa membuat folder output extract."));
    }
    // SATU scratch buffer 64 KB untuk seluruh operasi extract ini
    // (dipakai ulang per blok / per chunk — tidak ada alokasi besar
    // per entri, tidak ada load seluruh .pak ke RAM). Helper
    // InflateStreamFd / ZstdDecompressStreamFd di bawah memakai
    // buffer in/out 64 KB sendiri per panggilan (dibebaskan saat
    // kembali), jadi puncak RAM per entri tetap ~192 KB.
    std::vector<unsigned char> buf(kChunk);
    int written = 0;
    std::vector<std::string> failed;
    for (size_t ei = 0; ei < pak.entries.size(); ++ei) {
        const EpicEntry& e = pak.entries[ei];
        if (e.flags & 0x02) continue;  // delete record: tanpa payload
        const std::string rel = SafeRelPath(e.path);
        if (rel.empty()) {
            failed.push_back(e.path + ": path tidak aman");
            continue;
        }
        const std::string dest = root + "/" + rel;
        const size_t slashPos = dest.find_last_of('/');
        if (slashPos != std::string::npos) {
            if (!MkdirRecursive(dest.substr(0, slashPos))) {
                failed.push_back(e.path + ": tidak bisa membuat folder");
                continue;
            }
        }
        const int outFd = open(dest.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (outFd < 0) {
            failed.push_back(e.path + ": tidak bisa membuat file output");
            continue;
        }
        EVP_MD_CTX* shaCtx = EVP_MD_CTX_new();
        bool entryOk = (shaCtx != nullptr) &&
            (EVP_DigestInit_ex(shaCtx, EVP_sha1(), nullptr) == 1);
        std::string entryError;
        if (entryOk) {
            const std::string method = MethodNameOf(pak, e);
            if (method == "None") {
                int64_t remaining = e.size;
                int64_t pos = e.offset;
                while (remaining > 0 && entryOk) {
                    const size_t want = (size_t)(remaining < (int64_t)kChunk
                        ? remaining : (int64_t)kChunk);
                    if (PreadFull(fd, buf.data(), want, pos) != (ssize_t)want) {
                        entryOk = false; entryError = "tidak bisa membaca payload"; break;
                    }
                    if (!WriteFullFd(outFd, buf.data(), want) ||
                        EVP_DigestUpdate(shaCtx, buf.data(), want) != 1) {
                        entryOk = false; entryError = "tidak bisa menulis output"; break;
                    }
                    pos += (int64_t)want;
                    remaining -= (int64_t)want;
                }
            } else if (method == "Zlib") {
                if (e.blocks.empty()) {
                    // Tanpa daftar blok: stream seluruh payload sebagai
                    // satu stream zlib, input dibaca per chunk 64 KB
                    // (tidak pernah memuat seluruh payload ke RAM).
                    if (e.size < 0) {
                        entryOk = false; entryError = "tidak bisa membaca payload";
                    } else if (!InflateStreamFd(fd, e.offset, e.size, outFd, shaCtx)) {
                        entryOk = false; entryError = "dekompresi zlib gagal";
                    }
                } else {
                    for (const auto& b : e.blocks) {
                        const int64_t compLen = b.second - b.first;
                        if (compLen < 0 || compLen > 64LL * 1024 * 1024) {
                            entryOk = false; entryError = "ukuran blok tidak wajar"; break;
                        }
                        if (!InflateStreamFd(fd, e.offset + b.first, compLen, outFd, shaCtx)) {
                            entryOk = false; entryError = "dekompresi zlib gagal"; break;
                        }
                    }
                }
            } else if (method == "Zstd") {
                if (e.blocks.empty()) {
                    // Tanpa daftar blok: stream seluruh payload sebagai
                    // satu frame zstd, input dibaca per chunk 64 KB
                    // (tidak pernah memuat seluruh payload ke RAM).
                    if (e.size < 0) {
                        entryOk = false; entryError = "tidak bisa membaca payload";
                    } else if (!ZstdDecompressStreamFd(fd, e.offset, e.size, outFd, shaCtx)) {
                        entryOk = false; entryError = "dekompresi zstd gagal";
                    }
                } else {
                    for (const auto& b : e.blocks) {
                        const int64_t compLen = b.second - b.first;
                        if (compLen < 0 || compLen > 64LL * 1024 * 1024) {
                            entryOk = false; entryError = "ukuran blok tidak wajar"; break;
                        }
                        if (!ZstdDecompressStreamFd(fd, e.offset + b.first, compLen, outFd, shaCtx)) {
                            entryOk = false; entryError = "dekompresi zstd gagal"; break;
                        }
                    }
                }
            } else {
                entryOk = false;
                entryError = "metode kompresi '" + method + "' tidak didukung extract";
            }
        }
        unsigned char digest[EVP_MAX_MD_SIZE];
        unsigned int digestLen = 0;
        if (entryOk && shaCtx) {
            if (EVP_DigestFinal_ex(shaCtx, digest, &digestLen) != 1) {
                entryOk = false; entryError = "gagal hitung SHA-1";
            } else if (HexOf(digest, digestLen) != HexOf(e.hash, 20)) {
                entryOk = false; entryError = "SHA-1 tidak cocok dengan index";
            }
        }
        if (shaCtx) EVP_MD_CTX_free(shaCtx);
        close(outFd);
        if (!entryOk) {
            unlink(dest.c_str());
            failed.push_back(e.path + ": " + entryError);
        } else {
            ++written;
        }
    }
    std::string failedJson = "[";
    for (size_t i = 0; i < failed.size(); ++i) {
        if (i) failedJson += ",";
        failedJson += "\"" + JsonEscape(failed[i]) + "\"";
    }
    failedJson += "]";
    std::string json = "{\"ok\":true,\"extractRoot\":\"" + JsonEscape(root + "/") + "\"";
    json += ",\"written\":" + std::to_string(written);
    json += ",\"failedCount\":" + std::to_string(failed.size());
    json += ",\"failed\":" + failedJson + "}";
    return WriteJson(outJson, outJsonSize, json);
}

} // namespace gtade
