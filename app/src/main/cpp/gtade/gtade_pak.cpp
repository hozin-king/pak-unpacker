// gtade_pak.cpp — implementasi logika .pak di C++ (lihat gtade_pak.h).
//
// Catatan keamanan: semua buffer dibatasi; tidak ada alokasi sebesar
// file. Index dibaca streaming; mount + count dari 4 KB pertama index.
#include "gtade_pak.h"

#include <openssl/evp.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <unistd.h>
#include <vector>

namespace gtade {
namespace {

const size_t kChunk = 64 * 1024;

bool EndsWithPak(const char* s) {
    if (!s) return false;
    const size_t n = strlen(s);
    if (n < 4) return false;
    const char* ext = s + n - 4;
    return (ext[0] == '.' &&
            (ext[1] == 'p' || ext[1] == 'P') &&
            (ext[2] == 'a' || ext[2] == 'A') &&
            (ext[3] == 'k' || ext[3] == 'K'));
}

// JSON escape minimal untuk string yang masuk ke JSON.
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

// pread penuh: baca tepat `len` byte dari offset (kecuali EOF/error).
// Mengembalikan jumlah byte terbaca, atau -1 bila error.
ssize_t PreadFull(int fd, void* buf, size_t len, int64_t offset) {
    size_t done = 0;
    while (done < len) {
        const ssize_t n = pread(fd, (char*)buf + done, len - done, offset + (int64_t)done);
        if (n < 0) return -1;
        if (n == 0) break; // EOF
        done += (size_t)n;
    }
    return (ssize_t)done;
}

// SHA-1 streaming atas range [offset, offset+len) via pread.
bool Sha1Range(int fd, int64_t offset, int64_t len, std::string* outHex) {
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
            const ssize_t n = PreadFull(fd, buf.data(), want, pos);
            if (n != (ssize_t)want) { ok = false; break; }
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

uint32_t ReadU32Le(const unsigned char* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

int64_t ReadI64Le(const unsigned char* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= (uint64_t)p[i] << (8 * i);
    return (int64_t)v;
}

// Parse FString UE dari buffer: i32 len (negatif = UTF-16LE).
// Mengembalikan posisi setelah string, atau -1 bila gagal.
int ParseFString(const unsigned char* b, size_t size, size_t pos, std::string* out) {
    if (pos + 4 > size) return -1;
    const int32_t len = (int32_t)ReadU32Le(b + pos);
    pos += 4;
    if (len == 0) { *out = ""; return (int)pos; }
    if (len < 0) {
        const size_t n = (size_t)(-len);
        if (pos + n * 2 > size) return -1;
        // UTF-16LE -> ASCII sederhana (nama mount selalu ASCII).
        std::string s;
        for (size_t i = 0; i < n; ++i) {
            const unsigned char c = b[pos + i * 2];
            if (c == 0) break;
            s += (char)c;
        }
        *out = s;
        return (int)(pos + n * 2);
    }
    if (pos + (size_t)len > size) return -1;
    std::string s((const char*)b + pos, (size_t)len);
    while (!s.empty() && s.back() == '\0') s.pop_back();
    *out = s;
    return (int)(pos + (size_t)len);
}

struct StdFooter {
    int version = 0;
    int64_t indexOffset = 0;
    int64_t indexSize = 0;
    std::string indexHashHex;
    bool indexEncrypted = false;
    std::vector<std::string> compressionMethods;
};

// Cari magic standar 0x5A6F12E1 (byte: E1 12 6F 5A) di tail, parse footer.
// FPakInfo: guid 16 + bEncryptedIndex 1 SEBELUM magic (v7+); sesudah magic:
// versi (4) + indexOffset (8) + indexSize (8) + indexHash (20) +
// [v9: frozen 1 byte] + [v8A: 4 x 32 byte nama metode; v8B+: 5 x 32 byte].
// V8A vs V8B dibedakan dari ukuran footer (189 vs 221 byte). Footer
// WAJIB berakhir tepat di EOF (menolak magic palsu di data index).
bool ParseStdFooter(const unsigned char* tail, size_t tailSize, StdFooter* out) {
    static const unsigned char kMagic[4] = {0xE1, 0x12, 0x6F, 0x5A};
    for (size_t i = 0; i + 4 <= tailSize; ++i) {
        if (memcmp(tail + i, kMagic, 4) != 0) continue;
        if (i + 4 + 4 + 8 + 8 + 20 > tailSize) continue;
        const unsigned char* p = tail + i + 4;
        StdFooter f;
        f.version = (int)ReadU32Le(p); p += 4;
        if (f.version < 1 || f.version > 99) continue;
        f.indexOffset = ReadI64Le(p); p += 8;
        f.indexSize = ReadI64Le(p); p += 8;
        f.indexHashHex = HexOf(p, 20); p += 20;
        if (f.version >= 8) {
            // v9 punya 1 byte frozen sebelum daftar metode.
            if (f.version == 9) {
                if ((size_t)(p - tail) + 1 > tailSize) continue;
                p += 1;
            }
            // v8: 189 byte (V8A, 4 slot) vs 221 byte (V8B, 5 slot).
            int slotCount = 5;
            if (f.version == 8 && i >= 17) {
                const size_t footerSize = (tailSize - i) + 17;
                if (footerSize == 189) slotCount = 4;
                else if (footerSize != 221) continue;
            }
            for (int m = 0; m < slotCount; ++m) {
                if (p + 32 > tail + tailSize) break;
                std::string s((const char*)p, 32);
                while (!s.empty() && (s.back() == '\0' || s.back() == ' ')) s.pop_back();
                if (!s.empty()) f.compressionMethods.push_back(s);
                p += 32;
            }
            // Footer harus berakhir tepat di EOF.
            if ((size_t)(p - tail) != tailSize) continue;
        }
        f.indexEncrypted = (i >= 1 && tail[i - 1] == 1);
        *out = f;
        return true;
    }
    return false;
}

bool HasPubgmMagic(const unsigned char* tail, size_t tailSize) {
    if (tailSize < 45) return false;
    const size_t off = tailSize - 45;
    // bEncrypted(1) + magic(4) little-endian: 06 04 6E 50
    return tail[off + 1] == 0x06 && tail[off + 2] == 0x04 &&
           tail[off + 3] == 0x6E && tail[off + 4] == 0x50;
}

std::string FormatSize(int64_t n) {
    if (n < 0) return "?";
    const char* units[] = {"B", "KB", "MB", "GB"};
    double x = (double)n;
    int i = 0;
    while (x >= 1024.0 && i < 3) { x /= 1024.0; ++i; }
    char buf[32];
    snprintf(buf, sizeof(buf), "%.1f %s", x, units[i]);
    return buf;
}

int WriteJson(char* out, size_t outSize, const std::string& json) {
    if (outSize == 0) return -1;
    const size_t n = json.size() < outSize - 1 ? json.size() : outSize - 1;
    memcpy(out, json.data(), n);
    out[n] = '\0';
    return 0;
}

std::string InvalidJson(const std::string& message) {
    return std::string("{\"ok\":false,\"status\":\"INVALID\",\"message\":\"") +
           JsonEscape(message) + "\"}";
}

} // namespace

bool HasPakExtension(const char* fileName) {
    return EndsWithPak(fileName);
}

int Sha1Fd(int fd, int64_t fileSize, char* outHex41) {
    if (fd < 0 || fileSize < 0 || !outHex41) return -1;
    std::string hex;
    if (!Sha1Range(fd, 0, fileSize, &hex)) return -1;
    if (hex.size() != 40) return -1;
    memcpy(outHex41, hex.c_str(), 41);
    return 0;
}

int ValidatePakFd(int fd, int64_t fileSize, const char* fileName,
                  char* outJson, size_t outJsonSize) {
    if (fd < 0 || !fileName || !outJson || outJsonSize == 0) return -1;
    const std::string name = fileName;

    if (!EndsWithPak(fileName)) {
        return WriteJson(outJson, outJsonSize, InvalidJson(
            "Bukan file .pak: nama harus berakhiran .pak (contoh: mod lambo.pak). "
            "Nama file bebas, yang penting ekstensinya .pak."));
    }
    if (fileSize <= 0) {
        return WriteJson(outJson, outJsonSize, InvalidJson("File kosong (ukuran 0). Pilih file .pak yang valid."));
    }
    if (fileSize >= kAbsoluteLimitBytes) {
        return WriteJson(outJson, outJsonSize, InvalidJson("File terlalu besar (>= 4 GB). Batas praktis ZIP/SAF Android."));
    }

    std::string warningsJson;
    bool hasWarning = false;
    if (fileSize > kLargeModWarningBytes) {
        warningsJson = "\"Ukuran " + FormatSize(fileSize) +
            " sangat besar untuk mod .pak biasa — pastikan ini memang file mod, bukan pak game asli.\"";
        hasWarning = true;
    }

    // SHA-1 streaming seluruh file.
    std::string sha1;
    if (!Sha1Range(fd, 0, fileSize, &sha1)) {
        return WriteJson(outJson, outJsonSize, InvalidJson("Tidak bisa membaca file yang dipilih."));
    }

    // Ekor file saja (maks 8 KB).
    const size_t tailLen = (size_t)(fileSize < kTailBytes ? fileSize : kTailBytes);
    std::vector<unsigned char> tail(tailLen);
    if (PreadFull(fd, tail.data(), tailLen, fileSize - (int64_t)tailLen) != (ssize_t)tailLen) {
        return WriteJson(outJson, outJsonSize, InvalidJson("Tidak bisa membaca ekor file."));
    }

    // 1) Keluarga standar Epic — jalur utama GTA DE.
    StdFooter footer;
    if (ParseStdFooter(tail.data(), tailLen, &footer)) {
        if (footer.version < 1) {
            return WriteJson(outJson, outJsonSize, InvalidJson("Versi pak tidak valid."));
        }
        if (footer.indexOffset < 0 || footer.indexSize <= 0 ||
            footer.indexOffset + footer.indexSize > fileSize) {
            return WriteJson(outJson, outJsonSize, InvalidJson(
                "Index pak di luar ukuran file. File corrupt."));
        }
        if (footer.indexSize > kMaxIndexBytes) {
            return WriteJson(outJson, outJsonSize, InvalidJson(
                "Index pak terlalu besar. File kemungkinan corrupt / bukan mod .pak biasa."));
        }
        if (footer.version > 11) {
            if (hasWarning) warningsJson += ",";
            warningsJson += "\"Versi pak " + std::to_string(footer.version) +
                " lebih baru dari yang dikenal (<=11) — validasi dicoba dengan tata letak modern terakhir.\"";
            hasWarning = true;
        }
        if (footer.indexEncrypted) {
            std::string json = "{\"ok\":false,\"status\":\"NEEDS_KEY\",\"message\":\"";
            json += JsonEscape("Pak terenkripsi (versi pak " + std::to_string(footer.version) +
                "). Buka dulu di layar Unpack utama dan buktikan kunci AES-256 lewat SHA-1 index, baru install.");
            json += "\",\"fileName\":\"" + JsonEscape(name) + "\",\"fileSize\":" + std::to_string(fileSize);
            json += ",\"sha1\":\"" + sha1 + "\",\"pakVersion\":" + std::to_string(footer.version);
            json += ",\"indexEncrypted\":true,\"method\":\"STREAMING_STD\"}";
            return WriteJson(outJson, outJsonSize, json);
        }
        // SHA-1 index streaming (chunked, tanpa load seluruh index).
        std::string indexSha1;
        if (!Sha1Range(fd, footer.indexOffset, footer.indexSize, &indexSha1)) {
            return WriteJson(outJson, outJsonSize, InvalidJson("Tidak bisa membaca index pak."));
        }
        if (indexSha1 != footer.indexHashHex) {
            return WriteJson(outJson, outJsonSize, InvalidJson(
                "SHA-1 index tidak cocok dengan footer — index corrupt atau dekripsi gagal. File ditolak."));
        }
        // Mount + jumlah entri dari 4 KB pertama index.
        std::string mount;
        int numEntries = -1;
        {
            const size_t headLen = (size_t)(footer.indexSize < 4096 ? footer.indexSize : 4096);
            std::vector<unsigned char> head(headLen);
            if (PreadFull(fd, head.data(), headLen, footer.indexOffset) == (ssize_t)headLen) {
                const int afterMount = ParseFString(head.data(), headLen, 0, &mount);
                if (afterMount >= 0 && (size_t)afterMount + 4 <= headLen) {
                    const int32_t count = (int32_t)ReadU32Le(head.data() + afterMount);
                    if (count >= 0) numEntries = count;
                }
            }
        }
        std::string methodsJson = "[";
        for (size_t i = 0; i < footer.compressionMethods.size(); ++i) {
            if (i) methodsJson += ",";
            methodsJson += "\"" + JsonEscape(footer.compressionMethods[i]) + "\"";
        }
        methodsJson += "]";
        const std::string status = hasWarning ? "VALID_WITH_WARNINGS" : "VALID";
        std::string json = "{\"ok\":true,\"status\":\"" + status + "\",\"message\":\"";
        json += JsonEscape("Struktur .pak valid: SHA-1 index cocok dengan footer, versi pak " +
            std::to_string(footer.version) +
            (numEntries >= 0 ? ", " + std::to_string(numEntries) + " entri." : "."));
        json += "\",\"fileName\":\"" + JsonEscape(name) + "\",\"fileSize\":" + std::to_string(fileSize);
        json += ",\"sha1\":\"" + sha1 + "\",\"pakVersion\":" + std::to_string(footer.version);
        json += ",\"mountPoint\":\"" + JsonEscape(mount) + "\"";
        json += ",\"numEntries\":" + std::to_string(numEntries);
        json += ",\"compressionMethods\":" + methodsJson;
        json += ",\"indexEncrypted\":false,\"method\":\"STREAMING_STD\"";
        if (hasWarning) json += ",\"warnings\":[" + warningsJson + "]";
        json += "}";
        return WriteJson(outJson, outJsonSize, json);
    }

    // 2) Keluarga PUBGM — butuh engine native (butuh path file).
    if (HasPubgmMagic(tail.data(), tailLen)) {
        std::string json = "{\"ok\":false,\"status\":\"NATIVE_REQUIRED\",\"message\":\"";
        json += JsonEscape("Pak keluarga PUBGM terdeteksi — validasi lanjut lewat engine native.");
        json += "\",\"fileName\":\"" + JsonEscape(name) + "\",\"fileSize\":" + std::to_string(fileSize);
        json += ",\"sha1\":\"" + sha1 + "\",\"method\":\"NATIVE\"}";
        return WriteJson(outJson, outJsonSize, json);
    }

    return WriteJson(outJson, outJsonSize, InvalidJson(
        "Bukan file .pak Unreal yang dikenal: magic/footer standar Epic maupun keluarga PUBGM "
        "tidak ditemukan di ekor file. File mungkin corrupt atau bukan .pak."));
}

int CopyFd(int srcFd, int dstFd, int64_t size,
           char* outJson, size_t outJsonSize) {
    if (srcFd < 0 || dstFd < 0 || size < 0 || !outJson || outJsonSize == 0) return -1;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) {
        return WriteJson(outJson, outJsonSize,
            "{\"ok\":false,\"code\":-1,\"error\":\"Gagal siapkan SHA-1.\"}");
    }
    std::vector<unsigned char> buf(kChunk);
    bool ok = false;
    std::string error;
    int64_t copied = 0;
    if (EVP_DigestInit_ex(ctx, EVP_sha1(), nullptr) != 1) {
        error = "Gagal siapkan SHA-1.";
    } else {
        ok = true;
        int64_t pos = 0;
        while (pos < size && ok) {
            const size_t want = (size_t)(size - pos < (int64_t)kChunk ? size - pos : (int64_t)kChunk);
            const ssize_t n = PreadFull(srcFd, buf.data(), want, pos);
            if (n != (ssize_t)want) { ok = false; error = "Gagal membaca file sumber."; break; }
            if (EVP_DigestUpdate(ctx, buf.data(), want) != 1) { ok = false; error = "Gagal hitung SHA-1."; break; }
            size_t written = 0;
            while (written < want) {
                const ssize_t w = write(dstFd, buf.data() + written, want - written);
                if (w <= 0) { ok = false; error = "Gagal menulis ke file tujuan."; break; }
                written += (size_t)w;
            }
            if (!ok) break;
            pos += (int64_t)want;
            copied = pos;
        }
        if (ok) {
            unsigned char digest[EVP_MAX_MD_SIZE];
            unsigned int digestLen = 0;
            if (EVP_DigestFinal_ex(ctx, digest, &digestLen) != 1) {
                ok = false; error = "Gagal hitung SHA-1.";
            } else {
                const std::string srcSha1 = HexOf(digest, digestLen);
                fsync(dstFd);
                // Verifikasi: SHA-1 ulang file tujuan (baca-balik).
                std::string dstSha1;
                if (!Sha1Range(dstFd, 0, size, &dstSha1)) {
                    ok = false; error = "Salinan tidak bisa dibaca ulang untuk verifikasi.";
                } else if (dstSha1 != srcSha1) {
                    ok = false; error = "SHA-1 salinan tidak cocok dengan sumber — copy corrupt.";
                } else {
                    std::string json = "{\"ok\":true,\"copied\":" + std::to_string(copied) +
                        ",\"sha1\":\"" + srcSha1 + "\"}";
                    EVP_MD_CTX_free(ctx);
                    return WriteJson(outJson, outJsonSize, json);
                }
            }
        }
    }
    EVP_MD_CTX_free(ctx);
    return WriteJson(outJson, outJsonSize,
        "{\"ok\":false,\"code\":-2,\"error\":\"" + JsonEscape(error) + "\"}");
}

int SafeTargetName(const char* raw, char* out, size_t outSize) {
    if (!raw || !out || outSize == 0) return -1;
    // Trim spasi ujung.
    while (*raw == ' ' || *raw == '\t') ++raw;
    size_t len = strlen(raw);
    while (len > 0 && (raw[len - 1] == ' ' || raw[len - 1] == '\t')) --len;
    if (len == 0) return -1;
    if (len >= outSize) return -1;
    for (size_t i = 0; i < len; ++i) {
        if (raw[i] == '/' || raw[i] == '\\') return -1;
    }
    if (strstr(raw, "..") != nullptr) return -1;
    if (strcmp(raw, ".") == 0 || strcmp(raw, "..") == 0) return -1;
    char tmp[512];
    if (len >= sizeof(tmp)) return -1;
    memcpy(tmp, raw, len);
    tmp[len] = '\0';
    if (!EndsWithPak(tmp)) return -1;
    memcpy(out, tmp, len + 1);
    return 0;
}

int ToggleName(const char* name, bool enable, char* out, size_t outSize) {
    if (!name || !out || outSize == 0) return -1;
    const std::string s = name;
    std::string result;
    if (enable) {
        const std::string suffix = ".pak.disabled";
        if (s.size() <= suffix.size() ||
            s.compare(s.size() - suffix.size(), suffix.size(), suffix) != 0) {
            return -1;
        }
        result = s.substr(0, s.size() - suffix.size() + 4); // buang ".disabled"
    } else {
        if (!EndsWithPak(name)) return -1;
        // Tolak bila sudah .disabled.
        if (s.size() >= 13 &&
            s.compare(s.size() - 13, 13, ".pak.disabled") == 0) {
            return -1;
        }
        result = s + ".disabled";
    }
    if (result.size() + 1 > outSize) return -1;
    memcpy(out, result.c_str(), result.size() + 1);
    return 0;
}

} // namespace gtade
