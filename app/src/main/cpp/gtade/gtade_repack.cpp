// gtade_repack.cpp — implementasi repack / edit-save .pak Epic (lihat gtade_repack.h).
//
// FORMAT YANG DIIMPLEMENTASIKAN (UE4.26, pak v8..v11) — diverifikasi
// terhadap trumank/repak commit cf18345e (entry.rs, pak.rs, footer.rs):
// - Footer (di ekor file): GUID 16 byte (v7+) + bEncryptedIndex 1 byte
//   (v4+) + magic 0x5A6F12E1 + versi u32 (VERSI MAJOR: 8 untuk V8A
//   maupun V8B, 11 untuk V11) + indexOffset i64 + indexSize i64 +
//   indexHash (SHA-1, 20 byte) + [v9: frozen 1 byte] + [v8A: 4 x 32
//   byte nama metode; v8B+: 5 x 32 byte]. V8A vs V8B dibedakan dari
//   UKURAN footer (189 vs 221 byte), bukan dari field versi.
//   Footer WAJIB berakhir tepat di EOF (cek ini menolak magic palsu
//   yang kebetulan muncul di data index).
// - Record entri STANDAR (v2..v11): offset i64, compressed i64,
//   uncompressed i64, compression index (v8A: 1 byte u8; selain itu
//   SATU u32; nilai tersimpan = slot+1, 0 = None), timestamp i64
//   HANYA v1/v2, hash SHA-1 20 byte, [v3+ DAN terkompresi: u32 jumlah
//   blok + blok (i64 start, i64 end)], flags u8 (bit 0 = terenkripsi,
//   bit 1 = delete) [v3+], compression block size u32 [v3+].
//   TIDAK ADA guid per-entri (guid 16 byte hanya ada di footer).
//   Blok v5+ relatif terhadap offset entri (blok pertama mulai dari
//   ukuran header); blok v3/v4 absolut. Offset entri menunjuk ke
//   HEADER entri di bagian data (bukan ke data mentah); data mulai
//   di offset + ukuran header standar.
// - Index v<=9 (FLAT): FString mount + u32 jumlah entri + per entri
//   (FString path + record standar). TIDAK ADA directory tree.
// - Index v10/v11: FString mount + u32 jumlah entri + u64 path hash
//   seed + [u32 ada-PHI + (offset i64, size i64, hash 20)] +
//   [u32 ada-FDI + (offset i64, size i64, hash 20)] + u32 ukuran blob
//   entri ter-encode + blob + u32 jumlah entri non-encode + record
//   standar. Blob PHI/FDI berada DI LUAR region index utama (setelah
//   index, sebelum footer) dan punya hash SHA-1 sendiri. Path berasal
//   dari FDI (nama dir tanpa "/" awal + nama file). Entri ter-encode
//   TIDAK punya hash SHA-1 per-entri dan TIDAK punya flag delete.
// - Entri ter-encode (v10+): u32 flags — bit 0-5 kode ukuran blok
//   (0x3F = baca u32 penuh, selain itu kode<<11), bit 6-21 jumlah blok
//   (16 bit), bit 22 terenkripsi, bit 23-28 slot kompresi+1 (6 bit),
//   bit 29 ukuran-terkompresi-muat-u32, bit 30 ukuran-asli-muat-u32,
//   bit 31 offset-muat-u32; lalu offset / uncompressed / compressed
//   sebagai u32 atau u64 sesuai flag (compressed dihilangkan bila
//   tanpa kompresi, = uncompressed); blok dibangun dari offset_base
//   = ukuran serialisasi standar entri itu.
// - Path hash (penulisan v10/v11): FNV-1a 64 atas path lowercase
//   yang di-encode UTF-16LE, hash awal = 0xcbf29ce484222325 + seed,
//   prima 0x100000001b3. Writer menulis PHI DAN FDI (seperti repak).
// - Oodle: TIDAK didukung dekompresi di HP ini (library Oodle milik
//   RAD Game Tools, proprietary; tidak ada reimplementasi open-source
//   yang layak dibundel; repak sendiri memuatnya dinamis dari
//   distribusi resmi Epic). Entri Oodle tetap TERDAFTAR dan payload-nya
//   disalin verbatim saat repack, tapi EXTRACT entri Oodle ditolak
//   dengan pesan jelas — TIDAK PERNAH disimpan diam-diam sebagai None.
// - Index terenkripsi (AES-256 ECB, 16 byte/blok): didukung BACA
//   dengan kunci yang diberikan pemanggil; kunci terbukti benar bila
//   SHA-1 index (plaintext ATAU ciphertext — kedua konvensi dicoba)
//   cocok dengan footer DAN index berhasil di-parse. Output repack
//   SELALU ditulis tanpa enkripsi.
//
// PERINGATAN KEJUJURAN (baca sebelum memakai di game):
// Kode ini BELUM di-build / diuji terhadap .pak GTA DE asli (sesuai
// batasan tugas ini). Sebelum .pak hasil repack dipakai di game, WAJIB
// diverifikasi dulu dengan UnrealPak di PC terhadap .pak GTA DE asli
// (lihat DESIGN-GTA-DE.md §8): buka .pak hasil dengan UnrealPak,
// pastikan daftar isinya sama dan file pengganti terbaca. Jangan
// distribusikan .pak hasil repack sebelum verifikasi itu lolos.
// Fungsi di sini memverifikasi konsistensi internal (parse ulang +
// SHA-1), tapi itu TIDAK menggantikan verifikasi terhadap
// game/UnrealPak yang sebenarnya.
#include "gtade_repack.h"

#include <openssl/evp.h>
#include <zlib.h>
#include "zstd.h"

#include <algorithm>
#include <cctype>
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

// Parse string hex (64 karakter = kunci AES-256) jadi 32 byte.
// false bila format salah.
bool HexToBytes32(const char* hex, unsigned char out32[32]) {
    if (!hex) return false;
    const size_t n = strlen(hex);
    if (n != 64) return false;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (int i = 0; i < 32; ++i) {
        const int hi = nibble(hex[i * 2]);
        const int lo = nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out32[i] = (unsigned char)((hi << 4) | lo);
    }
    return true;
}

// Dekripsi AES-256 ECB in-place (tanpa padding; panjang harus
// kelipatan 16). Dipakai untuk index .pak terenkripsi UE (repak
// memakai ECB per blok 16 byte yang sama). false bila gagal.
bool Aes256EcbDecryptInPlace(unsigned char* data, size_t len,
                            const unsigned char key32[32]) {
    if (!data || len == 0 || (len % 16) != 0 || !key32) return false;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    bool ok = false;
    int outLen = 0;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_ecb(), nullptr, key32, nullptr) == 1 &&
        EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
        EVP_DecryptUpdate(ctx, data, &outLen, data, (int)len) == 1 &&
        outLen == (int)len) {
        int finalLen = 0;
        if (EVP_DecryptFinal_ex(ctx, data + outLen, &finalLen) == 1 && finalLen == 0) {
            ok = true;
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    return ok;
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

// Bandingkan dua path .pak dengan mengabaikan SATU "/" di awal —
// path v10/v11 dari FDI tidak berawalan "/", path input user selalu
// dinormalisasi berawalan "/". Keduanya menunjuk file yang sama.
// (Dideklarasi di depan karena dipakai VerifyOutput; definisi ada di
// bagian operasi di bawah.)
std::string StripOneLeadingSlash(const std::string& s);
bool SamePakPath(const std::string& a, const std::string& b);

// ---------- FNV-1a 64 path hash (penulisan index v10/v11, seperti repak) ----------

// Encode string UTF-8 ke UTF-16LE (lowercase ASCII dulu), lalu FNV-1a 64.
uint64_t Fnv64Path(const std::string& path, uint64_t seed) {
    uint64_t hash = 0xcbf29ce484222325ULL + seed;
    const uint64_t kPrime = 0x100000001b3ULL;
    auto feedByte = [&](unsigned char b) {
        hash ^= (uint64_t)b;
        hash *= kPrime;
    };
    auto feedU16 = [&](uint32_t cp) {
        // Lowercase ASCII saja (path .pak praktis selalu ASCII).
        if (cp >= 'A' && cp <= 'Z') cp += 32;
        if (cp < 0x10000) {
            feedByte((unsigned char)(cp & 0xFF));
            feedByte((unsigned char)((cp >> 8) & 0xFF));
        } else {
            cp -= 0x10000;
            const uint32_t hi = 0xD800 + (cp >> 10);
            const uint32_t lo = 0xDC00 + (cp & 0x3FF);
            feedByte((unsigned char)(hi & 0xFF));
            feedByte((unsigned char)((hi >> 8) & 0xFF));
            feedByte((unsigned char)(lo & 0xFF));
            feedByte((unsigned char)((lo >> 8) & 0xFF));
        }
    };
    // Decode UTF-8 per code point (byte mentah bila tidak valid).
    size_t i = 0;
    while (i < path.size()) {
        const unsigned char c = (unsigned char)path[i];
        if (c < 0x80) {
            feedU16(c);
            ++i;
        } else if ((c & 0xE0) == 0xC0 && i + 1 < path.size()) {
            feedU16(((uint32_t)(c & 0x1F) << 6) | (uint32_t)((unsigned char)path[i + 1] & 0x3F));
            i += 2;
        } else if ((c & 0xF0) == 0xE0 && i + 2 < path.size()) {
            feedU16(((uint32_t)(c & 0x0F) << 12) |
                    ((uint32_t)((unsigned char)path[i + 1] & 0x3F) << 6) |
                    (uint32_t)((unsigned char)path[i + 2] & 0x3F));
            i += 3;
        } else if ((c & 0xF8) == 0xF0 && i + 3 < path.size()) {
            feedU16(((uint32_t)(c & 0x07) << 18) |
                    ((uint32_t)((unsigned char)path[i + 1] & 0x3F) << 12) |
                    ((uint32_t)((unsigned char)path[i + 2] & 0x3F) << 6) |
                    (uint32_t)((unsigned char)path[i + 3] & 0x3F));
            i += 4;
        } else {
            feedU16(c);
            ++i;
        }
    }
    return hash;
}

// ---------- struktur index Epic ----------

struct EpicEntry {
    std::string path;  // path lengkap seperti tersimpan di index sumber
    int64_t offset = 0;        // posisi HEADER entri di bagian data file
    int64_t size = 0;          // ukuran data TERKOMPRESI (tanpa header)
    int64_t uncompressedSize = 0;
    // Nilai metode tersimpan: 0 = None, selain itu slot+1 (v8A: 1 byte,
    // selain itu u32). BUKAN nomor FName.
    uint32_t storedMethod = 0;
    unsigned char hash[20] = {0};
    bool hasHash = false;      // false = entri ter-encode v10+ (tanpa hash)
    bool isEncoded = false;    // true = dibaca dari format ter-encode v10+
    // Blok (start/end) SEPERTI TERSIMPAN: relatif thd offset entri (v5+),
    // absolut (v3/v4). Untuk v8..v11 selalu relatif, blok pertama mulai
    // dari ukuran header standar.
    std::vector<std::pair<int64_t, int64_t>> blocks;
    uint8_t flags = 0;         // bit 0 = terenkripsi, bit 1 = delete record
    uint32_t blockSize = 0;
};

// Tree direktori — HANYA warisan format lama (v<=9 TIDAK memakai tree,
// index v<=9 itu FLAT). Struktur + helper di bawah dipertahankan supaya
// tidak ada fungsi yang dihapus, tapi parser/writer baru TIDAK memakainya.
struct EpicDir {
    std::map<std::string, int32_t> files;
    std::map<std::string, EpicDir> subdirs;
};

struct EpicPak {
    int version = 0;           // versi major (8, 9, 10, 11)
    bool isV8A = false;        // true bila footer 189 byte (4 slot metode)
    std::string mountPoint;
    std::vector<EpicEntry> entries;
    std::vector<std::string> methods;  // nama metode per slot footer
    std::vector<unsigned char> methodsBlock;  // 4x32 (v8A) / 5x32 byte verbatim
    unsigned char guid[16] = {0};
    int64_t indexOffset = 0;
    int64_t indexSize = 0;
    uint64_t pathHashSeed = 0;  // v10/v11 saja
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

// Ukuran serialisasi standar satu record entri (repak
// Entry::get_serialized_size): dipakai untuk posisi data (offset +
// ukuran ini) dan untuk offset_base entri ter-encode.
uint64_t StandardEntrySize(int version, bool isV8A, bool compressed,
                           uint32_t blockCount) {
    uint64_t size = 0;
    size += 8;  // offset
    size += 8;  // compressed
    size += 8;  // uncompressed
    size += isV8A ? 1 : 4;  // compression index (u8 v8A, u32 lainnya)
    // Timestamp hanya v1/v2 — tidak didukung (versi didukung 8..11).
    (void)version;
    size += 20;  // hash SHA-1
    if (compressed) size += 4 + (uint64_t)16 * blockCount;  // daftar blok
    size += 1;  // flags
    size += 4;  // compression block size (v3+)
    return size;
}

// Parse record entri STANDAR (repak Entry::read): offset, compressed,
// uncompressed, compression index (SATU u8/u32, nilai = slot+1,
// 0=None), hash 20 byte, [v3+ DAN terkompresi: daftar blok], flags
// u8 [v3+], block size u32 [v3+]. TIDAK ADA guid per-entri.
bool ParseEntryStandard(Cursor* c, int version, bool isV8A, EpicEntry* e) {
    e->offset = c->I64();
    e->size = c->I64();
    e->uncompressedSize = c->I64();
    if (!c->ok) return false;
    e->storedMethod = isV8A ? (uint32_t)c->U8() : c->U32();
    if (!c->ok) return false;
    if (!c->Bytes(e->hash, 20)) return false;
    e->hasHash = true;
    e->isEncoded = false;
    const bool compressed = (e->storedMethod != 0);
    if (version >= 3 && compressed) {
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
    }
    if (version >= 3) {
        e->flags = c->U8();
        e->blockSize = c->U32();
    }
    if (!c->ok) return false;
    if (e->offset < 0 || e->size < 0 || e->uncompressedSize < 0) return false;
    return true;
}

// Tulis record entri STANDAR (repak Entry::write). indexLocation=true:
// field offset = offset asli (untuk index); false: offset = 0 (untuk
// header di bagian data, seperti repak EntryLocation::Data).
void WriteEntryStandard(std::vector<unsigned char>* out, int version,
                        bool isV8A, const EpicEntry& e, bool indexLocation) {
    (void)version;
    AppendI64(out, indexLocation ? e.offset : 0);
    AppendI64(out, e.size);
    AppendI64(out, e.uncompressedSize);
    if (isV8A) {
        out->push_back((unsigned char)(e.storedMethod & 0xFF));
    } else {
        AppendU32(out, e.storedMethod);
    }
    if (e.hasHash) {
        AppendBytes(out, e.hash, 20);
    } else {
        // Entri asal ter-encode tidak punya hash — tulis 20 byte nol
        // (UE menganggap hash nol = tidak ada hash untuk diverifikasi).
        const unsigned char zero[20] = {0};
        AppendBytes(out, zero, 20);
    }
    const bool compressed = (e.storedMethod != 0);
    if (compressed) {
        AppendI32(out, (int32_t)e.blocks.size());
        for (const auto& b : e.blocks) {
            AppendI64(out, b.first);
            AppendI64(out, b.second);
        }
    }
    out->push_back(e.flags);
    AppendU32(out, e.blockSize);
}

// Parse record entri TER-ENCODE v10+ (repak Entry::read_encoded).
// Cursor menunjuk ke blob entri ter-encode (bukan index utama).
bool ParseEntryEncoded(Cursor* c, int version, bool isV8A, EpicEntry* e) {
    const uint32_t bits = c->U32();
    if (!c->ok) return false;
    const uint32_t comp = (bits >> 23) & 0x3f;  // slot+1, 0 = None
    const bool encrypted = (bits & (1u << 22)) != 0;
    const uint32_t blockCount = (bits >> 6) & 0xffff;
    uint32_t blockSize = bits & 0x3f;
    if (blockSize == 0x3f) {
        blockSize = c->U32();
        if (!c->ok) return false;
    } else {
        blockSize <<= 11;
    }
    auto varInt = [&](uint32_t bit, uint64_t* out) -> bool {
        if ((bits & (1u << bit)) != 0) {
            *out = c->U32();
        } else {
            *out = c->U64();
        }
        return c->ok;
    };
    uint64_t offset = 0, uncompressed = 0, compressed = 0;
    if (!varInt(31, &offset)) return false;
    if (!varInt(30, &uncompressed)) return false;
    if (comp == 0) {
        compressed = uncompressed;
    } else {
        if (!varInt(29, &compressed)) return false;
    }
    e->offset = (int64_t)offset;
    e->size = (int64_t)compressed;
    e->uncompressedSize = (int64_t)uncompressed;
    e->storedMethod = comp;
    e->blockSize = blockSize;
    e->flags = encrypted ? 1 : 0;
    e->hasHash = false;  // entri ter-encode TIDAK membawa hash
    e->isEncoded = true;
    memset(e->hash, 0, 20);
    const uint64_t offsetBase = StandardEntrySize(
        version, isV8A, comp != 0, blockCount);
    e->blocks.clear();
    if (blockCount == 1 && !encrypted) {
        e->blocks.push_back(std::make_pair(
            (int64_t)offsetBase, (int64_t)(offsetBase + compressed)));
    } else if (blockCount > 0) {
        uint64_t index = offsetBase;
        for (uint32_t i = 0; i < blockCount; ++i) {
            uint64_t blockSizeI = c->U32();
            if (!c->ok) return false;
            e->blocks.push_back(std::make_pair(
                (int64_t)index, (int64_t)(index + blockSizeI)));
            if (encrypted) {
                // Blok terenkripsi disejajarkan ke 16 byte (AES).
                blockSizeI = (blockSizeI + 15) & ~15ULL;
            }
            index += blockSizeI;
        }
    }
    if (e->offset < 0 || e->size < 0 || e->uncompressedSize < 0) return false;
    return c->ok;
}

// Tulis record entri TER-ENCODE v10+ (repak Entry::write_encoded).
// false bila entri tidak bisa di-encode (jumlah blok >= 0x10000 atau
// terkompresi tanpa daftar blok) — pemanggil harus menaruh entri itu
// di daftar non-encode.
bool WriteEntryEncoded(std::vector<unsigned char>* out, const EpicEntry& e) {
    const uint32_t blockCount = (e.storedMethod != 0)
        ? (uint32_t)e.blocks.size() : 0;
    if (blockCount >= 0x10000) return false;
    if (e.storedMethod != 0 && e.blocks.empty()) return false;
    uint32_t blockSizeCode = (e.blockSize >> 11) & 0x3f;
    if ((blockSizeCode << 11) != e.blockSize) blockSizeCode = 0x3f;
    const bool offsetFits32 = (uint64_t)e.offset <= 0xFFFFFFFFULL;
    const bool uncompFits32 = (uint64_t)e.uncompressedSize <= 0xFFFFFFFFULL;
    const bool compFits32 = (uint64_t)e.size <= 0xFFFFFFFFULL;
    const uint32_t flags =
        blockSizeCode |
        (blockCount << 6) |
        ((e.flags & 0x01) ? (1u << 22) : 0) |
        ((e.storedMethod & 0x3f) << 23) |
        (compFits32 ? (1u << 29) : 0) |
        (uncompFits32 ? (1u << 30) : 0) |
        (offsetFits32 ? (1u << 31) : 0);
    AppendU32(out, flags);
    if (blockSizeCode == 0x3f) AppendU32(out, e.blockSize);
    if (offsetFits32) {
        AppendU32(out, (uint32_t)e.offset);
    } else {
        AppendU64(out, (uint64_t)e.offset);
    }
    if (uncompFits32) {
        AppendU32(out, (uint32_t)e.uncompressedSize);
    } else {
        AppendU64(out, (uint64_t)e.uncompressedSize);
    }
    if (e.storedMethod != 0) {
        if (compFits32) {
            AppendU32(out, (uint32_t)e.size);
        } else {
            AppendU64(out, (uint64_t)e.size);
        }
        if (e.blocks.size() > 1 || (e.flags & 0x01)) {
            for (const auto& b : e.blocks) {
                AppendU32(out, (uint32_t)(b.second - b.first));
            }
        }
    }
    return true;
}

// ---------- tree direktori (WARISAN, tidak dipakai parser/writer baru) ----------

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
    int version = 0;           // versi major (8, 9, 10, 11)
    bool isV8A = false;        // footer 189 byte -> 4 slot metode
    int64_t indexOffset = 0;
    int64_t indexSize = 0;
    std::string indexHashHex;
    bool indexEncrypted = false;
    unsigned char guid[16] = {0};
    std::vector<unsigned char> methodsBlock;  // 4x32 (v8A) / 5x32 byte verbatim
    std::vector<std::string> methods;         // nama metode per slot
};

// Cari magic Epic di tail, parse footer. Footer WAJIB berakhir tepat
// di EOF (cek panjang footer dari posisi magic sampai akhir tail) —
// ini menolak magic palsu yang kebetulan ada di data index.
// V8A vs V8B dibedakan dari ukuran footer: 189 byte (4 slot) vs 221
// byte (5 slot). V9 punya 1 byte frozen setelah indexHash (222 byte).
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
        if (f.version < 1 || f.version > 99) continue;
        f.indexOffset = ReadI64Le(p); p += 8;
        f.indexSize = ReadI64Le(p); p += 8;
        f.indexHashHex = HexOf(p, 20); p += 20;
        // Ukuran footer dari posisi magic sampai EOF (tail berakhir di EOF).
        const size_t footerSize = (tailSize - i) + 17;
        if (f.version == 9) {
            if (footerSize != 222) continue;
            p += 1;  // byte frozen
        } else if (f.version == 8) {
            if (footerSize == 189) {
                f.isV8A = true;
            } else if (footerSize == 221) {
                f.isV8A = false;
            } else {
                continue;
            }
        } else {
            // v10/v11: 221 byte; versi lain: terima bila ukuran masuk akal
            // (footer minimal = 17 + 4 + 4 + 8 + 8 + 20 = 61 byte).
            if (footerSize < 61) continue;
        }
        const int slotCount = (f.version == 8 && f.isV8A) ? 4 : 5;
        if (f.version >= 8) {
            if ((size_t)(p - tail) + (size_t)slotCount * 32 > tailSize) continue;
            f.methodsBlock.assign(p, p + slotCount * 32);
            for (int m = 0; m < slotCount; ++m) {
                std::string s((const char*)p + m * 32, 32);
                while (!s.empty() && (s.back() == '\0' || s.back() == ' ')) s.pop_back();
                f.methods.push_back(s);
            }
            p += slotCount * 32;
        }
        // Footer harus berakhir TEPAT di EOF.
        if ((size_t)(p - tail) != tailSize) continue;
        *out = f;
        return true;
    }
    return false;
}

// Muat + parse index Epic lengkap dari fd. Mengisi pak + error (bila gagal).
// aesKey32 = kunci AES-256 (32 byte) untuk index terenkripsi, atau nullptr.
// outNeedsKey diisi true bila index terenkripsi dan kunci tidak diberikan.
bool LoadEpicPak(int fd, int64_t fileSize, const char* fileName,
                 const unsigned char* aesKey32,
                 EpicPak* pak, std::string* error, bool* outNeedsKey) {
    if (outNeedsKey) *outNeedsKey = false;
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
                 " tidak didukung (didukung versi " +
                 std::to_string(kRepackMinVersion) + ".." +
                 std::to_string(kRepackMaxVersion) + "). GTA DE (UE 4.26) memakai pak v11.";
        return false;
    }
    if (footer.indexEncrypted && !aesKey32) {
        if (outNeedsKey) *outNeedsKey = true;
        *error = "Index .pak terenkripsi (AES) — buka pak ini dengan kunci AES-256. "
                 "Kunci bisa dimasukkan di layar ini; bila kunci pernah terbukti benar, "
                 "aplikasi menyimpannya otomatis dan memakainya lagi.";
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
    // Baca index. Bila terenkripsi: dekripsi dulu (AES-256 ECB),
    // lalu cek SHA-1 — footer menyimpan hash index PLAINTEXT atau
    // CIPHERTEXT tergantung tool pembuat pak, jadi kedua konvensi
    // dicoba; salah satunya harus cocok.
    std::vector<unsigned char> index((size_t)footer.indexSize);
    if (PreadFull(fd, index.data(), (size_t)footer.indexSize, footer.indexOffset) !=
        (ssize_t)footer.indexSize) {
        *error = "Tidak bisa membaca index pak.";
        return false;
    }
    bool indexWasEncrypted = false;
    if (footer.indexEncrypted) {
        indexWasEncrypted = true;
        std::string cipherSha1;
        const bool cipherMatches =
            Sha1Bytes(index.data(), index.size(), &cipherSha1) &&
            cipherSha1 == footer.indexHashHex;
        if (index.size() % 16 != 0) {
            *error = "Index terenkripsi ukurannya bukan kelipatan 16 byte. File corrupt.";
            return false;
        }
        if (!Aes256EcbDecryptInPlace(index.data(), index.size(), aesKey32)) {
            *error = "Gagal mendekripsi index dengan kunci AES yang diberikan.";
            return false;
        }
        std::string plainSha1;
        const bool plainMatches =
            Sha1Bytes(index.data(), index.size(), &plainSha1) &&
            plainSha1 == footer.indexHashHex;
        if (!cipherMatches && !plainMatches) {
            *error = "Kunci AES salah (SHA-1 index tidak cocok dengan footer) — "
                     "atau index corrupt. Kunci TIDAK disimpan.";
            return false;
        }
    } else {
        std::string indexSha1;
        if (!Sha1RangeFd(fd, footer.indexOffset, footer.indexSize, &indexSha1)) {
            *error = "Tidak bisa membaca index pak.";
            return false;
        }
        if (indexSha1 != footer.indexHashHex) {
            *error = "SHA-1 index tidak cocok dengan footer — index corrupt. File ditolak.";
            return false;
        }
    }
    Cursor c;
    c.data = index.data();
    c.size = index.size();
    c.pos = 0;
    EpicPak p;
    p.version = footer.version;
    p.isV8A = footer.isV8A;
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
    p.entries.resize((size_t)numEntries);
    if (p.version < 10) {
        // ---- Index FLAT v8/v9: tiap entri punya FString path sendiri. ----
        for (int32_t i = 0; i < numEntries; ++i) {
            if (!ParseFString(&c, &p.entries[i].path)) {
                *error = "Path entri index #" + std::to_string(i) + " tidak bisa dibaca. File corrupt.";
                return false;
            }
            if (!ParseEntryStandard(&c, p.version, p.isV8A, &p.entries[i])) {
                *error = "Record entri index #" + std::to_string(i) + " tidak bisa dibaca. File corrupt.";
                return false;
            }
            if (p.entries[i].flags & 0x01) {
                *error = "Entri #" + std::to_string(i) + " terenkripsi — repack tidak mendukung entri terenkripsi.";
                return false;
            }
        }
        // Index terenkripsi punya padding di akhir (kelipatan 16 byte);
        // index biasa harus habis tepat di akhir.
        if (!indexWasEncrypted && c.pos != c.size) {
            *error = "Sisa byte di index tidak sesuai ukuran index. File corrupt.";
            return false;
        }
    } else {
        // ---- Index v10/v11: path hash seed + PHI + FDI + encoded + non-encoded. ----
        p.pathHashSeed = c.U64();
        if (!c.ok) {
            *error = "Path hash seed index tidak bisa dibaca. File corrupt.";
            return false;
        }
        // Path Hash Index (blob di luar index utama; isinya tidak dipakai
        // untuk daftar path — path berasal dari FDI — tapi dibaca untuk
        // memvalidasi struktur pak).
        const uint32_t hasPhi = c.U32();
        if (!c.ok) {
            *error = "Flag path hash index tidak bisa dibaca. File corrupt.";
            return false;
        }
        if (hasPhi != 0) {
            const int64_t phiOffset = c.I64();
            const int64_t phiSize = c.I64();
            unsigned char phiHash[20];
            if (!c.Bytes(phiHash, 20)) {
                *error = "Info path hash index tidak bisa dibaca. File corrupt.";
                return false;
            }
            if (phiOffset < 0 || phiSize <= 0 || phiOffset + phiSize > fileSize) {
                *error = "Path hash index di luar ukuran file. File corrupt.";
                return false;
            }
            std::vector<unsigned char> phiBuf((size_t)phiSize);
            if (PreadFull(fd, phiBuf.data(), (size_t)phiSize, phiOffset) != (ssize_t)phiSize) {
                *error = "Tidak bisa membaca path hash index.";
                return false;
            }
            if (indexWasEncrypted) {
                if (phiBuf.size() % 16 != 0 ||
                    !Aes256EcbDecryptInPlace(phiBuf.data(), phiBuf.size(), aesKey32)) {
                    *error = "Gagal mendekripsi path hash index dengan kunci AES.";
                    return false;
                }
            }
            Cursor phi;
            phi.data = phiBuf.data();
            phi.size = phiBuf.size();
            phi.pos = 0;
            const int32_t phiCount = phi.I32();
            if (!phi.ok || phiCount < 0 || phiCount > kRepackMaxEntries) {
                *error = "Path hash index tidak valid. File corrupt.";
                return false;
            }
            for (int32_t i = 0; i < phiCount; ++i) {
                (void)phi.U64();  // hash path
                (void)phi.I32();  // offset entri ter-encode
                if (!phi.ok) {
                    *error = "Path hash index tidak valid. File corrupt.";
                    return false;
                }
            }
        }
        // Full Directory Index (blob di luar index utama) — SUMBER PATH.
        const uint32_t hasFdi = c.U32();
        if (!c.ok) {
            *error = "Flag full directory index tidak bisa dibaca. File corrupt.";
            return false;
        }
        // (dir -> [(nama file, offset entri ter-encode)])
        std::vector<std::pair<std::string, std::vector<std::pair<std::string, int32_t>>>> fdiDirs;
        if (hasFdi != 0) {
            const int64_t fdiOffset = c.I64();
            const int64_t fdiSize = c.I64();
            unsigned char fdiHash[20];
            if (!c.Bytes(fdiHash, 20)) {
                *error = "Info full directory index tidak bisa dibaca. File corrupt.";
                return false;
            }
            if (fdiOffset < 0 || fdiSize <= 0 || fdiOffset + fdiSize > fileSize) {
                *error = "Full directory index di luar ukuran file. File corrupt.";
                return false;
            }
            std::vector<unsigned char> fdiBuf((size_t)fdiSize);
            if (PreadFull(fd, fdiBuf.data(), (size_t)fdiSize, fdiOffset) != (ssize_t)fdiSize) {
                *error = "Tidak bisa membaca full directory index.";
                return false;
            }
            if (indexWasEncrypted) {
                if (fdiBuf.size() % 16 != 0 ||
                    !Aes256EcbDecryptInPlace(fdiBuf.data(), fdiBuf.size(), aesKey32)) {
                    *error = "Gagal mendekripsi full directory index dengan kunci AES.";
                    return false;
                }
            }
            Cursor fdi;
            fdi.data = fdiBuf.data();
            fdi.size = fdiBuf.size();
            fdi.pos = 0;
            const int32_t dirCount = fdi.I32();
            if (!fdi.ok || dirCount < 0 || dirCount > 100000) {
                *error = "Full directory index tidak valid. File corrupt.";
                return false;
            }
            for (int32_t d = 0; d < dirCount; ++d) {
                std::string dirName;
                if (!ParseFString(&fdi, &dirName)) {
                    *error = "Nama direktori di full directory index tidak bisa dibaca. File corrupt.";
                    return false;
                }
                const int32_t fileCount = fdi.I32();
                if (!fdi.ok || fileCount < 0 || fileCount > kRepackMaxEntries) {
                    *error = "Jumlah file direktori tidak valid. File corrupt.";
                    return false;
                }
                std::vector<std::pair<std::string, int32_t>> files;
                for (int32_t i = 0; i < fileCount; ++i) {
                    std::string fileName;
                    if (!ParseFString(&fdi, &fileName)) {
                        *error = "Nama file di full directory index tidak bisa dibaca. File corrupt.";
                        return false;
                    }
                    const int32_t encOffset = fdi.I32();
                    if (!fdi.ok) {
                        *error = "Offset entri di full directory index tidak bisa dibaca. File corrupt.";
                        return false;
                    }
                    files.push_back(std::make_pair(fileName, encOffset));
                }
                fdiDirs.push_back(std::make_pair(dirName, std::move(files)));
            }
        } else {
            *error = "Pak v10/v11 ini tidak punya full directory index — "
                     "daftar file tidak bisa dipulihkan dari pak ini.";
            return false;
        }
        // Blob entri ter-encode + entri non-encode (di dalam index utama).
        const uint32_t encodedSize = c.U32();
        if (!c.ok || encodedSize > (uint32_t)kRepackMaxIndexBytes) {
            *error = "Ukuran blob entri ter-encode tidak valid. File corrupt.";
            return false;
        }
        std::vector<unsigned char> encodedBlob;
        if (encodedSize > 0) {
            if (!c.Need(encodedSize)) {
                *error = "Blob entri ter-encode di luar ukuran index. File corrupt.";
                return false;
            }
            encodedBlob.assign(c.data + c.pos, c.data + c.pos + encodedSize);
            c.pos += encodedSize;
        }
        const int32_t nonEncodedCount = c.I32();
        if (!c.ok || nonEncodedCount < 0 || nonEncodedCount > kRepackMaxEntries) {
            *error = "Jumlah entri non-encode tidak valid. File corrupt.";
            return false;
        }
        std::vector<EpicEntry> nonEncoded;
        nonEncoded.resize((size_t)nonEncodedCount);
        for (int32_t i = 0; i < nonEncodedCount; ++i) {
            if (!ParseEntryStandard(&c, p.version, p.isV8A, &nonEncoded[i])) {
                *error = "Record entri non-encode #" + std::to_string(i) + " tidak bisa dibaca. File corrupt.";
                return false;
            }
        }
        if (!indexWasEncrypted && c.pos != c.size) {
            *error = "Sisa byte di index tidak sesuai ukuran index. File corrupt.";
            return false;
        }
        // Bangun path + entri dari FDI (seperti repak Pak::read).
        size_t filled = 0;
        for (const auto& dir : fdiDirs) {
            std::string dirName = dir.first;
            if (!dirName.empty() && dirName[0] == '/') dirName.erase(0, 1);
            for (const auto& file : dir.second) {
                if (filled >= p.entries.size()) {
                    *error = "Full directory index punya file lebih banyak dari jumlah entri.";
                    return false;
                }
                EpicEntry& e = p.entries[filled];
                e.path = dirName + file.first;
                const int32_t encOffset = file.second;
                if (encOffset >= 0) {
                    Cursor ec;
                    ec.data = encodedBlob.data();
                    ec.size = encodedBlob.size();
                    ec.pos = (size_t)encOffset;
                    if (!ParseEntryEncoded(&ec, p.version, p.isV8A, &e)) {
                        *error = "Entri ter-encode '" + e.path + "' tidak bisa dibaca. File corrupt.";
                        return false;
                    }
                } else {
                    const int64_t idx = (int64_t)(-encOffset) - 1;
                    if (idx < 0 || idx >= (int64_t)nonEncoded.size()) {
                        *error = "Offset entri non-encode untuk '" + e.path + "' tidak valid.";
                        return false;
                    }
                    e = nonEncoded[(size_t)idx];
                    e.path = dirName + file.first;
                }
                if (e.flags & 0x01) {
                    *error = "Entri '" + e.path + "' terenkripsi — repack tidak mendukung entri terenkripsi.";
                    return false;
                }
                ++filled;
            }
        }
        if (filled != p.entries.size()) {
            *error = "Full directory index tidak konsisten dengan jumlah entri index.";
            return false;
        }
    }
    *pak = std::move(p);
    return true;
}

// Nama metode dari nilai tersimpan (nilai = slot+1, 0 = None).
// Slot diambil dari daftar footer pak; bila slot tidak ada di footer,
// dipakai urutan baku UE (Zlib, Gzip, Oodle, Zstd, LZ4).
std::string MethodNameOf(const EpicPak& pak, const EpicEntry& e) {
    if (e.storedMethod == 0) return "None";
    const uint32_t slot = e.storedMethod - 1;
    if (slot < pak.methods.size() && !pak.methods[slot].empty()) {
        return pak.methods[slot];
    }
    static const char* kDefaultNames[] = {"Zlib", "Gzip", "Oodle", "Zstd", "LZ4"};
    if (slot < 5) return kDefaultNames[slot];
    return "Unknown";
}

// Cari / alokasikan slot metode di footer untuk [name].
// "None" tidak butuh slot (nilai tersimpan 0). Bila nama belum ada,
// dipakai slot kosong pertama di footer (dan blok metode diperbarui).
// Mengisi storedOut (nilai tersimpan: 0 atau slot+1). false bila tidak
// ada slot kosong.
bool ResolveMethodStored(EpicPak* pak, const std::string& name, uint32_t* storedOut) {
    if (name == "None") { *storedOut = 0; return true; }
    for (size_t i = 0; i < pak->methods.size(); ++i) {
        if (pak->methods[i] == name) { *storedOut = (uint32_t)i + 1; return true; }
    }
    for (size_t i = 0; i < pak->methods.size(); ++i) {
        if (pak->methods[i].empty()) {
            pak->methods[i] = name;
            // Perbarui blok metode verbatim (slot 32 byte, nama + NUL).
            const size_t slotBytes = pak->methodsBlock.size();
            const size_t need = (i + 1) * 32;
            if (slotBytes >= need) {
                unsigned char* slot = &pak->methodsBlock[i * 32];
                memset(slot, 0, 32);
                const size_t n = name.size() < 32 ? name.size() : 32;
                memcpy(slot, name.data(), n);
            }
            *storedOut = (uint32_t)i + 1;
            return true;
        }
    }
    return false;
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
        json += ",\"methodIndex\":" + std::to_string(e.storedMethod);
        json += ",\"methodName\":\"" + JsonEscape(MethodNameOf(pak, e)) + "\"";
        json += ",\"hash\":\"" + (e.hasHash ? HexOf(e.hash, 20) : std::string()) + "\"";
        json += ",\"hasHash\":" + std::string(e.hasHash ? "true" : "false");
        json += ",\"isEncoded\":" + std::string(e.isEncoded ? "true" : "false");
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

// Tulis data pengganti ke outFd (streaming), mulai di outOffset.
// method: "None" = mentah, "Zlib" = zlib level 6 blok 64 KB.
// blockBase = posisi awal blok pertama relatif terhadap offset entri
// (ukuran header standar — blok v5+ mulai dari sana, bukan dari 0).
// Mengisi: outCompressedSize, outHashHex (SHA-1 data asli),
// blocks (start/end relatif), warnings bila metode jatuh ke None.
// Mengembalikan false + error bila gagal.
bool WriteReplacement(int replFd, int64_t replSize, const std::string& method,
                      int outFd, int64_t outOffset, int64_t blockBase,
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
        const int64_t blockStart = blockBase + written;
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
            blocks->push_back(std::make_pair(blockStart, blockBase + written));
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

// Tulis header entri standar di bagian data (offset field = 0,
// seperti repak EntryLocation::Data). Data mengikuti setelah header.
bool WriteDataHeader(int outFd, int64_t entryOffset, int version, bool isV8A,
                     const EpicEntry& e) {
    std::vector<unsigned char> header;
    WriteEntryStandard(&header, version, isV8A, e, false);
    return PwriteFull(outFd, header.data(), header.size(), entryOffset);
}

// Ukuran header standar satu entri (untuk posisi data + verifikasi).
uint64_t HeaderSizeOf(int version, bool isV8A, const EpicEntry& e) {
    return StandardEntrySize(version, isV8A, e.storedMethod != 0,
                             (uint32_t)e.blocks.size());
}

// Pisah path jadi (direktori berakhir "/", nama file) — seperti repak
// split_path_child. "/" atau "" -> nullopt (tidak dipakai di FDI).
bool SplitPathChild(const std::string& path, std::string* outDir,
                    std::string* outFile) {
    if (path.empty() || path == "/") return false;
    std::string p = path;
    while (p.size() > 1 && p.back() == '/') p.pop_back();
    const size_t slash = p.rfind('/');
    if (slash == std::string::npos) {
        *outDir = "/";
        *outFile = p;
    } else {
        *outDir = p.substr(0, slash + 1);
        *outFile = p.substr(slash + 1);
    }
    return true;
}

// Tulis index + (bila v10/v11) blob PHI/FDI + footer ke outFd di posisi
// indexOffset. Mengisi indexHashHex hasil. Mengembalikan false + error
// bila gagal. entries = entri final (sudah termasuk ganti/tambah,
// tanpa yang dihapus untuk v10/v11).
bool WriteIndexAndFooter(int outFd, int64_t indexOffset,
                         const EpicPak& srcPak, const std::vector<EpicEntry>& entries,
                         std::string* outIndexHashHex,
                         int64_t* outTotalSize, std::string* error) {
    std::vector<unsigned char> index;
    std::vector<unsigned char> phiBuf;
    std::vector<unsigned char> fdiBuf;
    if (srcPak.version < 10) {
        // ---- Index FLAT v8/v9: path + record per entri. ----
        WriteFString(&index, srcPak.mountPoint);
        AppendI32(&index, (int32_t)entries.size());
        for (const auto& e : entries) {
            WriteFString(&index, e.path);
            WriteEntryStandard(&index, srcPak.version, srcPak.isV8A, e, true);
        }
    } else {
        // ---- Index v10/v11 (seperti repak Pak::write). ----
        // 1) Encode semua entri; yang tidak bisa di-encode masuk daftar
        // non-encode (offset FDI negatif: -(index+1)).
        std::vector<unsigned char> encodedBlob;
        std::vector<int32_t> entryOffsets;  // per entri: offset blob / -(idx+1)
        std::vector<EpicEntry> nonEncoded;
        for (const auto& e : entries) {
            const size_t off = encodedBlob.size();
            if (WriteEntryEncoded(&encodedBlob, e)) {
                entryOffsets.push_back((int32_t)off);
            } else {
                entryOffsets.push_back(-((int32_t)nonEncoded.size() + 1));
                nonEncoded.push_back(e);
            }
        }
        // 2) PHI blob: count + (hash FNV-1a path, offset i32) + u32 0.
        {
            AppendI32(&phiBuf, (int32_t)entries.size());
            for (size_t i = 0; i < entries.size(); ++i) {
                AppendU64(&phiBuf, Fnv64Path(entries[i].path, srcPak.pathHashSeed));
                AppendI32(&phiBuf, entryOffsets[i]);
            }
            AppendI32(&phiBuf, 0);
        }
        // 3) FDI blob: semua direktori induk (termasuk yang kosong) +
        // file per direktori, terurut (std::map = urutan repak BTreeMap).
        {
            std::map<std::string, std::map<std::string, int32_t>> fdi;
            for (size_t i = 0; i < entries.size(); ++i) {
                std::string dir, file;
                if (!SplitPathChild(entries[i].path, &dir, &file)) {
                    *error = "Path entri '" + entries[i].path + "' tidak bisa masuk directory index.";
                    return false;
                }
                // Daftarkan semua direktori induk (repak generate_full_directory_index).
                std::string p = entries[i].path;
                while (true) {
                    std::string parent, base;
                    if (!SplitPathChild(p, &parent, &base)) break;
                    fdi[parent];  // buat entri direktori (boleh kosong)
                    if (parent == "/") break;
                    // Naik satu tingkat: hapus komponen terakhir dari p.
                    std::string pp = parent;
                    while (pp.size() > 1 && pp.back() == '/') pp.pop_back();
                    if (pp == p) break;
                    p = pp;
                }
                fdi[dir][file] = entryOffsets[i];
            }
            AppendI32(&fdiBuf, (int32_t)fdi.size());
            for (const auto& dkv : fdi) {
                WriteFString(&fdiBuf, dkv.first);
                AppendI32(&fdiBuf, (int32_t)dkv.second.size());
                for (const auto& fkv : dkv.second) {
                    WriteFString(&fdiBuf, fkv.first);
                    AppendI32(&fdiBuf, fkv.second);
                }
            }
        }
        // 4) Index utama. Offset PHI/FDI dihitung dari ukuran akhir
        // index (PHI mulai tepat setelah index utama).
        std::vector<unsigned char> nonEncodedBuf;
        for (const auto& e : nonEncoded) {
            WriteEntryStandard(&nonEncodedBuf, srcPak.version, srcPak.isV8A, e, true);
        }
        const int64_t mainIndexSize =
            (int64_t)(4 + srcPak.mountPoint.size() + 1) + 4 + 8 + 4 + 36 + 4 + 36 +
            4 + (int64_t)encodedBlob.size() + 4 + (int64_t)nonEncodedBuf.size();
        const int64_t phiOffset = indexOffset + mainIndexSize;
        const int64_t fdiOffset = phiOffset + (int64_t)phiBuf.size();
        std::string phiHashHex, fdiHashHex;
        if (!Sha1Bytes(phiBuf.data(), phiBuf.size(), &phiHashHex) ||
            !Sha1Bytes(fdiBuf.data(), fdiBuf.size(), &fdiHashHex)) {
            *error = "Gagal hitung SHA-1 blob index v10/v11.";
            return false;
        }
        WriteFString(&index, srcPak.mountPoint);
        AppendI32(&index, (int32_t)entries.size());
        AppendU64(&index, srcPak.pathHashSeed);
        AppendU32(&index, 1);  // ada path hash index
        AppendI64(&index, phiOffset);
        AppendI64(&index, (int64_t)phiBuf.size());
        for (int i = 0; i < 20; ++i) {
            unsigned int v = 0;
            sscanf(phiHashHex.c_str() + i * 2, "%02x", &v);
            index.push_back((unsigned char)v);
        }
        AppendU32(&index, 1);  // ada full directory index
        AppendI64(&index, fdiOffset);
        AppendI64(&index, (int64_t)fdiBuf.size());
        for (int i = 0; i < 20; ++i) {
            unsigned int v = 0;
            sscanf(fdiHashHex.c_str() + i * 2, "%02x", &v);
            index.push_back((unsigned char)v);
        }
        AppendU32(&index, (uint32_t)encodedBlob.size());
        AppendBytes(&index, encodedBlob.data(), encodedBlob.size());
        AppendU32(&index, (uint32_t)nonEncoded.size());
        AppendBytes(&index, nonEncodedBuf.data(), nonEncodedBuf.size());
        if ((int64_t)index.size() != mainIndexSize) {
            *error = "Kesalahan internal: ukuran index v10/v11 tidak sesuai hitungan.";
            return false;
        }
    }
    std::string hashHex;
    if (!Sha1Bytes(index.data(), index.size(), &hashHex)) {
        *error = "Gagal hitung SHA-1 index baru.";
        return false;
    }
    if (!PwriteFull(outFd, index.data(), index.size(), indexOffset)) {
        *error = "Gagal menulis index baru.";
        return false;
    }
    int64_t cursor = indexOffset + (int64_t)index.size();
    if (srcPak.version >= 10) {
        if (!PwriteFull(outFd, phiBuf.data(), phiBuf.size(), cursor)) {
            *error = "Gagal menulis path hash index baru.";
            return false;
        }
        cursor += (int64_t)phiBuf.size();
        if (!PwriteFull(outFd, fdiBuf.data(), fdiBuf.size(), cursor)) {
            *error = "Gagal menulis full directory index baru.";
            return false;
        }
        cursor += (int64_t)fdiBuf.size();
    }
    // Footer: GUID + bEncryptedIndex(0) + magic + versi + indexOffset +
    // indexSize + indexHash + [v9: frozen 0] + [slot metode].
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
    if (srcPak.version == 9) footer.push_back(0);  // frozen = false
    {
        const int slotCount = (srcPak.version == 8 && srcPak.isV8A) ? 4 : 5;
        // Blok metode disalin VERBATIM dari pak sumber (byte-per-byte,
        // termasuk padding) bila ukurannya cocok — supaya footer hasil
        // identik dengan sumber. (ResolveMethodStored sudah memperbarui
        // blok ini bila ada slot baru.)
        if ((int)srcPak.methodsBlock.size() == slotCount * 32) {
            AppendBytes(&footer, srcPak.methodsBlock.data(), srcPak.methodsBlock.size());
        } else {
            for (int m = 0; m < slotCount; ++m) {
                std::vector<unsigned char> slot(32, 0);
                const std::string name = (m < (int)srcPak.methods.size()) ? srcPak.methods[m] : "";
                const size_t n = name.size() < 32 ? name.size() : 32;
                memcpy(slot.data(), name.data(), n);
                AppendBytes(&footer, slot.data(), 32);
            }
        }
    }
    if (!PwriteFull(outFd, footer.data(), footer.size(), cursor)) {
        *error = "Gagal menulis footer baru.";
        return false;
    }
    *outIndexHashHex = hashHex;
    *outTotalSize = cursor + (int64_t)footer.size();
    return true;
}

// Verifikasi .pak hasil: parse ulang dari outFd (parser yang SAMA,
// bukan parser kedua) dan bandingkan dengan yang diharapkan (nama,
// ukuran, metode, hash bila ada). Payload tidak boleh tumpang tindih
// dengan index dan tidak boleh keluar batas file.
// expected: (path, hashHex, hasHash, uncompressedSize, storedMethod).
bool VerifyOutput(int outFd, int64_t outSize,
                  const std::vector<EpicEntry>& expected,
                  int expectedVersion, const std::string& expectedMount,
                  std::string* error) {
    EpicPak out;
    std::string loadError;
    if (!LoadEpicPak(outFd, outSize, "output.pak", nullptr, &out, &loadError, nullptr)) {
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
    if (out.entries.size() != expected.size()) {
        *error = "Verifikasi gagal — jumlah entri pak hasil tidak sesuai.";
        return false;
    }
    // Payload tidak boleh tumpang tindih dengan index.
    std::vector<std::pair<int64_t, int64_t>> ranges;
    for (const auto& e : out.entries) {
        if (e.flags & 0x02) continue;  // delete record: tanpa payload
        const uint64_t headerSize = HeaderSizeOf(out.version, out.isV8A, e);
        const int64_t end = e.offset + (int64_t)headerSize + e.size;
        if (e.offset < 0 || e.size < 0 || end > out.indexOffset) {
            *error = "Verifikasi gagal — payload entri di luar batas file.";
            return false;
        }
        ranges.push_back(std::make_pair(e.offset, end));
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
        const EpicEntry& want = expected[i];
        if (!SamePakPath(e.path, want.path)) {
            *error = "Verifikasi gagal — urutan/nama entri berubah.";
            return false;
        }
        if (e.uncompressedSize != want.uncompressedSize) {
            *error = "Verifikasi gagal — ukuran entri '" + e.path + "' tidak cocok.";
            return false;
        }
        if (e.storedMethod != want.storedMethod) {
            *error = "Verifikasi gagal — metode kompresi entri '" + e.path + "' berubah.";
            return false;
        }
        // Hash hanya dibandingkan bila kedua sisi punya hash
        // (entri ter-encode v10+ tidak punya hash).
        if (want.hasHash && e.hasHash && HexOf(e.hash, 20) != HexOf(want.hash, 20)) {
            *error = "Verifikasi gagal — hash entri '" + e.path + "' tidak cocok.";
            return false;
        }
    }
    return true;
}

// ---------- operasi ----------

enum class OpKind { kReplace, kAdd, kRemove };

// Bandingkan dua path .pak dengan mengabaikan SATU "/" di awal —
// path v10/v11 dari FDI tidak berawalan "/", path input user selalu
// dinormalisasi berawalan "/". Keduanya menunjuk file yang sama.
std::string StripOneLeadingSlash(const std::string& s) {
    if (!s.empty() && s[0] == '/') return s.substr(1);
    return s;
}

bool SamePakPath(const std::string& a, const std::string& b) {
    return StripOneLeadingSlash(a) == StripOneLeadingSlash(b);
}

// Parse kunci AES hex (64 karakter) dari pemanggil JNI.
// nullptr = tidak ada kunci; mengisi keyBuf bila ada.
bool ParseAesKeyHex(const char* hex, unsigned char keyBuf32[32],
                    const unsigned char** outPtr, std::string* error) {
    *outPtr = nullptr;
    if (!hex || hex[0] == '\0') return true;
    if (!HexToBytes32(hex, keyBuf32)) {
        *error = "Kunci AES tidak valid (harus 64 karakter hex = 32 byte).";
        return false;
    }
    *outPtr = keyBuf32;
    return true;
}

int DoRepack(int srcFd, int64_t srcSize, const char* srcName,
             const char* entryPathRaw, int replFd, int64_t replSize,
             int outFd, OpKind op, const char* aesKeyHex,
             char* outJson, size_t outJsonSize) {
    // Guard sudah dipanggil pemanggil JNI (GuardEnforceForOp OP_SAVE);
    // di sini hanya logika repack.
    unsigned char keyBuf[32];
    const unsigned char* keyPtr = nullptr;
    std::string error;
    if (!ParseAesKeyHex(aesKeyHex, keyBuf, &keyPtr, &error)) {
        return WriteJson(outJson, outJsonSize, ErrJson(error));
    }
    const std::string targetPath = NormalizePakPath(entryPathRaw ? entryPathRaw : "");
    if (targetPath.empty()) {
        return WriteJson(outJson, outJsonSize, ErrJson(
            "Path file di dalam .pak tidak aman / kosong. Path tidak boleh "
            "mengandung \"..\" atau \"\\\" dan harus seperti "
            "/Game/SanAndreas/... ."));
    }
    EpicPak src;
    bool needsKey = false;
    if (!LoadEpicPak(srcFd, srcSize, srcName, keyPtr, &src, &error, &needsKey)) {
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
        if (SamePakPath(src.entries[i].path, targetPath)) { targetIdx = (int)i; break; }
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
        // CATATAN: TIDAK ada lagi syarat "path baru harus di bawah mount
        // point" — mount point adalah path filesystem ("../../../...")
        // sedangkan path entri adalah path virtual ("/Game/..."): dua
        // namespace berbeda, jadi syarat lama menolak SEMUA tambah file
        // di pak GTA DE asli. Yang dicek hanya NormalizePakPath di atas.
    }

    std::vector<EpicEntry> newEntries = src.entries;
    std::vector<std::string> warnings;

    if (op == OpKind::kRemove && src.version >= 10) {
        // v10/v11: entri ter-encode tidak punya flag delete — entri yang
        // dihapus HILANG dari index baru (tidak ditulis sama sekali).
        newEntries.erase(newEntries.begin() + targetIdx);
    } else if (op == OpKind::kRemove) {
        // v<=9: delete record UE4 (flags bit 1, ukuran 0, tanpa payload).
        EpicEntry& e = newEntries[targetIdx];
        memset(e.hash, 0, 20);
        e.hasHash = false;
        e.offset = 0;
        e.size = 0;
        e.uncompressedSize = 0;
        e.blocks.clear();
        e.blockSize = 0;
        e.flags = (uint8_t)(e.flags | 0x02);
        e.storedMethod = 0;
    }

    // Siapkan entri hasil (untuk add: entri baru di akhir).
    EpicEntry resultEntry;
    std::string resultMethod = "None";
    if (op == OpKind::kAdd) {
        resultEntry = EpicEntry();
        resultEntry.path = targetPath;
        resultEntry.hasHash = false;
        resultEntry.isEncoded = false;
        newEntries.push_back(resultEntry);
        targetIdx = (int)newEntries.size() - 1;
    }

    // Tentukan metode kompresi file pengganti (replace/add).
    uint32_t resultStored = 0;
    if (op == OpKind::kReplace || op == OpKind::kAdd) {
        std::string origMethod = "None";
        if (op == OpKind::kReplace) {
            origMethod = MethodNameOf(src, src.entries[targetIdx]);
        }
        if (replSize == 0) {
            resultMethod = "None";
        } else if (origMethod == "Zlib") {
            resultMethod = "Zlib";
        } else if (origMethod == "None") {
            resultMethod = "None";
        } else {
            resultMethod = "None";
            warnings.push_back("Metode asli '" + origMethod +
                "' tidak bisa dipakai untuk kompresi di HP (zstd hanya "
                "decompress, Oodle tidak didukung) — file pengganti disimpan "
                "tanpa kompresi (None).");
        }
        // Pastikan metode target ada di daftar footer (alokasikan slot
        // kosong bila perlu). "None" tidak butuh slot (nilai 0).
        if (!ResolveMethodStored(&src, resultMethod, &resultStored)) {
            return WriteJson(outJson, outJsonSize, ErrJson(
                "Metode kompresi '" + resultMethod + "' tidak ada di daftar "
                "metode footer pak ini dan tidak ada slot kosong. Repack dibatalkan."));
        }
    }

    // --- Fase payload: tulis [header entri][data] ke outFd, streaming ---
    // Offset entri menunjuk ke HEADER (bukan ke data mentah) — data mulai
    // di offset + ukuran header standar. Blok v5+ relatif terhadap offset
    // entri dan mulai dari ukuran header.
    int64_t outOffset = 0;
    for (size_t i = 0; i < newEntries.size(); ++i) {
        EpicEntry& e = newEntries[i];
        const bool isTarget = (op != OpKind::kRemove && (int)i == targetIdx &&
                               (op == OpKind::kReplace || op == OpKind::kAdd));
        if ((e.flags & 0x02) != 0) {
            e.offset = 0;  // delete record (v<=9): tanpa payload
            continue;
        }
        if (isTarget) {
            const uint32_t blockCount =
                (resultMethod == "Zlib" && replSize > 0)
                    ? (uint32_t)((replSize + (int64_t)kRepackBlockSize - 1) / (int64_t)kRepackBlockSize)
                    : 0;
            const int64_t headerSize = (int64_t)StandardEntrySize(
                src.version, src.isV8A, resultMethod != "None", blockCount);
            int64_t compSize = 0;
            std::string hashHex;
            std::vector<std::pair<int64_t, int64_t>> blocks;
            if (!WriteReplacement(replFd, replSize, resultMethod, outFd,
                                  outOffset + headerSize, headerSize,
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
            e.hasHash = true;
            e.isEncoded = false;
            e.blocks = blocks;
            e.flags = 0;
            e.blockSize = (resultMethod == "Zlib") ? (uint32_t)kRepackBlockSize : 0;
            e.storedMethod = resultStored;
            if (!WriteDataHeader(outFd, outOffset, src.version, src.isV8A, e)) {
                return WriteJson(outJson, outJsonSize, ErrJson(
                    "Gagal menulis header entri '" + e.path + "' ke .pak tujuan."));
            }
            outOffset += headerSize + compSize;
        } else {
            // Salin entri lama: header ditulis ulang (offset field 0),
            // lalu data mentah disalin dari [offset + headerSize].
            const int64_t origOffset = e.offset;
            const uint64_t headerSize = HeaderSizeOf(src.version, src.isV8A, e);
            if (origOffset < 0 || e.size < 0 ||
                origOffset + (int64_t)headerSize + e.size > src.indexOffset) {
                return WriteJson(outJson, outJsonSize, ErrJson(
                    "Payload entri '" + e.path + "' di luar batas file. File corrupt."));
            }
            if (!WriteDataHeader(outFd, outOffset, src.version, src.isV8A, e)) {
                return WriteJson(outJson, outJsonSize, ErrJson(
                    "Gagal menulis header entri '" + e.path + "' ke .pak tujuan."));
            }
            if (e.size > 0) {
                if (!CopyPayload(srcFd, origOffset + (int64_t)headerSize, e.size,
                                 outFd, outOffset + (int64_t)headerSize)) {
                    return WriteJson(outJson, outJsonSize, ErrJson(
                        "Gagal menyalin payload entri '" + e.path + "'."));
                }
            }
            e.offset = outOffset;
            outOffset += (int64_t)headerSize + e.size;
        }
    }

    // --- Fase index + footer ---
    const int64_t indexOffset = outOffset;
    std::string indexHashHex;
    int64_t totalSize = 0;
    if (!WriteIndexAndFooter(outFd, indexOffset, src, newEntries,
                             &indexHashHex, &totalSize, &error)) {
        return WriteJson(outJson, outJsonSize, ErrJson(error));
    }
    fsync(outFd);

    // --- Verifikasi: baca ulang .pak hasil (parser yang sama) ---
    if (!VerifyOutput(outFd, totalSize, newEntries, src.version, src.mountPoint, &error)) {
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
                     const char* aesKeyHex, char* outJson, size_t outJsonSize) {
    gtade::GuardEnforceForOp(gtade::kOpOpen);
    if (fd < 0 || !fileName || !outJson || outJsonSize == 0) return -1;
    unsigned char keyBuf[32];
    const unsigned char* keyPtr = nullptr;
    std::string error;
    if (!ParseAesKeyHex(aesKeyHex, keyBuf, &keyPtr, &error)) {
        return WriteJson(outJson, outJsonSize, ErrJson(error));
    }
    EpicPak pak;
    bool needsKey = false;
    if (!LoadEpicPak(fd, fileSize, fileName, keyPtr, &pak, &error, &needsKey)) {
        return WriteJson(outJson, outJsonSize, ErrJson(error));
    }
    return WriteJson(outJson, outJsonSize, EntriesJson(pak));
}

int RepackReplaceFd(int srcFd, int64_t srcSize, const char* srcName,
                    const char* entryPath, int replFd, int64_t replSize,
                    int outFd, const char* aesKeyHex,
                    char* outJson, size_t outJsonSize) {
    gtade::GuardEnforceForOp(gtade::kOpSave);
    if (srcFd < 0 || replFd < 0 || outFd < 0 || !srcName || !entryPath ||
        !outJson || outJsonSize == 0) {
        return WriteJson(outJson, outJsonSize, ErrJson("Argumen repack tidak valid."));
    }
    return DoRepack(srcFd, srcSize, srcName, entryPath, replFd, replSize,
                    outFd, OpKind::kReplace, aesKeyHex, outJson, outJsonSize);
}

int RepackAddFd(int srcFd, int64_t srcSize, const char* srcName,
                const char* entryPath, int replFd, int64_t replSize,
                int outFd, const char* aesKeyHex,
                char* outJson, size_t outJsonSize) {
    gtade::GuardEnforceForOp(gtade::kOpSave);
    if (srcFd < 0 || replFd < 0 || outFd < 0 || !srcName || !entryPath ||
        !outJson || outJsonSize == 0) {
        return WriteJson(outJson, outJsonSize, ErrJson("Argumen repack tidak valid."));
    }
    return DoRepack(srcFd, srcSize, srcName, entryPath, replFd, replSize,
                    outFd, OpKind::kAdd, aesKeyHex, outJson, outJsonSize);
}

int RepackRemoveFd(int srcFd, int64_t srcSize, const char* srcName,
                   const char* entryPath, int outFd, const char* aesKeyHex,
                   char* outJson, size_t outJsonSize) {
    gtade::GuardEnforceForOp(gtade::kOpSave);
    if (srcFd < 0 || outFd < 0 || !srcName || !entryPath ||
        !outJson || outJsonSize == 0) {
        return WriteJson(outJson, outJsonSize, ErrJson("Argumen repack tidak valid."));
    }
    return DoRepack(srcFd, srcSize, srcName, entryPath, -1, 0,
                    outFd, OpKind::kRemove, aesKeyHex, outJson, outJsonSize);
}

// ---------- Single Engine: validasi + extract (parser Epic yang sama) ----------

int EpicValidateFd(int fd, int64_t fileSize, const char* fileName,
                   const char* aesKeyHex, char* outJson, size_t outJsonSize) {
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
    // SHA-1 streaming seluruh file (dipakai juga sebagai id pak untuk
    // penyimpanan kunci — dihitung dulu supaya tersedia juga bila pak
    // terenkripsi dan butuh kunci).
    std::string sha1;
    if (!Sha1RangeFd(fd, 0, fileSize, &sha1)) {
        return WriteJson(outJson, outJsonSize,
            "{\"ok\":false,\"status\":\"INVALID\",\"message\":\"Tidak bisa membaca file.\"}");
    }
    unsigned char keyBuf[32];
    const unsigned char* keyPtr = nullptr;
    std::string error;
    if (!ParseAesKeyHex(aesKeyHex, keyBuf, &keyPtr, &error)) {
        return WriteJson(outJson, outJsonSize,
            "{\"ok\":false,\"status\":\"INVALID\",\"message\":\"" + JsonEscape(error) + "\"}");
    }
    EpicPak pak;
    bool needsKey = false;
    if (!LoadEpicPak(fd, fileSize, fileName, keyPtr, &pak, &error, &needsKey)) {
        if (needsKey) {
            std::string json = "{\"ok\":false,\"status\":\"NEEDS_KEY\",\"message\":\"";
            json += JsonEscape(error);
            json += "\",\"fileName\":\"" + JsonEscape(name) + "\",\"fileSize\":" + std::to_string(fileSize);
            json += ",\"sha1\":\"" + sha1 + "\"";
            json += ",\"indexEncrypted\":true,\"method\":\"SINGLE_ENGINE_EPIC\"}";
            return WriteJson(outJson, outJsonSize, json);
        }
        return WriteJson(outJson, outJsonSize,
            "{\"ok\":false,\"status\":\"INVALID\",\"message\":\"" + JsonEscape(error) + "\"}");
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
                     const char* outDir, const char* aesKeyHex,
                     char* outJson, size_t outJsonSize) {
    gtade::GuardEnforceForOp(gtade::kOpSave);
    if (fd < 0 || !fileName || !outDir || !outJson || outJsonSize == 0) return -1;
    unsigned char keyBuf[32];
    const unsigned char* keyPtr = nullptr;
    std::string error;
    if (!ParseAesKeyHex(aesKeyHex, keyBuf, &keyPtr, &error)) {
        return WriteJson(outJson, outJsonSize, ErrJson(error));
    }
    EpicPak pak;
    bool needsKey = false;
    if (!LoadEpicPak(fd, fileSize, fileName, keyPtr, &pak, &error, &needsKey)) {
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
        // Data entri mulai SETELAH header (offset menunjuk ke header,
        // bukan ke data mentah). Blok v5+ sudah relatif terhadap offset
        // entri (blok pertama mulai dari ukuran header), jadi posisi
        // blok = offset + nilai blok.
        const int64_t dataStart = e.offset + (int64_t)HeaderSizeOf(pak.version, pak.isV8A, e);
        if (entryOk) {
            const std::string method = MethodNameOf(pak, e);
            if (method == "Oodle") {
                // Oodle TIDAK didukung: library Oodle milik RAD Game Tools
                // (proprietary) dan tidak tersedia di HP ini. Entri
                // dilewati dengan pesan jelas — TIDAK disimpan sebagai None.
                entryOk = false;
                entryError = "entri ini memakai Oodle, belum didukung di HP (butuh library Oodle resmi)";
            } else if (method == "None") {
                int64_t remaining = e.size;
                int64_t pos = dataStart;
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
                    } else if (!InflateStreamFd(fd, dataStart, e.size, outFd, shaCtx)) {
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
                    } else if (!ZstdDecompressStreamFd(fd, dataStart, e.size, outFd, shaCtx)) {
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
            } else if (e.hasHash && HexOf(digest, digestLen) != HexOf(e.hash, 20)) {
                // Entri ter-encode v10+ tidak punya hash — SHA-1 tidak
                // bisa diverifikasi, jadi dilewati (bukan gagal).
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
