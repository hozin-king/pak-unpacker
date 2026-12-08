// ... (pertahankan semua kode yang sudah ada di bagian atas) ...

// --- TAMBAHAN: DEPENDENSI REPACK ---
#include <zlib.h>
#include <zstd.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <filesystem>
#include <fstream>

namespace fs = std::filesystem;

// Helper: Kompresi Data
static std::vector<uint8_t> CompressData(const std::vector<uint8_t>& in, int method, int level) {
    if (method == 0) return in;
    if (method == 1) { // Zlib
        uLongf outLen = compressBound(in.size());
        std::vector<uint8_t> out(outLen);
        if (compress2(out.data(), &outLen, in.data(), in.size(), level) == Z_OK) {
            out.resize(outLen);
            return out;
        }
    } else if (method == 6 || method == 8) { // Zstd
        size_t outLen = ZSTD_compressBound(in.size());
        std::vector<uint8_t> out(outLen);
        size_t cSize = ZSTD_compress(out.data(), outLen, in.data(), in.size(), level);
        if (!ZSTD_isError(cSize)) {
            out.resize(cSize);
            return out;
        }
    }
    return in; // Fallback ke uncompressed jika gagal
}

// Helper: SHA1 Hash
static std::vector<uint8_t> Sha1Hash(const std::vector<uint8_t>& data) {
    std::vector<uint8_t> hash(SHA_DIGEST_LENGTH);
    SHA1(data.data(), data.size(), hash.data());
    return hash;
}

// Helper: AES-256-CBC Encrypt (untuk Index)
static std::vector<uint8_t> AesEncrypt(const std::vector<uint8_t>& in, const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv) {
    std::vector<uint8_t> out(in.size() + 32);
    int outLen = 0, finalLen = 0;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, key.data(), iv.data());
    EVP_EncryptUpdate(ctx, out.data(), &outLen, in.data(), in.size());
    EVP_EncryptFinal_ex(ctx, out.data() + outLen, &finalLen);
    EVP_CIPHER_CTX_free(ctx);
    out.resize(outLen + finalLen);
    return out;
}

// Helper: SM4 Encrypt (Menggunakan struktur prpak yang sudah ada)
// Catatan: Sesuaikan pemanggilan ini dengan header SM4.cpp di prpak/include/SM4/SM4.h
extern bool SM4_Encrypt(const uint8_t* in, uint8_t* out, size_t len, const uint8_t* key); 

static std::vector<uint8_t> EncryptBlockSM4(const std::vector<uint8_t>& in, const std::string& stem, int keyId) {
    // Derive key sederhana meniru logika CatCryp.py (SHA1 dari stem + salt)
    // Untuk produksi, ganti dengan pemanggilan prpak::GetBlockEncryptionKey yang sesungguhnya.
    std::string seed = stem + std::to_string(keyId);
    std::vector<uint8_t> key = Sha1Hash(std::vector<uint8_t>(seed.begin(), seed.end()));
    key.resize(16); // SM4 key size
    
    std::vector<uint8_t> out(in.size());
    // Asumsi: SM4_Encrypt menangani padding atau in sudah di-align 16 byte
    SM4_Encrypt(in.data(), out.data(), in.size(), key.data());
    return out;
}

static std::string ToHex(const std::vector<uint8_t>& data) {
    static const char* kHex = "0123456789abcdef";
    std::string out; out.reserve(data.size() * 2);
    for (uint8_t b : data) {
        out.push_back(kHex[(b >> 4) & 0xF]);
        out.push_back(kHex[b & 0xF]);
    }
    return out;
}

int PakRepackAll(const char* refPakPath, const char* injectDir, const char* outPakPath,
                 const PakRepackConfig* config, std::string* outError) {
    if (!config) return PAK_ERR_SETUP;

    // 1. Baca referensi untuk mendapatkan mount point dan versi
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
    
    // 2. Siapkan file output
    std::ofstream out(outPakPath, std::ios::binary);
    if (!out.is_open()) {
        if (outError) *outError = "Cannot create output pak";
        delete loadData._PakManager;
        Utils::IO::_CloseFile(refFile);
        return PAK_ERR_OUTDIR;
    }

    std::vector<PakFileInfo> newEntries;
    std::vector<uint8_t> allPayloadsHashContext; // Untuk content_org_hash
    uint64_t currentOffset = 0;

    // 3. Iterasi dan proses file injeksi
    fs::path injPath(injectDir);
    for (const auto& entry : fs::recursive_directory_iterator(injPath)) {
        if (!entry.is_regular_file()) continue;

        std::string relPath = entry.path().lexically_relative(injPath).string();
        std::replace(relPath.begin(), relPath.end(), '\\', '/'); // Normalisasi UE4
        
        std::ifstream inFile(entry.path(), std::ios::binary | std::ios::ate);
        std::streamsize fileSize = inFile.tellg();
        inFile.seekg(0, std::ios::beg);
        std::vector<uint8_t> rawData(fileSize);
        inFile.read(reinterpret_cast<char*>(rawData.data()), fileSize);

        // Kompresi
        std::vector<uint8_t> compData = CompressData(rawData, config->compressionMethod, config->compressionLevel);
        
        // Enkripsi (jika diperlukan)
        std::vector<uint8_t> finalData = compData;
        bool isEncrypted = (config->encryptionFlag == 1);
        if (isEncrypted) {
            // Align ke 16 byte untuk SM4
            size_t pad = 16 - (finalData.size() % 16);
            finalData.resize(finalData.size() + pad, 0);
            std::string stem = fs::path(relPath).stem().string();
            std::transform(stem.begin(), stem.end(), stem.begin(), ::tolower);
            finalData = EncryptBlockSM4(finalData, stem, config->encryptionKeyId);
        }

        // Tulis payload
        out.write(reinterpret_cast<const char*>(finalData.data()), finalData.size());
        
        // Catat entri
        PakFileInfo fi = {};
        fi.entry.Offset = currentOffset;
        fi.entry.Size = rawData.size();
        fi.entry.CompressedSize = finalData.size();
        fi.entry.CompressionMethod = config->compressionMethod;
        fi.entry.bEncrypted = isEncrypted;
        fi.entry.EncryptionFlag = (PakEncryptionFlag)config->encryptionFlag;
        fi.entry.EncryptionKeyID = config->encryptionKeyId;
        
        auto hash = Sha1Hash(rawData);
        std::copy(hash.begin(), hash.end(), fi.entry.Hash);
        
        // Simpan nama untuk text section
        fi.FileMeta.Name = (char*)malloc(relPath.length() + 1);
        strcpy(fi.FileMeta.Name, relPath.c_str());
        fi.FileMeta.DataIndex = (int32_t)newEntries.size();
        
        newEntries.push_back(fi);
        currentOffset += finalData.size();
        
        // Akumulasi untuk content_org_hash (menggunakan data terenkripsi sesuai referensi)
        allPayloadsHashContext.insert(allPayloadsHashContext.end(), finalData.begin(), finalData.end());
    }

    // 4. Bangun Index Buffer (Format UE4)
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
        indexBuffer.insert(indexBuffer.end(), (uint8_t*)&fi.entry.CompressedSize, (uint8_t*)&fi.entry.CompressedSize + 8);
        
        if (version >= 5) {
            uint8_t unk1b = 0;
            indexBuffer.push_back(unk1b);
            uint8_t unk2[20] = {0}; // Simplified unk2
            indexBuffer.insert(indexBuffer.end(), unk2, unk2 + 20);
        }
        if (fi.entry.CompressionMethod != 0) {
            uint32_t blocks = 1; // Simplified: 1 block per file
            indexBuffer.insert(indexBuffer.end(), (uint8_t*)&blocks, (uint8_t*)&blocks + 4);
            uint64_t bs = fi.entry.Offset;
            uint64_t be = fi.entry.Offset + fi.entry.CompressedSize;
            indexBuffer.insert(indexBuffer.end(), (uint8_t*)&bs, (uint8_t*)&bs + 8);
            indexBuffer.insert(indexBuffer.end(), (uint8_t*)&be, (uint8_t*)&be + 8);
        }
        if (version >= 4) {
            uint32_t blksz = 65536;
            indexBuffer.insert(indexBuffer.end(), (uint8_t*)&blksz, (uint8_t*)&blksz + 4);
            uint8_t encFlag = fi.entry.bEncrypted ? 1 : 0;
            indexBuffer.push_back(encFlag);
        }
        if (version >= 12) {
            indexBuffer.insert(indexBuffer.end(), (uint8_t*)&fi.entry.EncryptionFlag, (uint8_t*)&fi.entry.EncryptionFlag + 4);
            indexBuffer.insert(indexBuffer.end(), (uint8_t*)&fi.entry.EncryptionKeyID, (uint8_t*)&fi.entry.EncryptionKeyID + 4);
        }
    }

    uint32_t numDirs = 1; // Simplified: root dir
    indexBuffer.insert(indexBuffer.end(), (uint8_t*)&numDirs, (uint8_t*)&numDirs + 8);
    writeStr(""); // Root dir name
    uint64_t rootFileCount = numEntries;
    indexBuffer.insert(indexBuffer.end(), (uint8_t*)&rootFileCount, (uint8_t*)&rootFileCount + 8);
    for (size_t i = 0; i < numEntries; ++i) {
        writeStr(newEntries[i].FileMeta.Name);
        int32_t negIdx = ~((int32_t)i);
        indexBuffer.insert(indexBuffer.end(), (uint8_t*)&negIdx, (uint8_t*)&negIdx + 4);
    }

    // 5. Enkripsi Index (AES)
    // Catatan: Dalam implementasi penuh, kunci AES harus diekstrak dari footer refPak 
    // menggunakan RSA mod-exp seperti di CatCryp.py. Di sini kita gunakan dummy key 
    // yang harus kamu ganti dengan pemanggilan prpak::DecryptIndexKey yang sesungguhnya.
    std::vector<uint8_t> aesKey(32, 0x01); 
    std::vector<uint8_t> aesIv(16, 0xFF);
    std::vector<uint8_t> encIndex = AesEncrypt(indexBuffer, aesKey, aesIv);

    uint64_t indexOffset = currentOffset;
    uint64_t indexSize = encIndex.size();

    // 6. Tulis Index dan Footer
    out.write(reinterpret_cast<const char*>(encIndex.data()), encIndex.size());

    // Footer sederhana (45 byte + field tambahan sesuai versi)
    // Struktur ini harus diselaraskan dengan PakInfoHeader di prpak
    uint8_t footer[45] = {0};
    footer[0] = 1; // enc_flag
    uint32_t magic = 0x506E0406; // PUBG Magic
    std::memcpy(footer + 1, &magic, 4);
    std::memcpy(footer + 5, &version, 4);
    
    auto idxHash = Sha1Hash(indexBuffer);
    std::memcpy(footer + 9, idxHash.data(), 20);
    std::memcpy(footer + 29, &indexSize, 8);
    std::memcpy(footer + 37, &indexOffset, 8);

    out.write(reinterpret_cast<const char*>(footer), 45);
    out.close();

    // Cleanup
    for (auto& fi : newEntries) {
        if (fi.FileMeta.Name) free(fi.FileMeta.Name);
        delete loadData._PakManager;
    }
    Utils::IO::_CloseFile(refFile);
    
    return PAK_OK;
}
