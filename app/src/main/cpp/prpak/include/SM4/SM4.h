#pragma once
#include <cstdint>
#include <cstddef>
#include <vector>

class SM4 {
public:
    static const size_t BLOCK_SIZE = 16;
    static const size_t KEY_SIZE = 16;

    static std::vector<uint8_t> Encrypt(const uint8_t* key, const uint8_t* data, size_t len);
    static std::vector<uint8_t> Decrypt(const uint8_t* key, const uint8_t* data, size_t len);
    // Raw block decryption for callers that manage padding/length themselves.
    static void Decrypt(const uint8_t* data, size_t len, uint8_t* out, const uint8_t* key);
};

std::vector<uint8_t> SM4_Encrypt(const uint8_t* key, const uint8_t* data, size_t len);
// Raw block-mode entry point used by the repacker after it pads its input.
void SM4_Encrypt(const uint8_t* data, size_t len, const uint8_t* key, uint8_t* out);
