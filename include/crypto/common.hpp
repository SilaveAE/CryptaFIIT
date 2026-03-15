#pragma once

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace crypto {

using Byte = std::uint8_t;

enum class AlgorithmType : Byte {
    Des = 1,
    TripleDes = 2,
    Deal = 3,
    Rsa = 4,
    Rc4 = 6,
    Rc6 = 7,
};

enum class CipherMode : Byte {
    Ecb = 1,
    Cbc = 2,
    Pcbc = 3,
    Cfb = 4,
    Ofb = 5,
    Ctr = 6,
    RandomDelta = 7,
};

enum class PaddingMode : Byte {
    Zeros = 1,
    AnsiX923 = 2,
    Pkcs7 = 3,
    Iso10126 = 4,
};

class IBlockCipher {
public:
    virtual ~IBlockCipher() = default;

    virtual std::size_t block_size() const = 0;
    virtual void set_key(const std::vector<Byte>& key) = 0;
    virtual void encrypt_block(const Byte* input, Byte* output) const = 0;
    virtual void decrypt_block(const Byte* input, Byte* output) const = 0;
};

std::vector<Byte> hex_to_bytes(std::string_view hex);
std::string bytes_to_hex(const std::vector<Byte>& data);
std::vector<Byte> generate_random_bytes(std::size_t size);

AlgorithmType parse_algorithm(std::string_view name);
CipherMode parse_mode(std::string_view name);
PaddingMode parse_padding(std::string_view name);

std::string to_string(AlgorithmType algorithm);
std::string to_string(CipherMode mode);
std::string to_string(PaddingMode padding);

void validate_key_length(AlgorithmType algorithm, std::size_t length);

}  // namespace crypto
