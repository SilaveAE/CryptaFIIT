#pragma once

#include <cstddef>
#include <cstdint>
#include <future>
#include <optional>
#include <string>
#include <vector>

#include "crypto/common.hpp"

namespace crypto {

enum class RsaPadding : Byte {
    Zeros = 1,
    Random = 2,
};

struct RsaPublicKey {
    std::uint64_t n = 0;
    std::uint64_t e = 0;
};

struct RsaPrivateKey {
    std::uint64_t n = 0;
    std::uint64_t d = 0;
};

struct RsaKeyPair {
    RsaPublicKey public_key;
    RsaPrivateKey private_key;
    std::uint64_t p = 0;
    std::uint64_t q = 0;
};

RsaPadding parse_rsa_padding(std::string_view name);
std::string to_string(RsaPadding padding);

RsaKeyPair generate_rsa_key_pair(std::size_t bits);

void save_rsa_public_key(const std::string& path, const RsaPublicKey& key);
void save_rsa_private_key(const std::string& path, const RsaKeyPair& key_pair);

RsaPublicKey load_rsa_public_key(const std::string& path);
RsaPrivateKey load_rsa_private_key(const std::string& path);

std::optional<std::uint64_t> wiener_attack(const RsaPublicKey& public_key);

std::vector<Byte> rsa_encrypt_bytes(
    const RsaPublicKey& public_key,
    RsaPadding padding,
    const std::vector<Byte>& input,
    std::size_t threads);

std::vector<Byte> rsa_decrypt_bytes(
    const RsaPrivateKey& private_key,
    const std::vector<Byte>& input,
    std::size_t threads);

std::future<void> rsa_encrypt_file_async(
    const RsaPublicKey& public_key,
    RsaPadding padding,
    const std::string& input_path,
    const std::string& output_path,
    std::size_t threads);

std::future<void> rsa_decrypt_file_async(
    const RsaPrivateKey& private_key,
    const std::string& input_path,
    const std::string& output_path,
    std::size_t threads);

}  // namespace crypto
