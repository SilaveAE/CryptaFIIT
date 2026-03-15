#pragma once

#include <future>
#include <string>
#include <vector>

#include "crypto/common.hpp"

namespace crypto {

class Rc4Cipher {
public:
    Rc4Cipher() = default;
    explicit Rc4Cipher(const std::vector<Byte>& key);

    void set_key(const std::vector<Byte>& key);
    std::vector<Byte> process(const std::vector<Byte>& input) const;

private:
    std::vector<Byte> key_;
};

std::future<void> rc4_encrypt_file_async(
    const std::vector<Byte>& key,
    const std::string& input_path,
    const std::string& output_path);

std::future<void> rc4_decrypt_file_async(
    const std::vector<Byte>& key,
    const std::string& input_path,
    const std::string& output_path);

}  // namespace crypto
