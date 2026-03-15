#pragma once

#include <future>
#include <memory>
#include <string>
#include <vector>

#include "crypto/common.hpp"
#include "crypto/modes.hpp"

namespace crypto {

struct EncryptTask {
    AlgorithmType algorithm;
    ModeParams mode_params;
    std::vector<Byte> key;
    std::string input_path;
    std::string output_path;
};

struct DecryptTask {
    std::vector<Byte> key;
    std::string input_path;
    std::string output_path;
    std::size_t threads = 0;
};

std::future<void> encrypt_file_async(const EncryptTask& task);
std::future<void> decrypt_file_async(const DecryptTask& task);

}  // namespace crypto
