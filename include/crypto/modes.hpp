#pragma once

#include <cstddef>
#include <vector>

#include "crypto/common.hpp"

namespace crypto {

struct ModeParams {
    CipherMode mode;
    PaddingMode padding;
    std::vector<Byte> iv;
    std::vector<Byte> delta;
    std::size_t threads = 0;
};

std::vector<Byte> encrypt_with_mode(
    const IBlockCipher& cipher,
    const std::vector<Byte>& plaintext,
    ModeParams params);

std::vector<Byte> decrypt_with_mode(
    const IBlockCipher& cipher,
    const std::vector<Byte>& ciphertext,
    const ModeParams& params);

bool mode_needs_iv(CipherMode mode);
bool mode_supports_parallel(CipherMode mode);

}  // namespace crypto
