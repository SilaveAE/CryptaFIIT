#pragma once

#include "crypto/common.hpp"

namespace crypto {

std::vector<Byte> apply_padding(
    const std::vector<Byte>& input,
    std::size_t block_size,
    PaddingMode mode);

std::vector<Byte> remove_padding(
    const std::vector<Byte>& input,
    std::size_t block_size,
    PaddingMode mode);

}  // namespace crypto
