#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "crypto/common.hpp"

namespace crypto {

struct DhParams {
    std::uint64_t p = 0;
    std::uint64_t g = 0;
};

struct DhKeyPair {
    std::uint64_t private_key = 0;
    std::uint64_t public_key = 0;
};

DhParams dh_generate_params(std::size_t bits);
DhKeyPair dh_generate_key_pair(const DhParams& params);
std::uint64_t dh_compute_shared_secret(
    const DhParams& params,
    std::uint64_t own_private_key,
    std::uint64_t other_public_key);

std::vector<Byte> dh_derive_symmetric_key(
    std::uint64_t shared_secret,
    std::size_t key_size,
    std::uint64_t salt = 0);

}  // namespace crypto
