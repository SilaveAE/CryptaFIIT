#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

#include "crypto/common.hpp"

namespace crypto {

class Rc6Cipher final : public IBlockCipher {
public:
    Rc6Cipher() = default;
    explicit Rc6Cipher(const std::vector<Byte>& key);

    std::size_t block_size() const override;
    void set_key(const std::vector<Byte>& key) override;
    void encrypt_block(const Byte* input, Byte* output) const override;
    void decrypt_block(const Byte* input, Byte* output) const override;

private:
    static constexpr std::size_t kRounds = 20U;
    std::array<std::uint32_t, 2U * kRounds + 4U> subkeys_{};
    bool key_ready_ = false;

    static std::uint32_t rotl32(std::uint32_t value, std::uint32_t shift);
    static std::uint32_t rotr32(std::uint32_t value, std::uint32_t shift);
    static std::uint32_t load_u32_le(const Byte* data);
    static void store_u32_le(std::uint32_t value, Byte* data);
};

}  // namespace crypto
