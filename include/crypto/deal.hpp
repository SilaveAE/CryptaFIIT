#pragma once

#include <array>

#include "crypto/common.hpp"

namespace crypto {

class DealCipher final : public IBlockCipher {
public:
    DealCipher() = default;
    explicit DealCipher(const std::vector<Byte>& key);

    std::size_t block_size() const override;
    void set_key(const std::vector<Byte>& key) override;
    void encrypt_block(const Byte* input, Byte* output) const override;
    void decrypt_block(const Byte* input, Byte* output) const override;

private:
    std::vector<std::array<Byte, 8>> round_keys_;

    static std::uint64_t bytes_to_u64(const Byte* data);
    static void u64_to_bytes(std::uint64_t value, Byte* out);
};

}  // namespace crypto
