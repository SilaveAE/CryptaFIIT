#pragma once

#include <array>

#include "crypto/common.hpp"

namespace crypto {

class DesCipher final : public IBlockCipher {
public:
    DesCipher() = default;
    explicit DesCipher(const std::vector<Byte>& key);

    std::size_t block_size() const override;
    void set_key(const std::vector<Byte>& key) override;
    void encrypt_block(const Byte* input, Byte* output) const override;
    void decrypt_block(const Byte* input, Byte* output) const override;

private:
    std::array<std::uint64_t, 16> round_keys_{};

    static std::uint64_t bytes_to_u64(const Byte* data);
    static void u64_to_bytes(std::uint64_t value, Byte* out);
    static std::uint64_t permute(std::uint64_t input, const int* table, int output_bits, int input_bits);
    static std::uint32_t feistel(std::uint32_t half_block, std::uint64_t round_key);
    static std::uint32_t rotate_left_28(std::uint32_t value, int shift);

    std::uint64_t process_block(std::uint64_t block, bool encrypt) const;
};

}  // namespace crypto
