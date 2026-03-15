#pragma once

#include "crypto/des.hpp"

namespace crypto {

class TripleDesCipher final : public IBlockCipher {
public:
    TripleDesCipher() = default;
    explicit TripleDesCipher(const std::vector<Byte>& key);

    std::size_t block_size() const override;
    void set_key(const std::vector<Byte>& key) override;
    void encrypt_block(const Byte* input, Byte* output) const override;
    void decrypt_block(const Byte* input, Byte* output) const override;

private:
    DesCipher k1_;
    DesCipher k2_;
    DesCipher k3_;
};

}  // namespace crypto
