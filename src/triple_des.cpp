#include "crypto/triple_des.hpp"

#include <array>
#include <stdexcept>

namespace crypto {

TripleDesCipher::TripleDesCipher(const std::vector<Byte>& key) {
    set_key(key);
}

std::size_t TripleDesCipher::block_size() const {
    return 8U;
}

void TripleDesCipher::set_key(const std::vector<Byte>& key) {
    if (key.size() != 16U && key.size() != 24U) {
        throw std::invalid_argument("TripleDES: ключ должен быть длиной 16 или 24 байта");
    }

    std::vector<Byte> key1(key.begin(), key.begin() + 8);
    std::vector<Byte> key2(key.begin() + 8, key.begin() + 16);
    std::vector<Byte> key3;

    if (key.size() == 24U) {
        key3.assign(key.begin() + 16, key.begin() + 24);
    } else {
        key3 = key1;
    }

    k1_.set_key(key1);
    k2_.set_key(key2);
    k3_.set_key(key3);
}

void TripleDesCipher::encrypt_block(const Byte* input, Byte* output) const {
    std::array<Byte, 8> stage1{};
    std::array<Byte, 8> stage2{};

    k1_.encrypt_block(input, stage1.data());
    k2_.decrypt_block(stage1.data(), stage2.data());
    k3_.encrypt_block(stage2.data(), output);
}

void TripleDesCipher::decrypt_block(const Byte* input, Byte* output) const {
    std::array<Byte, 8> stage1{};
    std::array<Byte, 8> stage2{};

    k3_.decrypt_block(input, stage1.data());
    k2_.encrypt_block(stage1.data(), stage2.data());
    k1_.decrypt_block(stage2.data(), output);
}

}  // namespace crypto
