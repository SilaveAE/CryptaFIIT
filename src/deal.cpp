#include "crypto/deal.hpp"

#include <stdexcept>
#include <vector>

#include "crypto/des.hpp"

namespace crypto {

DealCipher::DealCipher(const std::vector<Byte>& key) {
    set_key(key);
}

std::size_t DealCipher::block_size() const {
    return 16U;
}

void DealCipher::set_key(const std::vector<Byte>& key) {
    if (key.size() != 16U && key.size() != 24U && key.size() != 32U) {
        throw std::invalid_argument("DEAL: ключ должен быть длиной 16, 24 или 32 байта");
    }

    const std::size_t rounds = (key.size() == 32U) ? 8U : 6U;
    const std::size_t chunk_count = key.size() / 8U;

    round_keys_.clear();
    round_keys_.reserve(rounds);

    for (std::size_t i = 0; i < rounds; ++i) {
        std::array<Byte, 8> base_chunk{};
        const std::size_t chunk_offset = (i % chunk_count) * 8U;
        for (std::size_t b = 0; b < 8U; ++b) {
            base_chunk[b] = key[chunk_offset + b];
        }

        DesCipher key_deriver(std::vector<Byte>(base_chunk.begin(), base_chunk.end()));

        std::array<Byte, 8> seed{};
        const std::uint64_t constant = 0x9E3779B97F4A7C15ULL ^
                                       (0x0101010101010101ULL * static_cast<std::uint64_t>(i + 1));
        for (std::size_t b = 0; b < 8U; ++b) {
            const Byte constant_byte = static_cast<Byte>((constant >> (56U - 8U * b)) & 0xFFU);
            seed[b] = static_cast<Byte>(key[(i + b) % key.size()] ^ constant_byte);
        }

        std::array<Byte, 8> round_key{};
        key_deriver.encrypt_block(seed.data(), round_key.data());
        round_keys_.push_back(round_key);
    }
}

void DealCipher::encrypt_block(const Byte* input, Byte* output) const {
    std::uint64_t left = bytes_to_u64(input);
    std::uint64_t right = bytes_to_u64(input + 8);

    for (const auto& round_key : round_keys_) {
        DesCipher f_cipher(std::vector<Byte>(round_key.begin(), round_key.end()));

        std::array<Byte, 8> right_bytes{};
        u64_to_bytes(right, right_bytes.data());

        std::array<Byte, 8> f_out{};
        f_cipher.encrypt_block(right_bytes.data(), f_out.data());
        const std::uint64_t f = bytes_to_u64(f_out.data());

        const std::uint64_t new_left = right;
        const std::uint64_t new_right = left ^ f;
        left = new_left;
        right = new_right;
    }

    u64_to_bytes(left, output);
    u64_to_bytes(right, output + 8);
}

void DealCipher::decrypt_block(const Byte* input, Byte* output) const {
    std::uint64_t left = bytes_to_u64(input);
    std::uint64_t right = bytes_to_u64(input + 8);

    for (std::size_t round = round_keys_.size(); round > 0; --round) {
        const auto& round_key = round_keys_[round - 1U];
        DesCipher f_cipher(std::vector<Byte>(round_key.begin(), round_key.end()));

        std::array<Byte, 8> left_bytes{};
        u64_to_bytes(left, left_bytes.data());

        std::array<Byte, 8> f_out{};
        f_cipher.encrypt_block(left_bytes.data(), f_out.data());
        const std::uint64_t f = bytes_to_u64(f_out.data());

        const std::uint64_t prev_right = left;
        const std::uint64_t prev_left = right ^ f;
        left = prev_left;
        right = prev_right;
    }

    u64_to_bytes(left, output);
    u64_to_bytes(right, output + 8);
}

std::uint64_t DealCipher::bytes_to_u64(const Byte* data) {
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
        value = (value << 8) | static_cast<std::uint64_t>(data[i]);
    }
    return value;
}

void DealCipher::u64_to_bytes(std::uint64_t value, Byte* out) {
    for (int i = 7; i >= 0; --i) {
        out[i] = static_cast<Byte>(value & 0xFFU);
        value >>= 8;
    }
}

}  // namespace crypto
