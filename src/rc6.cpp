#include "crypto/rc6.hpp"

#include <algorithm>
#include <stdexcept>
#include <vector>

namespace crypto {
namespace {

constexpr std::uint32_t kPw = 0xB7E15163U;
constexpr std::uint32_t kQw = 0x9E3779B9U;

}  // namespace

Rc6Cipher::Rc6Cipher(const std::vector<Byte>& key) {
    set_key(key);
}

std::size_t Rc6Cipher::block_size() const {
    return 16U;
}

std::uint32_t Rc6Cipher::rotl32(std::uint32_t value, std::uint32_t shift) {
    const std::uint32_t s = shift & 31U;
    if (s == 0U) {
        return value;
    }
    return static_cast<std::uint32_t>((value << s) | (value >> (32U - s)));
}

std::uint32_t Rc6Cipher::rotr32(std::uint32_t value, std::uint32_t shift) {
    const std::uint32_t s = shift & 31U;
    if (s == 0U) {
        return value;
    }
    return static_cast<std::uint32_t>((value >> s) | (value << (32U - s)));
}

std::uint32_t Rc6Cipher::load_u32_le(const Byte* data) {
    return static_cast<std::uint32_t>(data[0]) |
           (static_cast<std::uint32_t>(data[1]) << 8U) |
           (static_cast<std::uint32_t>(data[2]) << 16U) |
           (static_cast<std::uint32_t>(data[3]) << 24U);
}

void Rc6Cipher::store_u32_le(std::uint32_t value, Byte* data) {
    data[0] = static_cast<Byte>(value & 0xFFU);
    data[1] = static_cast<Byte>((value >> 8U) & 0xFFU);
    data[2] = static_cast<Byte>((value >> 16U) & 0xFFU);
    data[3] = static_cast<Byte>((value >> 24U) & 0xFFU);
}

void Rc6Cipher::set_key(const std::vector<Byte>& key) {
    if (key.size() != 16U && key.size() != 24U && key.size() != 32U) {
        throw std::invalid_argument("RC6: ключ должен быть длиной 16, 24 или 32 байта");
    }

    const std::size_t c = std::max<std::size_t>(1U, key.size() / 4U);
    std::vector<std::uint32_t> l(c, 0U);

    for (std::size_t i = key.size(); i > 0U; --i) {
        const std::size_t idx = i - 1U;
        l[idx / 4U] = (l[idx / 4U] << 8U) + key[idx];
    }

    subkeys_[0] = kPw;
    for (std::size_t i = 1U; i < subkeys_.size(); ++i) {
        subkeys_[i] = subkeys_[i - 1U] + kQw;
    }

    std::uint32_t a = 0U;
    std::uint32_t b = 0U;
    std::size_t i = 0U;
    std::size_t j = 0U;
    const std::size_t v = 3U * std::max(c, subkeys_.size());

    for (std::size_t s = 0; s < v; ++s) {
        a = subkeys_[i] = rotl32(subkeys_[i] + a + b, 3U);
        b = l[j] = rotl32(l[j] + a + b, a + b);

        i = (i + 1U) % subkeys_.size();
        j = (j + 1U) % c;
    }

    key_ready_ = true;
}

void Rc6Cipher::encrypt_block(const Byte* input, Byte* output) const {
    if (!key_ready_) {
        throw std::runtime_error("RC6: ключ не установлен");
    }

    std::uint32_t a = load_u32_le(input + 0U);
    std::uint32_t b = load_u32_le(input + 4U);
    std::uint32_t c = load_u32_le(input + 8U);
    std::uint32_t d = load_u32_le(input + 12U);

    b += subkeys_[0];
    d += subkeys_[1];

    for (std::size_t i = 1U; i <= kRounds; ++i) {
        const std::uint32_t t = rotl32(b * (2U * b + 1U), 5U);
        const std::uint32_t u = rotl32(d * (2U * d + 1U), 5U);

        a = rotl32(a ^ t, u) + subkeys_[2U * i + 0U];
        c = rotl32(c ^ u, t) + subkeys_[2U * i + 1U];

        const std::uint32_t tmp = a;
        a = b;
        b = c;
        c = d;
        d = tmp;
    }

    a += subkeys_[2U * kRounds + 2U];
    c += subkeys_[2U * kRounds + 3U];

    store_u32_le(a, output + 0U);
    store_u32_le(b, output + 4U);
    store_u32_le(c, output + 8U);
    store_u32_le(d, output + 12U);
}

void Rc6Cipher::decrypt_block(const Byte* input, Byte* output) const {
    if (!key_ready_) {
        throw std::runtime_error("RC6: ключ не установлен");
    }

    std::uint32_t a = load_u32_le(input + 0U);
    std::uint32_t b = load_u32_le(input + 4U);
    std::uint32_t c = load_u32_le(input + 8U);
    std::uint32_t d = load_u32_le(input + 12U);

    c -= subkeys_[2U * kRounds + 3U];
    a -= subkeys_[2U * kRounds + 2U];

    for (std::size_t i = kRounds; i >= 1U; --i) {
        const std::uint32_t tmp = d;
        d = c;
        c = b;
        b = a;
        a = tmp;

        const std::uint32_t u = rotl32(d * (2U * d + 1U), 5U);
        const std::uint32_t t = rotl32(b * (2U * b + 1U), 5U);

        c = rotr32(c - subkeys_[2U * i + 1U], t) ^ u;
        a = rotr32(a - subkeys_[2U * i + 0U], u) ^ t;
    }

    d -= subkeys_[1U];
    b -= subkeys_[0U];

    store_u32_le(a, output + 0U);
    store_u32_le(b, output + 4U);
    store_u32_le(c, output + 8U);
    store_u32_le(d, output + 12U);
}

}  // namespace crypto
