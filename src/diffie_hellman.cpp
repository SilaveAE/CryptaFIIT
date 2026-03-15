#include "crypto/diffie_hellman.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <random>
#include <stdexcept>

namespace crypto {
namespace {

using U128 = unsigned __int128;

std::uint64_t mod_pow_u64(std::uint64_t base, std::uint64_t exponent, std::uint64_t mod) {
    if (mod == 1U) {
        return 0U;
    }

    std::uint64_t result = 1U;
    std::uint64_t x = base % mod;

    while (exponent > 0U) {
        if ((exponent & 1U) != 0U) {
            result = static_cast<std::uint64_t>((static_cast<U128>(result) * static_cast<U128>(x)) % mod);
        }
        x = static_cast<std::uint64_t>((static_cast<U128>(x) * static_cast<U128>(x)) % mod);
        exponent >>= 1U;
    }

    return result;
}

bool is_probable_prime(std::uint64_t n) {
    if (n < 2U) {
        return false;
    }

    static constexpr std::uint64_t kSmallPrimes[] = {2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37};
    for (std::uint64_t p : kSmallPrimes) {
        if (n == p) {
            return true;
        }
        if ((n % p) == 0U) {
            return false;
        }
    }

    std::uint64_t d = n - 1U;
    int s = 0;
    while ((d & 1U) == 0U) {
        d >>= 1U;
        ++s;
    }

    static constexpr std::uint64_t kDeterministicBases[] = {
        2ULL,
        325ULL,
        9375ULL,
        28178ULL,
        450775ULL,
        9780504ULL,
        1795265022ULL,
    };

    for (std::uint64_t base_raw : kDeterministicBases) {
        const std::uint64_t a = base_raw % n;
        if (a == 0U) {
            continue;
        }

        std::uint64_t x = mod_pow_u64(a, d, n);
        if (x == 1U || x == n - 1U) {
            continue;
        }

        bool witness = true;
        for (int i = 1; i < s; ++i) {
            x = static_cast<std::uint64_t>((static_cast<U128>(x) * static_cast<U128>(x)) % n);
            if (x == n - 1U) {
                witness = false;
                break;
            }
        }

        if (witness) {
            return false;
        }
    }

    return true;
}

std::uint64_t random_odd_with_bits(std::mt19937_64& gen, std::size_t bits) {
    if (bits < 2U || bits > 62U) {
        throw std::invalid_argument("DH: размер числа должен быть в диапазоне [2..62] бит");
    }

    const std::uint64_t low = (1ULL << (bits - 1U));
    const std::uint64_t high = (1ULL << bits) - 1ULL;
    std::uniform_int_distribution<std::uint64_t> dist(low, high);

    std::uint64_t value = dist(gen);
    value |= low;
    value |= 1ULL;
    return value;
}

std::uint64_t generate_prime(std::mt19937_64& gen, std::size_t bits) {
    while (true) {
        const std::uint64_t candidate = random_odd_with_bits(gen, bits);
        if (is_probable_prime(candidate)) {
            return candidate;
        }
    }
}

std::uint64_t generate_safe_prime(std::mt19937_64& gen, std::size_t bits) {
    if (bits < 8U || bits > 62U) {
        throw std::invalid_argument("DH: безопасный модуль поддерживается для диапазона 8..62 бит");
    }

    const std::size_t q_bits = bits - 1U;

    for (int i = 0; i < 50000; ++i) {
        const std::uint64_t q = generate_prime(gen, q_bits);
        const U128 p128 = static_cast<U128>(2U) * static_cast<U128>(q) + 1U;
        if (p128 > static_cast<U128>(std::numeric_limits<std::uint64_t>::max())) {
            continue;
        }

        const std::uint64_t p = static_cast<std::uint64_t>(p128);
        if (is_probable_prime(p)) {
            return p;
        }
    }

    throw std::runtime_error("DH: не удалось сгенерировать safe-prime модуль");
}

std::uint64_t choose_generator_for_safe_prime(std::uint64_t p, std::mt19937_64& gen) {
    const std::uint64_t q = (p - 1U) / 2U;
    std::uniform_int_distribution<std::uint64_t> dist(2U, p - 2U);

    for (int i = 0; i < 2000; ++i) {
        const std::uint64_t g = dist(gen);
        if (mod_pow_u64(g, 2U, p) == 1U) {
            continue;
        }
        if (mod_pow_u64(g, q, p) == 1U) {
            continue;
        }
        return g;
    }

    throw std::runtime_error("DH: не удалось подобрать генератор");
}

std::uint64_t random_private_exponent(const DhParams& params, std::mt19937_64& gen) {
    if (params.p <= 5U) {
        throw std::invalid_argument("DH: модуль слишком мал");
    }

    std::uniform_int_distribution<std::uint64_t> dist(2U, params.p - 2U);
    return dist(gen);
}

}  // namespace

DhParams dh_generate_params(std::size_t bits) {
    if (bits < 16U || bits > 62U) {
        throw std::invalid_argument("DH: размер модуля должен быть в диапазоне 16..62 бит");
    }

    std::random_device rd;
    std::mt19937_64 gen(rd());

    const std::uint64_t p = generate_safe_prime(gen, bits);
    const std::uint64_t g = choose_generator_for_safe_prime(p, gen);
    return DhParams{p, g};
}

DhKeyPair dh_generate_key_pair(const DhParams& params) {
    if (params.p < 5U || params.g < 2U || params.g >= params.p) {
        throw std::invalid_argument("DH: некорректные параметры p/g");
    }

    std::random_device rd;
    std::mt19937_64 gen(rd());

    const std::uint64_t private_key = random_private_exponent(params, gen);
    const std::uint64_t public_key = mod_pow_u64(params.g, private_key, params.p);
    return DhKeyPair{private_key, public_key};
}

std::uint64_t dh_compute_shared_secret(
    const DhParams& params,
    std::uint64_t own_private_key,
    std::uint64_t other_public_key) {
    if (params.p < 5U || params.g < 2U || params.g >= params.p) {
        throw std::invalid_argument("DH: некорректные параметры p/g");
    }
    if (own_private_key < 2U || own_private_key >= params.p - 1U) {
        throw std::invalid_argument("DH: некорректный приватный показатель");
    }
    if (other_public_key < 2U || other_public_key >= params.p - 1U) {
        throw std::invalid_argument("DH: некорректный публичный ключ второй стороны");
    }

    return mod_pow_u64(other_public_key, own_private_key, params.p);
}

std::vector<Byte> dh_derive_symmetric_key(
    std::uint64_t shared_secret,
    std::size_t key_size,
    std::uint64_t salt) {
    if (shared_secret == 0U) {
        throw std::invalid_argument("DH: общий секрет не может быть нулевым");
    }
    if (key_size == 0U) {
        throw std::invalid_argument("DH: размер ключа не может быть нулевым");
    }

    std::uint64_t state = shared_secret ^ (salt * 0x9E3779B97F4A7C15ULL) ^ 0xA5A5A5A5A5A5A5A5ULL;
    std::vector<Byte> key(key_size, 0U);

    for (std::size_t i = 0; i < key_size; ++i) {
        state ^= (state << 7U);
        state ^= (state >> 9U);
        state ^= (state << 8U);
        key[i] = static_cast<Byte>((state >> ((i % 8U) * 8U)) & 0xFFU);
    }

    bool all_zero = std::all_of(key.begin(), key.end(), [](Byte b) { return b == 0U; });
    if (all_zero) {
        key[0] = 1U;
    }

    return key;
}

}  // namespace crypto
