#include "crypto/rsa.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <fstream>
#include <future>
#include <limits>
#include <random>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace crypto {
namespace {

using U128 = unsigned __int128;

constexpr std::array<Byte, 8> kRsaMagic = {'K', 'K', 'R', 'S', 'A', '0', '0', '1'};

struct ParsedRsaHeader {
    RsaPadding padding = RsaPadding::Zeros;
    std::size_t modulus_bytes = 0;
    std::uint64_t original_size = 0;
    std::size_t payload_offset = 0;
};

std::string to_lower(std::string_view value) {
    std::string out;
    out.reserve(value.size());
    for (char ch : value) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    }
    return out;
}

std::vector<Byte> read_binary_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("Не удалось открыть входной файл: " + path);
    }

    in.seekg(0, std::ios::end);
    const auto size = in.tellg();
    if (size < 0) {
        throw std::runtime_error("Не удалось определить размер входного файла: " + path);
    }
    in.seekg(0, std::ios::beg);

    std::vector<Byte> data(static_cast<std::size_t>(size));
    if (!data.empty()) {
        in.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()));
        if (!in) {
            throw std::runtime_error("Ошибка чтения входного файла: " + path);
        }
    }

    return data;
}

void write_binary_file(const std::string& path, const std::vector<Byte>& data) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Не удалось открыть выходной файл: " + path);
    }

    if (!data.empty()) {
        out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
        if (!out) {
            throw std::runtime_error("Ошибка записи выходного файла: " + path);
        }
    }
}

void append_u64_le(std::vector<Byte>& out, std::uint64_t value) {
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<Byte>((value >> (8 * i)) & 0xFFU));
    }
}

std::uint64_t read_u64_le(const std::vector<Byte>& data, std::size_t offset) {
    if (offset + 8U > data.size()) {
        throw std::runtime_error("Повреждённый RSA-заголовок");
    }

    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
        value |= (static_cast<std::uint64_t>(data[offset + static_cast<std::size_t>(i)]) << (8 * i));
    }
    return value;
}

std::size_t modulus_bytes(std::uint64_t n) {
    if (n == 0U) {
        throw std::invalid_argument("RSA: модуль n не может быть нулевым");
    }

    std::size_t bytes = 0;
    std::uint64_t value = n;
    while (value > 0U) {
        ++bytes;
        value >>= 8;
    }
    return bytes;
}

std::uint64_t bytes_to_u64_be(const Byte* data, std::size_t size) {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < size; ++i) {
        value = (value << 8) | static_cast<std::uint64_t>(data[i]);
    }
    return value;
}

void u64_to_bytes_be(std::uint64_t value, Byte* out, std::size_t size) {
    for (std::size_t i = 0; i < size; ++i) {
        const std::size_t idx = size - 1U - i;
        out[idx] = static_cast<Byte>(value & 0xFFU);
        value >>= 8;
    }
}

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

std::uint64_t gcd_u64(std::uint64_t a, std::uint64_t b) {
    while (b != 0U) {
        const std::uint64_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}

bool mod_inverse_u64(std::uint64_t a, std::uint64_t m, std::uint64_t& inverse) {
    __int128 t = 0;
    __int128 new_t = 1;
    __int128 r = static_cast<__int128>(m);
    __int128 new_r = static_cast<__int128>(a);

    while (new_r != 0) {
        const __int128 q = r / new_r;

        const __int128 temp_t = t - q * new_t;
        t = new_t;
        new_t = temp_t;

        const __int128 temp_r = r - q * new_r;
        r = new_r;
        new_r = temp_r;
    }

    if (r != 1) {
        return false;
    }

    if (t < 0) {
        t += static_cast<__int128>(m);
    }

    inverse = static_cast<std::uint64_t>(t);
    return true;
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

    for (std::uint64_t a_raw : kDeterministicBases) {
        const std::uint64_t a = a_raw % n;
        if (a == 0U) {
            continue;
        }

        std::uint64_t x = mod_pow_u64(a, d, n);
        if (x == 1U || x == n - 1U) {
            continue;
        }

        bool witnessed = true;
        for (int r = 1; r < s; ++r) {
            x = static_cast<std::uint64_t>((static_cast<U128>(x) * static_cast<U128>(x)) % n);
            if (x == n - 1U) {
                witnessed = false;
                break;
            }
        }

        if (witnessed) {
            return false;
        }
    }

    return true;
}

std::uint64_t random_odd_with_bits(std::mt19937_64& gen, std::size_t bits) {
    if (bits < 2U || bits > 31U) {
        throw std::invalid_argument("RSA: размер простого должен быть в диапазоне [2..31]");
    }

    const std::uint64_t low = (1ULL << (bits - 1U));
    const std::uint64_t high = (1ULL << bits) - 1ULL;
    std::uniform_int_distribution<std::uint64_t> dist(low, high);

    std::uint64_t candidate = dist(gen);
    candidate |= 1ULL;
    candidate |= low;
    return candidate;
}

std::uint64_t generate_prime(std::mt19937_64& gen, std::size_t bits) {
    while (true) {
        std::uint64_t candidate = random_odd_with_bits(gen, bits);
        if (is_probable_prime(candidate)) {
            return candidate;
        }
    }
}

std::size_t bit_length_u64(std::uint64_t value) {
    std::size_t bits = 0;
    while (value > 0U) {
        ++bits;
        value >>= 1U;
    }
    return bits;
}

std::uint64_t integer_sqrt_u128(U128 value) {
    std::uint64_t lo = 0;
    std::uint64_t hi = std::numeric_limits<std::uint64_t>::max();
    std::uint64_t ans = 0;

    while (lo <= hi) {
        const std::uint64_t mid = lo + ((hi - lo) >> 1U);
        const U128 sq = static_cast<U128>(mid) * static_cast<U128>(mid);
        if (sq <= value) {
            ans = mid;
            if (mid == std::numeric_limits<std::uint64_t>::max()) {
                break;
            }
            lo = mid + 1U;
        } else {
            if (mid == 0U) {
                break;
            }
            hi = mid - 1U;
        }
    }

    return ans;
}

std::uint64_t integer_fourth_root_u64(std::uint64_t n) {
    std::uint64_t lo = 0;
    std::uint64_t hi = 65535U;
    std::uint64_t ans = 0;

    while (lo <= hi) {
        const std::uint64_t mid = lo + ((hi - lo) >> 1U);
        const U128 m2 = static_cast<U128>(mid) * static_cast<U128>(mid);
        const U128 m4 = m2 * m2;
        if (m4 <= static_cast<U128>(n)) {
            ans = mid;
            lo = mid + 1U;
        } else {
            if (mid == 0U) {
                break;
            }
            hi = mid - 1U;
        }
    }

    return ans;
}

bool is_wiener_safe(std::uint64_t n, std::uint64_t d) {
    const std::uint64_t root4 = integer_fourth_root_u64(n);
    const std::uint64_t threshold = root4 / 3U;
    return d > threshold;
}

std::vector<std::uint64_t> continued_fraction(std::uint64_t num, std::uint64_t den) {
    std::vector<std::uint64_t> cf;
    while (den != 0U) {
        cf.push_back(num / den);
        const std::uint64_t rem = num % den;
        num = den;
        den = rem;
    }
    return cf;
}

bool try_parse_u64(const std::string& text, std::uint64_t& value) {
    if (text.empty()) {
        return false;
    }

    std::uint64_t out = 0;
    for (char ch : text) {
        if (!std::isdigit(static_cast<unsigned char>(ch))) {
            return false;
        }
        const int digit = ch - '0';
        if (out > (std::numeric_limits<std::uint64_t>::max() - static_cast<std::uint64_t>(digit)) / 10ULL) {
            return false;
        }
        out = out * 10ULL + static_cast<std::uint64_t>(digit);
    }

    value = out;
    return true;
}

std::unordered_map<std::string, std::string> parse_key_file(const std::string& path) {
    std::ifstream in(path);
    if (!in) {
        throw std::runtime_error("Не удалось открыть файл ключа: " + path);
    }

    std::unordered_map<std::string, std::string> map;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) {
            continue;
        }
        const std::size_t pos = line.find('=');
        if (pos == std::string::npos) {
            continue;
        }
        const std::string key = line.substr(0, pos);
        const std::string value = line.substr(pos + 1U);
        map[key] = value;
    }

    return map;
}

std::uint64_t require_u64_from_map(
    const std::unordered_map<std::string, std::string>& values,
    const std::string& key,
    const std::string& path) {
    const auto it = values.find(key);
    if (it == values.end()) {
        throw std::runtime_error("Файл ключа " + path + " не содержит поле: " + key);
    }

    std::uint64_t parsed = 0;
    if (!try_parse_u64(it->second, parsed)) {
        throw std::runtime_error("Некорректное числовое поле " + key + " в файле: " + path);
    }

    return parsed;
}

std::size_t choose_threads(std::size_t requested, std::size_t blocks) {
    if (blocks == 0U) {
        return 1U;
    }

    std::size_t threads = requested;
    if (threads == 0U) {
        threads = static_cast<std::size_t>(std::thread::hardware_concurrency());
    }
    if (threads == 0U) {
        threads = 4U;
    }

    return std::max<std::size_t>(1U, std::min(threads, blocks));
}

template <typename Fn>
void parallel_for_blocks(std::size_t blocks, std::size_t threads, Fn fn) {
    if (threads <= 1U || blocks <= 1U) {
        for (std::size_t i = 0; i < blocks; ++i) {
            fn(i);
        }
        return;
    }

    const std::size_t chunk = (blocks + threads - 1U) / threads;
    std::vector<std::future<void>> futures;
    futures.reserve(threads);

    for (std::size_t t = 0; t < threads; ++t) {
        const std::size_t begin = t * chunk;
        if (begin >= blocks) {
            break;
        }
        const std::size_t end = std::min(blocks, begin + chunk);

        futures.push_back(std::async(std::launch::async, [begin, end, &fn]() {
            for (std::size_t i = begin; i < end; ++i) {
                fn(i);
            }
        }));
    }

    for (auto& future : futures) {
        future.get();
    }
}

std::vector<Byte> build_rsa_header(RsaPadding padding, std::size_t k_bytes, std::uint64_t original_size) {
    std::vector<Byte> header;
    header.reserve(20U);

    header.insert(header.end(), kRsaMagic.begin(), kRsaMagic.end());
    header.push_back(static_cast<Byte>(padding));
    header.push_back(static_cast<Byte>(k_bytes));
    header.push_back(0U);
    header.push_back(0U);
    append_u64_le(header, original_size);

    return header;
}

ParsedRsaHeader parse_rsa_header(const std::vector<Byte>& file_data) {
    if (file_data.size() < 20U) {
        throw std::runtime_error("Файл слишком мал для RSA-заголовка");
    }

    for (std::size_t i = 0; i < kRsaMagic.size(); ++i) {
        if (file_data[i] != kRsaMagic[i]) {
            throw std::runtime_error("Неверная сигнатура RSA-файла");
        }
    }

    ParsedRsaHeader header;
    header.padding = static_cast<RsaPadding>(file_data[8]);
    header.modulus_bytes = static_cast<std::size_t>(file_data[9]);
    header.original_size = read_u64_le(file_data, 12);
    header.payload_offset = 20U;

    if (header.modulus_bytes < 3U || header.modulus_bytes > 8U) {
        throw std::runtime_error("RSA-заголовок содержит неподдерживаемый размер модуля");
    }

    return header;
}

}  // namespace

RsaPadding parse_rsa_padding(std::string_view name) {
    const std::string lower = to_lower(name);
    if (lower == "zeros" || lower == "zero") {
        return RsaPadding::Zeros;
    }
    if (lower == "random" || lower == "rand") {
        return RsaPadding::Random;
    }
    throw std::invalid_argument("Неизвестная RSA-набивка: " + std::string(name));
}

std::string to_string(RsaPadding padding) {
    switch (padding) {
        case RsaPadding::Zeros:
            return "Zeros";
        case RsaPadding::Random:
            return "Random";
    }
    throw std::invalid_argument("Неверный тип RSA-набивки");
}

RsaKeyPair generate_rsa_key_pair(std::size_t bits) {
    if (bits < 24U || bits > 62U) {
        throw std::invalid_argument("RSA: поддерживается диапазон ключа 24..62 бита");
    }

    const std::size_t p_bits = bits / 2U;
    const std::size_t q_bits = bits - p_bits;

    std::random_device rd;
    std::mt19937_64 gen(rd());

    for (int attempt = 0; attempt < 20000; ++attempt) {
        const std::uint64_t p = generate_prime(gen, p_bits);
        std::uint64_t q = generate_prime(gen, q_bits);
        if (q == p) {
            continue;
        }

        const U128 n_u128 = static_cast<U128>(p) * static_cast<U128>(q);
        if (n_u128 > static_cast<U128>(std::numeric_limits<std::uint64_t>::max())) {
            continue;
        }

        const std::uint64_t n = static_cast<std::uint64_t>(n_u128);
        if (bit_length_u64(n) < (bits - 1U)) {
            continue;
        }

        const U128 phi_u128 = static_cast<U128>(p - 1U) * static_cast<U128>(q - 1U);
        if (phi_u128 > static_cast<U128>(std::numeric_limits<std::uint64_t>::max())) {
            continue;
        }

        const std::uint64_t phi = static_cast<std::uint64_t>(phi_u128);

        std::uint64_t e = 65537U;
        if (gcd_u64(e, phi) != 1U) {
            std::uniform_int_distribution<std::uint64_t> dist(3U, phi - 2U);
            bool found_e = false;
            for (int i = 0; i < 1000; ++i) {
                std::uint64_t candidate = dist(gen) | 1U;
                if (gcd_u64(candidate, phi) == 1U) {
                    e = candidate;
                    found_e = true;
                    break;
                }
            }
            if (!found_e) {
                continue;
            }
        }

        std::uint64_t d = 0;
        if (!mod_inverse_u64(e, phi, d)) {
            continue;
        }

        if (!is_wiener_safe(n, d)) {
            continue;
        }

        RsaPublicKey pub{n, e};
        if (wiener_attack(pub).has_value()) {
            continue;
        }

        RsaKeyPair pair{};
        pair.public_key = pub;
        pair.private_key = RsaPrivateKey{n, d};
        pair.p = p;
        pair.q = q;
        return pair;
    }

    throw std::runtime_error("Не удалось сгенерировать RSA-ключ с защитой от атаки Винера");
}

void save_rsa_public_key(const std::string& path, const RsaPublicKey& key) {
    if (key.n == 0U || key.e == 0U) {
        throw std::invalid_argument("Публичный ключ RSA не инициализирован");
    }

    std::ofstream out(path, std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Не удалось открыть файл для публичного ключа: " + path);
    }

    out << "type=RSA_PUBLIC_V1\n";
    out << "n=" << key.n << "\n";
    out << "e=" << key.e << "\n";
}

void save_rsa_private_key(const std::string& path, const RsaKeyPair& key_pair) {
    if (key_pair.private_key.n == 0U || key_pair.private_key.d == 0U) {
        throw std::invalid_argument("Приватный ключ RSA не инициализирован");
    }

    std::ofstream out(path, std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Не удалось открыть файл для приватного ключа: " + path);
    }

    out << "type=RSA_PRIVATE_V1\n";
    out << "n=" << key_pair.private_key.n << "\n";
    out << "d=" << key_pair.private_key.d << "\n";
    out << "e=" << key_pair.public_key.e << "\n";
    out << "p=" << key_pair.p << "\n";
    out << "q=" << key_pair.q << "\n";
}

RsaPublicKey load_rsa_public_key(const std::string& path) {
    const auto map = parse_key_file(path);

    const auto type_it = map.find("type");
    if (type_it == map.end() || type_it->second != "RSA_PUBLIC_V1") {
        throw std::runtime_error("Файл не является публичным ключом RSA V1: " + path);
    }

    RsaPublicKey key{};
    key.n = require_u64_from_map(map, "n", path);
    key.e = require_u64_from_map(map, "e", path);

    if (key.n < 257U || key.e < 3U) {
        throw std::runtime_error("Некорректные параметры публичного ключа RSA: " + path);
    }

    return key;
}

RsaPrivateKey load_rsa_private_key(const std::string& path) {
    const auto map = parse_key_file(path);

    const auto type_it = map.find("type");
    if (type_it == map.end() || type_it->second != "RSA_PRIVATE_V1") {
        throw std::runtime_error("Файл не является приватным ключом RSA V1: " + path);
    }

    RsaPrivateKey key{};
    key.n = require_u64_from_map(map, "n", path);
    key.d = require_u64_from_map(map, "d", path);

    if (key.n < 257U || key.d < 3U) {
        throw std::runtime_error("Некорректные параметры приватного ключа RSA: " + path);
    }

    return key;
}

std::optional<std::uint64_t> wiener_attack(const RsaPublicKey& public_key) {
    if (public_key.n < 3U || public_key.e < 3U || public_key.e >= public_key.n) {
        return std::nullopt;
    }

    const std::vector<std::uint64_t> cf = continued_fraction(public_key.e, public_key.n);

    U128 p_prev2 = 0;
    U128 p_prev1 = 1;
    U128 q_prev2 = 1;
    U128 q_prev1 = 0;

    for (std::uint64_t ai : cf) {
        const U128 p = static_cast<U128>(ai) * p_prev1 + p_prev2;
        const U128 q = static_cast<U128>(ai) * q_prev1 + q_prev2;

        p_prev2 = p_prev1;
        p_prev1 = p;
        q_prev2 = q_prev1;
        q_prev1 = q;

        if (p == 0U || q == 0U) {
            continue;
        }

        if (p > static_cast<U128>(std::numeric_limits<std::uint64_t>::max()) ||
            q > static_cast<U128>(std::numeric_limits<std::uint64_t>::max())) {
            break;
        }

        const std::uint64_t k = static_cast<std::uint64_t>(p);
        const std::uint64_t d = static_cast<std::uint64_t>(q);
        if (k == 0U) {
            continue;
        }

        const U128 ed_minus_1 = static_cast<U128>(public_key.e) * static_cast<U128>(d) - 1U;
        if ((ed_minus_1 % static_cast<U128>(k)) != 0U) {
            continue;
        }

        const U128 phi = ed_minus_1 / static_cast<U128>(k);
        if (phi >= static_cast<U128>(public_key.n)) {
            continue;
        }

        const U128 s = static_cast<U128>(public_key.n) - phi + 1U;
        const U128 four_n = static_cast<U128>(public_key.n) * 4U;
        if (s * s < four_n) {
            continue;
        }

        const U128 disc = s * s - four_n;
        const std::uint64_t t = integer_sqrt_u128(disc);
        if (static_cast<U128>(t) * static_cast<U128>(t) != disc) {
            continue;
        }

        if (((s + static_cast<U128>(t)) & 1U) != 0U) {
            continue;
        }

        const U128 p_candidate = (s + static_cast<U128>(t)) / 2U;
        const U128 q_candidate = (s - static_cast<U128>(t)) / 2U;

        if (p_candidate == 0U || q_candidate == 0U) {
            continue;
        }

        if (p_candidate * q_candidate == static_cast<U128>(public_key.n)) {
            return d;
        }
    }

    return std::nullopt;
}

std::vector<Byte> rsa_encrypt_bytes(
    const RsaPublicKey& public_key,
    RsaPadding padding,
    const std::vector<Byte>& input,
    std::size_t threads) {
    if (public_key.n < 257U || public_key.e < 3U || public_key.e >= public_key.n) {
        throw std::invalid_argument("Некорректный публичный RSA-ключ");
    }

    const std::size_t k_bytes = modulus_bytes(public_key.n);
    if (k_bytes < 3U || k_bytes > 8U) {
        throw std::invalid_argument("RSA: для файлового режима поддерживается размер модуля 3..8 байт");
    }

    const std::size_t chunk_size = k_bytes - 2U;
    if (chunk_size == 0U) {
        throw std::invalid_argument("RSA: слишком маленький модуль для файлового шифрования");
    }

    const std::size_t blocks = input.empty() ? 0U : ((input.size() + chunk_size - 1U) / chunk_size);

    std::vector<Byte> ciphertext(blocks * k_bytes, 0);
    const std::size_t workers = choose_threads(threads, blocks);

    parallel_for_blocks(blocks, workers, [&](std::size_t i) {
        const std::size_t offset = i * chunk_size;
        const std::size_t remain = input.size() - offset;
        const std::size_t len = std::min(chunk_size, remain);

        std::vector<Byte> block(k_bytes - 1U, 0);
        block[0] = static_cast<Byte>(len);
        for (std::size_t j = 0; j < len; ++j) {
            block[1U + j] = input[offset + j];
        }

        if (padding == RsaPadding::Random) {
            std::random_device rd;
            std::mt19937 gen(rd());
            std::uniform_int_distribution<int> dist(1, 255);
            for (std::size_t j = 1U + len; j < block.size(); ++j) {
                block[j] = static_cast<Byte>(dist(gen));
            }
        }

        const std::uint64_t m = bytes_to_u64_be(block.data(), block.size());
        if (m >= public_key.n) {
            throw std::runtime_error("RSA: блок сообщения не меньше модуля n");
        }

        const std::uint64_t c = mod_pow_u64(m, public_key.e, public_key.n);
        u64_to_bytes_be(c, ciphertext.data() + i * k_bytes, k_bytes);
    });

    const std::vector<Byte> header = build_rsa_header(padding, k_bytes, static_cast<std::uint64_t>(input.size()));

    std::vector<Byte> out;
    out.reserve(header.size() + ciphertext.size());
    out.insert(out.end(), header.begin(), header.end());
    out.insert(out.end(), ciphertext.begin(), ciphertext.end());
    return out;
}

std::vector<Byte> rsa_decrypt_bytes(
    const RsaPrivateKey& private_key,
    const std::vector<Byte>& input,
    std::size_t threads) {
    if (private_key.n < 257U || private_key.d < 3U) {
        throw std::invalid_argument("Некорректный приватный RSA-ключ");
    }

    const ParsedRsaHeader header = parse_rsa_header(input);

    const std::size_t k_bytes = header.modulus_bytes;
    if (k_bytes != modulus_bytes(private_key.n)) {
        throw std::runtime_error("Размер модуля в файле не совпадает с приватным ключом");
    }

    if (header.payload_offset > input.size()) {
        throw std::runtime_error("Некорректный RSA-заголовок");
    }

    const std::size_t payload_size = input.size() - header.payload_offset;
    if ((payload_size % k_bytes) != 0U) {
        throw std::runtime_error("Повреждённый RSA-файл: размер шифртекста не кратен размеру блока");
    }

    const std::size_t blocks = payload_size / k_bytes;
    const std::size_t chunk_size = k_bytes - 2U;

    std::vector<std::vector<Byte>> chunks(blocks);
    const std::size_t workers = choose_threads(threads, blocks);

    parallel_for_blocks(blocks, workers, [&](std::size_t i) {
        const Byte* c_ptr = input.data() + header.payload_offset + i * k_bytes;
        const std::uint64_t c = bytes_to_u64_be(c_ptr, k_bytes);
        if (c >= private_key.n) {
            throw std::runtime_error("RSA: блок шифртекста не меньше модуля n");
        }

        const std::uint64_t m = mod_pow_u64(c, private_key.d, private_key.n);

        std::vector<Byte> decoded(k_bytes - 1U, 0);
        u64_to_bytes_be(m, decoded.data(), decoded.size());

        const std::size_t len = static_cast<std::size_t>(decoded[0]);
        if (len > chunk_size) {
            throw std::runtime_error("RSA: некорректный размер блока после расшифрования");
        }

        if (header.padding == RsaPadding::Zeros) {
            for (std::size_t j = 1U + len; j < decoded.size(); ++j) {
                if (decoded[j] != 0U) {
                    throw std::runtime_error("RSA: повреждён Zeros-паддинг");
                }
            }
        }

        chunks[i].assign(decoded.begin() + 1U, decoded.begin() + 1U + static_cast<std::ptrdiff_t>(len));
    });

    std::vector<Byte> output;
    output.reserve(static_cast<std::size_t>(header.original_size));
    for (const auto& chunk : chunks) {
        output.insert(output.end(), chunk.begin(), chunk.end());
    }

    if (output.size() != static_cast<std::size_t>(header.original_size)) {
        throw std::runtime_error("RSA: итоговый размер не совпадает с заголовком файла");
    }

    return output;
}

std::future<void> rsa_encrypt_file_async(
    const RsaPublicKey& public_key,
    RsaPadding padding,
    const std::string& input_path,
    const std::string& output_path,
    std::size_t threads) {
    return std::async(std::launch::async, [public_key, padding, input_path, output_path, threads]() {
        const std::vector<Byte> input = read_binary_file(input_path);
        const std::vector<Byte> out = rsa_encrypt_bytes(public_key, padding, input, threads);
        write_binary_file(output_path, out);
    });
}

std::future<void> rsa_decrypt_file_async(
    const RsaPrivateKey& private_key,
    const std::string& input_path,
    const std::string& output_path,
    std::size_t threads) {
    return std::async(std::launch::async, [private_key, input_path, output_path, threads]() {
        const std::vector<Byte> file_data = read_binary_file(input_path);
        const std::vector<Byte> output = rsa_decrypt_bytes(private_key, file_data, threads);
        write_binary_file(output_path, output);
    });
}

}  // namespace crypto
