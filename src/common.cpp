#include "crypto/common.hpp"

#include <algorithm>
#include <cctype>
#include <random>
#include <sstream>

namespace crypto {
namespace {

std::string to_lower(std::string_view value) {
    std::string out;
    out.reserve(value.size());
    for (char ch : value) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    }
    return out;
}

int hex_value(char ch) {
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return 10 + (ch - 'a');
    }
    if (ch >= 'A' && ch <= 'F') {
        return 10 + (ch - 'A');
    }
    return -1;
}

}  // namespace

std::vector<Byte> hex_to_bytes(std::string_view hex) {
    std::string raw(hex);
    if (raw.size() >= 2U && raw[0] == '0' && (raw[1] == 'x' || raw[1] == 'X')) {
        raw = raw.substr(2);
    }

    std::string filtered;
    filtered.reserve(raw.size());

    for (char ch : raw) {
        if (std::isxdigit(static_cast<unsigned char>(ch))) {
            filtered.push_back(ch);
            continue;
        }

        if (std::isspace(static_cast<unsigned char>(ch)) || ch == '-' || ch == ':' || ch == '_') {
            continue;
        }

        throw std::invalid_argument(
            std::string("Некорректная HEX-строка: недопустимый символ '") + ch + "'");
    }

    if (filtered.empty()) {
        throw std::invalid_argument("Некорректная HEX-строка: пустое значение");
    }

    if ((filtered.size() % 2U) != 0U) {
        filtered.insert(filtered.begin(), '0');
    }

    std::vector<Byte> out;
    out.reserve(filtered.size() / 2U);

    for (std::size_t i = 0; i < filtered.size(); i += 2U) {
        const int high = hex_value(filtered[i]);
        const int low = hex_value(filtered[i + 1]);
        if (high < 0 || low < 0) {
            throw std::invalid_argument("Некорректная HEX-строка");
        }
        out.push_back(static_cast<Byte>((high << 4) | low));
    }

    return out;
}

std::string bytes_to_hex(const std::vector<Byte>& data) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(data.size() * 2U);
    for (Byte b : data) {
        out.push_back(kHex[(b >> 4) & 0x0F]);
        out.push_back(kHex[b & 0x0F]);
    }
    return out;
}

std::vector<Byte> generate_random_bytes(std::size_t size) {
    std::vector<Byte> out(size);
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<int> dist(0, 255);

    for (Byte& b : out) {
        b = static_cast<Byte>(dist(gen));
    }
    return out;
}

AlgorithmType parse_algorithm(std::string_view name) {
    const std::string lower = to_lower(name);
    if (lower == "des") {
        return AlgorithmType::Des;
    }
    if (lower == "3des" || lower == "tripledes" || lower == "triple_des" || lower == "triple-des") {
        return AlgorithmType::TripleDes;
    }
    if (lower == "deal") {
        return AlgorithmType::Deal;
    }
    if (lower == "rsa") {
        return AlgorithmType::Rsa;
    }
    if (lower == "rc4" || lower == "arcfour") {
        return AlgorithmType::Rc4;
    }
    if (lower == "rc6") {
        return AlgorithmType::Rc6;
    }
    throw std::invalid_argument("Неизвестный алгоритм: " + std::string(name));
}

CipherMode parse_mode(std::string_view name) {
    const std::string lower = to_lower(name);
    if (lower == "ecb") {
        return CipherMode::Ecb;
    }
    if (lower == "cbc") {
        return CipherMode::Cbc;
    }
    if (lower == "pcbc") {
        return CipherMode::Pcbc;
    }
    if (lower == "cfb") {
        return CipherMode::Cfb;
    }
    if (lower == "ofb") {
        return CipherMode::Ofb;
    }
    if (lower == "ctr") {
        return CipherMode::Ctr;
    }
    if (lower == "randomdelta" || lower == "random-delta" || lower == "random_delta") {
        return CipherMode::RandomDelta;
    }
    throw std::invalid_argument("Неизвестный режим шифрования: " + std::string(name));
}

PaddingMode parse_padding(std::string_view name) {
    const std::string lower = to_lower(name);
    if (lower == "zeros" || lower == "zero") {
        return PaddingMode::Zeros;
    }
    if (lower == "ansi" || lower == "ansix923" || lower == "ansi-x9.23" || lower == "x923") {
        return PaddingMode::AnsiX923;
    }
    if (lower == "pkcs7" || lower == "pkcs") {
        return PaddingMode::Pkcs7;
    }
    if (lower == "iso10126" || lower == "iso") {
        return PaddingMode::Iso10126;
    }
    throw std::invalid_argument("Неизвестный режим набивки: " + std::string(name));
}

std::string to_string(AlgorithmType algorithm) {
    switch (algorithm) {
        case AlgorithmType::Des:
            return "DES";
        case AlgorithmType::TripleDes:
            return "TripleDES";
        case AlgorithmType::Deal:
            return "DEAL";
        case AlgorithmType::Rsa:
            return "RSA";
        case AlgorithmType::Rc4:
            return "RC4";
        case AlgorithmType::Rc6:
            return "RC6";
    }
    throw std::invalid_argument("Неверный тип алгоритма");
}

std::string to_string(CipherMode mode) {
    switch (mode) {
        case CipherMode::Ecb:
            return "ECB";
        case CipherMode::Cbc:
            return "CBC";
        case CipherMode::Pcbc:
            return "PCBC";
        case CipherMode::Cfb:
            return "CFB";
        case CipherMode::Ofb:
            return "OFB";
        case CipherMode::Ctr:
            return "CTR";
        case CipherMode::RandomDelta:
            return "Random Delta";
    }
    throw std::invalid_argument("Неверный режим");
}

std::string to_string(PaddingMode padding) {
    switch (padding) {
        case PaddingMode::Zeros:
            return "Zeros";
        case PaddingMode::AnsiX923:
            return "ANSI X9.23";
        case PaddingMode::Pkcs7:
            return "PKCS7";
        case PaddingMode::Iso10126:
            return "ISO 10126";
    }
    throw std::invalid_argument("Неверный режим набивки");
}

void validate_key_length(AlgorithmType algorithm, std::size_t length) {
    switch (algorithm) {
        case AlgorithmType::Des:
            if (length != 8U) {
                throw std::invalid_argument("DES: длина ключа должна быть 8 байт (16 hex-символов)");
            }
            return;
        case AlgorithmType::TripleDes:
            if (length != 16U && length != 24U) {
                throw std::invalid_argument(
                    "TripleDES: длина ключа должна быть 16 или 24 байта (32 или 48 hex-символов)");
            }
            return;
        case AlgorithmType::Deal:
            if (length != 16U && length != 24U && length != 32U) {
                throw std::invalid_argument(
                    "DEAL: длина ключа должна быть 16, 24 или 32 байта (32/48/64 hex-символа)");
            }
            return;
        case AlgorithmType::Rsa:
            throw std::invalid_argument("Для RSA используйте файлы ключей (--pub/--priv), а не --key");
        case AlgorithmType::Rc4:
            if (length < 1U || length > 256U) {
                throw std::invalid_argument(
                    "RC4: длина ключа должна быть от 1 до 256 байт (2..512 hex-символов)");
            }
            return;
        case AlgorithmType::Rc6:
            if (length != 16U && length != 24U && length != 32U) {
                throw std::invalid_argument(
                    "RC6: длина ключа должна быть 16, 24 или 32 байта (32/48/64 hex-символа)");
            }
            return;
    }
    throw std::invalid_argument("Неверный тип алгоритма");
}

}  // namespace crypto
