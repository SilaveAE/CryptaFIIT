#include "crypto/padding.hpp"

#include <random>
#include <stdexcept>

namespace crypto {

std::vector<Byte> apply_padding(const std::vector<Byte>& input, std::size_t block_size, PaddingMode mode) {
    if (block_size == 0U) {
        throw std::invalid_argument("Размер блока не может быть нулевым");
    }

    const std::size_t remainder = input.size() % block_size;
    std::size_t pad_len = (remainder == 0U) ? 0U : (block_size - remainder);

    if ((mode == PaddingMode::Pkcs7 || mode == PaddingMode::AnsiX923 || mode == PaddingMode::Iso10126) &&
        remainder == 0U) {
        pad_len = block_size;
    }

    std::vector<Byte> out = input;
    if (pad_len == 0U) {
        return out;
    }

    switch (mode) {
        case PaddingMode::Zeros:
            out.resize(input.size() + pad_len, 0x00);
            break;

        case PaddingMode::AnsiX923:
            out.resize(input.size() + pad_len, 0x00);
            out.back() = static_cast<Byte>(pad_len);
            break;

        case PaddingMode::Pkcs7:
            out.resize(input.size() + pad_len, static_cast<Byte>(pad_len));
            break;

        case PaddingMode::Iso10126: {
            out.resize(input.size() + pad_len, 0x00);
            if (pad_len > 1U) {
                std::random_device rd;
                std::mt19937 gen(rd());
                std::uniform_int_distribution<int> dist(0, 255);
                for (std::size_t i = input.size(); i < out.size() - 1U; ++i) {
                    out[i] = static_cast<Byte>(dist(gen));
                }
            }
            out.back() = static_cast<Byte>(pad_len);
            break;
        }
    }

    return out;
}

std::vector<Byte> remove_padding(const std::vector<Byte>& input, std::size_t block_size, PaddingMode mode) {
    if (block_size == 0U) {
        throw std::invalid_argument("Размер блока не может быть нулевым");
    }

    if (input.empty()) {
        return {};
    }

    if ((input.size() % block_size) != 0U) {
        throw std::invalid_argument("Размер данных не кратен размеру блока");
    }

    std::vector<Byte> out = input;

    switch (mode) {
        case PaddingMode::Zeros: {
            while (!out.empty() && out.back() == 0x00) {
                out.pop_back();
            }
            break;
        }

        case PaddingMode::AnsiX923: {
            const std::size_t pad_len = static_cast<std::size_t>(out.back());
            if (pad_len == 0U || pad_len > block_size || pad_len > out.size()) {
                throw std::invalid_argument("Некорректная ANSI X9.23 набивка");
            }
            for (std::size_t i = out.size() - pad_len; i + 1U < out.size(); ++i) {
                if (out[i] != 0x00) {
                    throw std::invalid_argument("Некорректная ANSI X9.23 набивка");
                }
            }
            out.resize(out.size() - pad_len);
            break;
        }

        case PaddingMode::Pkcs7: {
            const std::size_t pad_len = static_cast<std::size_t>(out.back());
            if (pad_len == 0U || pad_len > block_size || pad_len > out.size()) {
                throw std::invalid_argument("Некорректная PKCS7 набивка");
            }
            for (std::size_t i = out.size() - pad_len; i < out.size(); ++i) {
                if (out[i] != static_cast<Byte>(pad_len)) {
                    throw std::invalid_argument("Некорректная PKCS7 набивка");
                }
            }
            out.resize(out.size() - pad_len);
            break;
        }

        case PaddingMode::Iso10126: {
            const std::size_t pad_len = static_cast<std::size_t>(out.back());
            if (pad_len == 0U || pad_len > block_size || pad_len > out.size()) {
                throw std::invalid_argument("Некорректная ISO 10126 набивка");
            }
            out.resize(out.size() - pad_len);
            break;
        }
    }

    return out;
}

}  // namespace crypto
