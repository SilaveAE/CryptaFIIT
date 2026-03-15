#include "crypto/rc4.hpp"

#include <array>
#include <fstream>
#include <stdexcept>

namespace crypto {
namespace {

std::vector<Byte> read_binary_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("Не удалось открыть входной файл: " + path);
    }

    in.seekg(0, std::ios::end);
    const auto size = in.tellg();
    if (size < 0) {
        throw std::runtime_error("Не удалось определить размер файла: " + path);
    }
    in.seekg(0, std::ios::beg);

    std::vector<Byte> data(static_cast<std::size_t>(size));
    if (!data.empty()) {
        in.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()));
        if (!in) {
            throw std::runtime_error("Ошибка чтения файла: " + path);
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
            throw std::runtime_error("Ошибка записи файла: " + path);
        }
    }
}

std::vector<Byte> rc4_crypt(const std::vector<Byte>& key, const std::vector<Byte>& input) {
    if (key.empty() || key.size() > 256U) {
        throw std::invalid_argument("RC4: длина ключа должна быть от 1 до 256 байт");
    }

    std::array<Byte, 256> s{};
    for (std::size_t i = 0; i < s.size(); ++i) {
        s[i] = static_cast<Byte>(i);
    }

    std::size_t j = 0U;
    for (std::size_t i = 0; i < s.size(); ++i) {
        j = (j + s[i] + key[i % key.size()]) & 0xFFU;
        std::swap(s[i], s[j]);
    }

    std::vector<Byte> output(input.size(), 0U);
    std::size_t i = 0U;
    j = 0U;

    for (std::size_t k = 0; k < input.size(); ++k) {
        i = (i + 1U) & 0xFFU;
        j = (j + s[i]) & 0xFFU;
        std::swap(s[i], s[j]);
        const Byte key_stream = s[(s[i] + s[j]) & 0xFFU];
        output[k] = static_cast<Byte>(input[k] ^ key_stream);
    }

    return output;
}

}  // namespace

Rc4Cipher::Rc4Cipher(const std::vector<Byte>& key) {
    set_key(key);
}

void Rc4Cipher::set_key(const std::vector<Byte>& key) {
    if (key.empty() || key.size() > 256U) {
        throw std::invalid_argument("RC4: длина ключа должна быть от 1 до 256 байт");
    }
    key_ = key;
}

std::vector<Byte> Rc4Cipher::process(const std::vector<Byte>& input) const {
    if (key_.empty()) {
        throw std::runtime_error("RC4: ключ не установлен");
    }
    return rc4_crypt(key_, input);
}

std::future<void> rc4_encrypt_file_async(
    const std::vector<Byte>& key,
    const std::string& input_path,
    const std::string& output_path) {
    return std::async(std::launch::async, [key, input_path, output_path]() {
        const std::vector<Byte> plain = read_binary_file(input_path);
        const std::vector<Byte> cipher = rc4_crypt(key, plain);
        write_binary_file(output_path, cipher);
    });
}

std::future<void> rc4_decrypt_file_async(
    const std::vector<Byte>& key,
    const std::string& input_path,
    const std::string& output_path) {
    return std::async(std::launch::async, [key, input_path, output_path]() {
        const std::vector<Byte> cipher = read_binary_file(input_path);
        const std::vector<Byte> plain = rc4_crypt(key, cipher);
        write_binary_file(output_path, plain);
    });
}

}  // namespace crypto
