#include "crypto/file_processor.hpp"

#include <cstdint>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <vector>

#include "crypto/deal.hpp"
#include "crypto/des.hpp"
#include "crypto/rc6.hpp"
#include "crypto/triple_des.hpp"

namespace crypto {
namespace {

constexpr Byte kMagic[8] = {'K', 'K', 'R', 'Y', 'P', 'T', 'A', '1'};

struct ParsedHeader {
    AlgorithmType algorithm;
    CipherMode mode;
    PaddingMode padding;
    std::size_t block_size;
    std::vector<Byte> iv;
    std::vector<Byte> delta;
    std::uint64_t original_size;
    std::size_t payload_offset;
};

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

std::unique_ptr<IBlockCipher> create_cipher(
    AlgorithmType algorithm,
    const std::vector<Byte>& key) {
    validate_key_length(algorithm, key.size());

    switch (algorithm) {
        case AlgorithmType::Des:
            return std::make_unique<DesCipher>(key);
        case AlgorithmType::TripleDes:
            return std::make_unique<TripleDesCipher>(key);
        case AlgorithmType::Deal:
            return std::make_unique<DealCipher>(key);
        case AlgorithmType::Rc6:
            return std::make_unique<Rc6Cipher>(key);
        case AlgorithmType::Rsa:
        case AlgorithmType::Rc4:
            break;
    }

    throw std::invalid_argument("Неверный алгоритм");
}

void append_u64_le(std::vector<Byte>& data, std::uint64_t value) {
    for (int i = 0; i < 8; ++i) {
        data.push_back(static_cast<Byte>((value >> (8 * i)) & 0xFFU));
    }
}

std::uint64_t read_u64_le(const std::vector<Byte>& data, std::size_t offset) {
    if (offset + 8U > data.size()) {
        throw std::runtime_error("Повреждённый заголовок: не хватает данных для uint64");
    }

    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
        value |= (static_cast<std::uint64_t>(data[offset + static_cast<std::size_t>(i)]) << (8 * i));
    }
    return value;
}

std::vector<Byte> build_header(
    AlgorithmType algorithm,
    const ModeParams& mode_params,
    std::size_t block_size,
    std::uint64_t original_size) {
    std::vector<Byte> out;
    out.reserve(8U + 6U + 8U + mode_params.iv.size() + mode_params.delta.size());

    out.insert(out.end(), std::begin(kMagic), std::end(kMagic));
    out.push_back(static_cast<Byte>(algorithm));
    out.push_back(static_cast<Byte>(mode_params.mode));
    out.push_back(static_cast<Byte>(mode_params.padding));
    out.push_back(static_cast<Byte>(block_size));
    out.push_back(static_cast<Byte>(mode_params.iv.size()));
    out.push_back(static_cast<Byte>(mode_params.delta.size()));
    append_u64_le(out, original_size);

    out.insert(out.end(), mode_params.iv.begin(), mode_params.iv.end());
    out.insert(out.end(), mode_params.delta.begin(), mode_params.delta.end());

    return out;
}

ParsedHeader parse_header(const std::vector<Byte>& data) {
    if (data.size() < 22U) {
        throw std::runtime_error("Файл слишком мал для корректного заголовка");
    }

    for (std::size_t i = 0; i < 8U; ++i) {
        if (data[i] != kMagic[i]) {
            throw std::runtime_error("Неверная сигнатура файла: это не формат KursachKrypta");
        }
    }

    ParsedHeader header{};
    header.algorithm = static_cast<AlgorithmType>(data[8]);
    if (data[8] == 5U) {
        throw std::runtime_error("Алгоритм с идентификатором 5 больше не поддерживается");
    }
    header.mode = static_cast<CipherMode>(data[9]);
    header.padding = static_cast<PaddingMode>(data[10]);
    header.block_size = static_cast<std::size_t>(data[11]);

    const std::size_t iv_size = static_cast<std::size_t>(data[12]);
    const std::size_t delta_size = static_cast<std::size_t>(data[13]);
    header.original_size = read_u64_le(data, 14);

    std::size_t offset = 22U;
    if (offset + iv_size + delta_size > data.size()) {
        throw std::runtime_error("Повреждённый файл: неверные размеры IV/Delta");
    }

    header.iv.assign(data.begin() + static_cast<std::ptrdiff_t>(offset),
                     data.begin() + static_cast<std::ptrdiff_t>(offset + iv_size));
    offset += iv_size;

    header.delta.assign(data.begin() + static_cast<std::ptrdiff_t>(offset),
                        data.begin() + static_cast<std::ptrdiff_t>(offset + delta_size));
    offset += delta_size;

    header.payload_offset = offset;
    return header;
}

}  // namespace

std::future<void> encrypt_file_async(const EncryptTask& task) {
    return std::async(std::launch::async, [task]() {
        validate_key_length(task.algorithm, task.key.size());

        std::unique_ptr<IBlockCipher> cipher = create_cipher(
            task.algorithm,
            task.key);

        ModeParams params = task.mode_params;
        if (mode_needs_iv(params.mode) && params.iv.empty()) {
            params.iv = generate_random_bytes(cipher->block_size());
        }
        if (params.mode == CipherMode::RandomDelta && params.delta.empty()) {
            params.delta = generate_random_bytes(cipher->block_size());
            bool all_zero = true;
            for (Byte b : params.delta) {
                if (b != 0) {
                    all_zero = false;
                    break;
                }
            }
            if (all_zero && !params.delta.empty()) {
                params.delta.back() = 1;
            }
        }

        std::vector<Byte> plaintext = read_binary_file(task.input_path);
        std::vector<Byte> ciphertext = encrypt_with_mode(*cipher, plaintext, params);

        const std::vector<Byte> header = build_header(
            task.algorithm,
            params,
            cipher->block_size(),
            plaintext.size());

        std::vector<Byte> output;
        output.reserve(header.size() + ciphertext.size());
        output.insert(output.end(), header.begin(), header.end());
        output.insert(output.end(), ciphertext.begin(), ciphertext.end());

        write_binary_file(task.output_path, output);
    });
}

std::future<void> decrypt_file_async(const DecryptTask& task) {
    return std::async(std::launch::async, [task]() {
        const std::vector<Byte> file_data = read_binary_file(task.input_path);
        const ParsedHeader header = parse_header(file_data);

        validate_key_length(header.algorithm, task.key.size());
        std::unique_ptr<IBlockCipher> cipher = create_cipher(
            header.algorithm,
            task.key);

        if (header.block_size != cipher->block_size()) {
            throw std::runtime_error("Размер блока в файле не совпадает с выбранным алгоритмом");
        }

        std::vector<Byte> ciphertext(
            file_data.begin() + static_cast<std::ptrdiff_t>(header.payload_offset),
            file_data.end());

        ModeParams params{};
        params.mode = header.mode;
        params.padding = header.padding;
        params.iv = header.iv;
        params.delta = header.delta;
        params.threads = task.threads;

        std::vector<Byte> plaintext = decrypt_with_mode(*cipher, ciphertext, params);

        if (plaintext.size() < header.original_size) {
            throw std::runtime_error("После расшифровки получено меньше данных, чем ожидается");
        }

        plaintext.resize(static_cast<std::size_t>(header.original_size));
        write_binary_file(task.output_path, plaintext);
    });
}

}  // namespace crypto
