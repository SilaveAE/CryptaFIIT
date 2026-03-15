#include "crypto/modes.hpp"

#include <algorithm>
#include <future>
#include <stdexcept>
#include <thread>

#include "crypto/padding.hpp"

namespace crypto {
namespace {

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

void xor_buffers(const Byte* a, const Byte* b, Byte* out, std::size_t size) {
    for (std::size_t i = 0; i < size; ++i) {
        out[i] = static_cast<Byte>(a[i] ^ b[i]);
    }
}

void add_block(std::vector<Byte>& value, const std::vector<Byte>& addend) {
    if (value.size() != addend.size()) {
        throw std::invalid_argument("Сложение блоков требует одинаковой длины");
    }

    int carry = 0;
    for (int i = static_cast<int>(value.size()) - 1; i >= 0; --i) {
        const int sum = static_cast<int>(value[static_cast<std::size_t>(i)]) +
                        static_cast<int>(addend[static_cast<std::size_t>(i)]) + carry;
        value[static_cast<std::size_t>(i)] = static_cast<Byte>(sum & 0xFF);
        carry = (sum >> 8) & 0xFF;
    }
}

bool is_all_zero(const std::vector<Byte>& data) {
    return std::all_of(data.begin(), data.end(), [](Byte b) { return b == 0; });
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

std::vector<Byte> process_counter_mode(
    const IBlockCipher& cipher,
    const std::vector<Byte>& input,
    const std::vector<Byte>& iv,
    const std::vector<Byte>& delta,
    std::size_t threads) {
    const std::size_t block_size = cipher.block_size();
    const std::size_t blocks = input.size() / block_size;

    std::vector<Byte> counters(input.size());
    std::vector<Byte> counter = iv;

    for (std::size_t i = 0; i < blocks; ++i) {
        const std::size_t offset = i * block_size;
        std::copy(counter.begin(), counter.end(), counters.begin() + static_cast<std::ptrdiff_t>(offset));
        add_block(counter, delta);
    }

    std::vector<Byte> output(input.size(), 0);

    parallel_for_blocks(blocks, threads, [&](std::size_t i) {
        const std::size_t offset = i * block_size;

        std::vector<Byte> key_stream(block_size, 0);
        cipher.encrypt_block(counters.data() + offset, key_stream.data());
        xor_buffers(input.data() + offset, key_stream.data(), output.data() + offset, block_size);
    });

    return output;
}

}  // namespace

bool mode_needs_iv(CipherMode mode) {
    return mode != CipherMode::Ecb;
}

bool mode_supports_parallel(CipherMode mode) {
    return mode == CipherMode::Ecb || mode == CipherMode::Ctr || mode == CipherMode::RandomDelta;
}

std::vector<Byte> encrypt_with_mode(const IBlockCipher& cipher, const std::vector<Byte>& plaintext, ModeParams params) {
    const std::size_t block_size = cipher.block_size();

    if (mode_needs_iv(params.mode)) {
        if (params.iv.empty()) {
            params.iv = generate_random_bytes(block_size);
        }
        if (params.iv.size() != block_size) {
            throw std::invalid_argument("IV должен быть равен размеру блока");
        }
    }

    if (params.mode == CipherMode::RandomDelta) {
        if (params.delta.empty()) {
            params.delta = generate_random_bytes(block_size);
            if (is_all_zero(params.delta)) {
                params.delta.back() = 1;
            }
        }
        if (params.delta.size() != block_size) {
            throw std::invalid_argument("Delta должна быть равна размеру блока");
        }
        if (is_all_zero(params.delta)) {
            throw std::invalid_argument("Delta не может состоять только из нулей");
        }
    }

    const std::vector<Byte> padded = apply_padding(plaintext, block_size, params.padding);
    if (padded.empty()) {
        return {};
    }

    if ((padded.size() % block_size) != 0U) {
        throw std::logic_error("Внутренняя ошибка: данные должны быть кратны размеру блока");
    }

    const std::size_t blocks = padded.size() / block_size;
    const std::size_t threads = mode_supports_parallel(params.mode) ? choose_threads(params.threads, blocks) : 1U;
    std::vector<Byte> output(padded.size(), 0);

    switch (params.mode) {
        case CipherMode::Ecb: {
            parallel_for_blocks(blocks, threads, [&](std::size_t i) {
                const std::size_t offset = i * block_size;
                cipher.encrypt_block(padded.data() + offset, output.data() + offset);
            });
            break;
        }

        case CipherMode::Cbc: {
            std::vector<Byte> prev = params.iv;
            std::vector<Byte> x(block_size, 0);

            for (std::size_t i = 0; i < blocks; ++i) {
                const std::size_t offset = i * block_size;
                xor_buffers(padded.data() + offset, prev.data(), x.data(), block_size);
                cipher.encrypt_block(x.data(), output.data() + offset);
                std::copy(output.begin() + static_cast<std::ptrdiff_t>(offset),
                          output.begin() + static_cast<std::ptrdiff_t>(offset + block_size),
                          prev.begin());
            }
            break;
        }

        case CipherMode::Pcbc: {
            std::vector<Byte> prev_c = params.iv;
            std::vector<Byte> prev_p(block_size, 0);
            std::vector<Byte> x(block_size, 0);

            for (std::size_t i = 0; i < blocks; ++i) {
                const std::size_t offset = i * block_size;
                for (std::size_t j = 0; j < block_size; ++j) {
                    x[j] = static_cast<Byte>(padded[offset + j] ^ prev_c[j] ^ prev_p[j]);
                }

                cipher.encrypt_block(x.data(), output.data() + offset);

                for (std::size_t j = 0; j < block_size; ++j) {
                    prev_p[j] = padded[offset + j];
                    prev_c[j] = output[offset + j];
                }
            }
            break;
        }

        case CipherMode::Cfb: {
            std::vector<Byte> prev = params.iv;
            std::vector<Byte> key_stream(block_size, 0);

            for (std::size_t i = 0; i < blocks; ++i) {
                const std::size_t offset = i * block_size;
                cipher.encrypt_block(prev.data(), key_stream.data());
                xor_buffers(padded.data() + offset, key_stream.data(), output.data() + offset, block_size);

                std::copy(output.begin() + static_cast<std::ptrdiff_t>(offset),
                          output.begin() + static_cast<std::ptrdiff_t>(offset + block_size),
                          prev.begin());
            }
            break;
        }

        case CipherMode::Ofb: {
            std::vector<Byte> state = params.iv;
            std::vector<Byte> key_stream(block_size, 0);

            for (std::size_t i = 0; i < blocks; ++i) {
                const std::size_t offset = i * block_size;
                cipher.encrypt_block(state.data(), key_stream.data());
                xor_buffers(padded.data() + offset, key_stream.data(), output.data() + offset, block_size);
                state = key_stream;
            }
            break;
        }

        case CipherMode::Ctr: {
            std::vector<Byte> delta(block_size, 0);
            delta.back() = 1;
            output = process_counter_mode(cipher, padded, params.iv, delta, threads);
            break;
        }

        case CipherMode::RandomDelta: {
            output = process_counter_mode(cipher, padded, params.iv, params.delta, threads);
            break;
        }
    }

    return output;
}

std::vector<Byte> decrypt_with_mode(const IBlockCipher& cipher, const std::vector<Byte>& ciphertext, const ModeParams& params) {
    const std::size_t block_size = cipher.block_size();

    if (ciphertext.empty()) {
        return {};
    }

    if ((ciphertext.size() % block_size) != 0U) {
        throw std::invalid_argument("Размер шифртекста не кратен размеру блока");
    }

    if (mode_needs_iv(params.mode) && params.iv.size() != block_size) {
        throw std::invalid_argument("IV должен быть равен размеру блока");
    }

    if (params.mode == CipherMode::RandomDelta) {
        if (params.delta.size() != block_size) {
            throw std::invalid_argument("Delta должна быть равна размеру блока");
        }
        if (is_all_zero(params.delta)) {
            throw std::invalid_argument("Delta не может состоять только из нулей");
        }
    }

    const std::size_t blocks = ciphertext.size() / block_size;
    const std::size_t threads = mode_supports_parallel(params.mode) ? choose_threads(params.threads, blocks) : 1U;

    std::vector<Byte> plaintext(ciphertext.size(), 0);

    switch (params.mode) {
        case CipherMode::Ecb: {
            parallel_for_blocks(blocks, threads, [&](std::size_t i) {
                const std::size_t offset = i * block_size;
                cipher.decrypt_block(ciphertext.data() + offset, plaintext.data() + offset);
            });
            break;
        }

        case CipherMode::Cbc: {
            std::vector<Byte> prev = params.iv;
            std::vector<Byte> x(block_size, 0);

            for (std::size_t i = 0; i < blocks; ++i) {
                const std::size_t offset = i * block_size;
                cipher.decrypt_block(ciphertext.data() + offset, x.data());
                xor_buffers(x.data(), prev.data(), plaintext.data() + offset, block_size);

                std::copy(ciphertext.begin() + static_cast<std::ptrdiff_t>(offset),
                          ciphertext.begin() + static_cast<std::ptrdiff_t>(offset + block_size),
                          prev.begin());
            }
            break;
        }

        case CipherMode::Pcbc: {
            std::vector<Byte> prev_c = params.iv;
            std::vector<Byte> prev_p(block_size, 0);
            std::vector<Byte> x(block_size, 0);

            for (std::size_t i = 0; i < blocks; ++i) {
                const std::size_t offset = i * block_size;
                cipher.decrypt_block(ciphertext.data() + offset, x.data());

                for (std::size_t j = 0; j < block_size; ++j) {
                    plaintext[offset + j] = static_cast<Byte>(x[j] ^ prev_c[j] ^ prev_p[j]);
                }

                for (std::size_t j = 0; j < block_size; ++j) {
                    prev_p[j] = plaintext[offset + j];
                    prev_c[j] = ciphertext[offset + j];
                }
            }
            break;
        }

        case CipherMode::Cfb: {
            std::vector<Byte> prev = params.iv;
            std::vector<Byte> key_stream(block_size, 0);

            for (std::size_t i = 0; i < blocks; ++i) {
                const std::size_t offset = i * block_size;
                cipher.encrypt_block(prev.data(), key_stream.data());
                xor_buffers(ciphertext.data() + offset, key_stream.data(), plaintext.data() + offset, block_size);

                std::copy(ciphertext.begin() + static_cast<std::ptrdiff_t>(offset),
                          ciphertext.begin() + static_cast<std::ptrdiff_t>(offset + block_size),
                          prev.begin());
            }
            break;
        }

        case CipherMode::Ofb: {
            std::vector<Byte> state = params.iv;
            std::vector<Byte> key_stream(block_size, 0);

            for (std::size_t i = 0; i < blocks; ++i) {
                const std::size_t offset = i * block_size;
                cipher.encrypt_block(state.data(), key_stream.data());
                xor_buffers(ciphertext.data() + offset, key_stream.data(), plaintext.data() + offset, block_size);
                state = key_stream;
            }
            break;
        }

        case CipherMode::Ctr: {
            std::vector<Byte> delta(block_size, 0);
            delta.back() = 1;
            plaintext = process_counter_mode(cipher, ciphertext, params.iv, delta, threads);
            break;
        }

        case CipherMode::RandomDelta: {
            plaintext = process_counter_mode(cipher, ciphertext, params.iv, params.delta, threads);
            break;
        }
    }

    return remove_padding(plaintext, block_size, params.padding);
}

}  // namespace crypto
