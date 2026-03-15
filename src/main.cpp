#include <array>
#include <cctype>
#include <exception>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "crypto/common.hpp"
#include "crypto/deal.hpp"
#include "crypto/des.hpp"
#include "crypto/diffie_hellman.hpp"
#include "crypto/file_processor.hpp"
#include "crypto/rc4.hpp"
#include "crypto/rc6.hpp"
#include "crypto/rsa.hpp"
#include "crypto/triple_des.hpp"

namespace {

using crypto::Byte;

bool run_selftest();
std::size_t resolve_demo_key_size(
    crypto::AlgorithmType algorithm,
    const std::unordered_map<std::string, std::string>& options);
std::string prompt_line(const std::string& prompt);

bool is_valid_utf8(const std::vector<Byte>& data) {
    std::size_t i = 0U;
    while (i < data.size()) {
        const Byte b0 = data[i];
        std::size_t need = 0U;

        if ((b0 & 0x80U) == 0U) {
            ++i;
            continue;
        }
        if ((b0 & 0xE0U) == 0xC0U) {
            need = 1U;
            if (b0 < 0xC2U) {
                return false;
            }
        } else if ((b0 & 0xF0U) == 0xE0U) {
            need = 2U;
        } else if ((b0 & 0xF8U) == 0xF0U) {
            need = 3U;
            if (b0 > 0xF4U) {
                return false;
            }
        } else {
            return false;
        }

        if (i + need >= data.size()) {
            return false;
        }

        for (std::size_t j = 1U; j <= need; ++j) {
            if ((data[i + j] & 0xC0U) != 0x80U) {
                return false;
            }
        }

        if (need == 2U) {
            if (b0 == 0xE0U && data[i + 1U] < 0xA0U) {
                return false;
            }
            if (b0 == 0xEDU && data[i + 1U] >= 0xA0U) {
                return false;
            }
        }

        if (need == 3U) {
            if (b0 == 0xF0U && data[i + 1U] < 0x90U) {
                return false;
            }
            if (b0 == 0xF4U && data[i + 1U] >= 0x90U) {
                return false;
            }
        }

        i += need + 1U;
    }

    return true;
}

void print_console_plaintext(const std::vector<Byte>& restored) {
    std::cout << "Расшифровка (HEX): " << crypto::bytes_to_hex(restored) << "\n";
    std::cout << "Расшифровка (для русского языка): " << std::string(restored.begin(), restored.end()) << "\n";

    if (is_valid_utf8(restored)) {
        std::cout << "Расшифровка (UTF-8): " << std::string(restored.begin(), restored.end()) << "\n";
        return;
    }

    std::cout << "Расшифровка (UTF-8): <некорректная UTF-8 последовательность>\n";
    std::cout << "Подсказка: текст может быть в кодировке консоли (например CP866/CP1251), а не в UTF-8.\n";
}

std::vector<Byte> prompt_optional_hex_bytes(const std::string& prompt) {
    while (true) {
        try {
            const std::string raw = prompt_line(prompt);
            if (raw.empty()) {
                return {};
            }
            return crypto::hex_to_bytes(raw);
        } catch (const std::exception& ex) {
            std::cout << "Ошибка HEX-ввода: " << ex.what() << "\n";
        }
    }
}

std::vector<Byte> prompt_required_hex_bytes(const std::string& prompt) {
    while (true) {
        try {
            const std::string raw = prompt_line(prompt);
            if (raw.empty()) {
                std::cout << "Поле не должно быть пустым.\n";
                continue;
            }
            return crypto::hex_to_bytes(raw);
        } catch (const std::exception& ex) {
            std::cout << "Ошибка HEX-ввода: " << ex.what() << "\n";
        }
    }
}

void prompt_mode_vectors(crypto::ModeParams& mode_params) {
    if (crypto::mode_needs_iv(mode_params.mode)) {
        mode_params.iv = prompt_optional_hex_bytes("IV в HEX (Enter = авто): ");
    }

    if (mode_params.mode == crypto::CipherMode::RandomDelta) {
        mode_params.delta = prompt_optional_hex_bytes("Delta в HEX (Enter = авто): ");
    }
}

crypto::ModeParams finalize_console_mode_params(
    const crypto::ModeParams& mode_params,
    std::size_t block_size,
    bool allow_auto_fill,
    bool print_vectors) {
    crypto::ModeParams effective = mode_params;

    if (crypto::mode_needs_iv(effective.mode)) {
        if (effective.iv.empty()) {
            if (!allow_auto_fill) {
                throw std::invalid_argument("Для расшифрования требуется IV (введите его в HEX)");
            }
            effective.iv = crypto::generate_random_bytes(block_size);
        }

        if (effective.iv.size() != block_size) {
            throw std::invalid_argument("IV должен быть равен размеру блока");
        }

        if (print_vectors) {
            std::cout << "IV (HEX): " << crypto::bytes_to_hex(effective.iv) << "\n";
        }
    }

    if (effective.mode == crypto::CipherMode::RandomDelta) {
        if (effective.delta.empty()) {
            if (!allow_auto_fill) {
                throw std::invalid_argument("Для расшифрования в режиме Random Delta требуется Delta (HEX)");
            }

            effective.delta = crypto::generate_random_bytes(block_size);
            bool all_zero = true;
            for (Byte b : effective.delta) {
                if (b != 0U) {
                    all_zero = false;
                    break;
                }
            }
            if (all_zero) {
                effective.delta.back() = 1U;
            }
        }

        if (effective.delta.size() != block_size) {
            throw std::invalid_argument("Delta должна быть равна размеру блока");
        }

        if (print_vectors) {
            std::cout << "Delta (HEX): " << crypto::bytes_to_hex(effective.delta) << "\n";
        }
    }

    return effective;
}

std::unique_ptr<crypto::IBlockCipher> create_block_cipher(
    crypto::AlgorithmType algorithm,
    const std::vector<Byte>& key) {
    switch (algorithm) {
        case crypto::AlgorithmType::Des:
            return std::make_unique<crypto::DesCipher>(key);
        case crypto::AlgorithmType::TripleDes:
            return std::make_unique<crypto::TripleDesCipher>(key);
        case crypto::AlgorithmType::Deal:
            return std::make_unique<crypto::DealCipher>(key);
        case crypto::AlgorithmType::Rc6:
            return std::make_unique<crypto::Rc6Cipher>(key);
        case crypto::AlgorithmType::Rsa:
        case crypto::AlgorithmType::Rc4:
            break;
    }

    throw std::invalid_argument("Для демонстрации текста выберите блочный симметричный алгоритм");
}

void run_console_block_encrypt(
    crypto::AlgorithmType algorithm,
    const std::vector<Byte>& key,
    const crypto::ModeParams& mode_params,
    const std::string& plain_text) {
    const std::vector<Byte> plain_bytes(plain_text.begin(), plain_text.end());
    const std::unique_ptr<crypto::IBlockCipher> cipher = create_block_cipher(algorithm, key);
    const std::size_t block_size = cipher->block_size();
    const crypto::ModeParams effective_mode_params =
        finalize_console_mode_params(mode_params, block_size, true, true);
    const std::vector<Byte> ciphertext = crypto::encrypt_with_mode(*cipher, plain_bytes, effective_mode_params);

    std::cout << "Шифртекст (HEX): " << crypto::bytes_to_hex(ciphertext) << "\n";
}

void run_console_block_decrypt(
    crypto::AlgorithmType algorithm,
    const std::vector<Byte>& key,
    const crypto::ModeParams& mode_params,
    const std::vector<Byte>& ciphertext) {
    const std::unique_ptr<crypto::IBlockCipher> cipher = create_block_cipher(algorithm, key);
    const std::size_t block_size = cipher->block_size();
    const crypto::ModeParams effective_mode_params =
        finalize_console_mode_params(mode_params, block_size, false, false);

    const std::vector<Byte> restored = crypto::decrypt_with_mode(*cipher, ciphertext, effective_mode_params);
    print_console_plaintext(restored);
}

void run_console_rc4_encrypt(const std::vector<Byte>& key, const std::string& plain_text) {
    crypto::Rc4Cipher rc4(key);
    const std::vector<Byte> plain_bytes(plain_text.begin(), plain_text.end());
    const std::vector<Byte> ciphertext = rc4.process(plain_bytes);
    std::cout << "Шифртекст (HEX): " << crypto::bytes_to_hex(ciphertext) << "\n";
}

void run_console_rc4_decrypt(const std::vector<Byte>& key, const std::vector<Byte>& ciphertext) {
    crypto::Rc4Cipher rc4(key);
    const std::vector<Byte> restored = rc4.process(ciphertext);
    print_console_plaintext(restored);
}

void run_console_rsa_encrypt(
    const crypto::RsaPublicKey& public_key,
    crypto::RsaPadding padding,
    std::size_t threads,
    const std::string& plain_text) {
    const std::vector<Byte> plain_bytes(plain_text.begin(), plain_text.end());
    const std::vector<Byte> ciphertext = crypto::rsa_encrypt_bytes(public_key, padding, plain_bytes, threads);
    std::cout << "RSA-шифртекст (HEX): " << crypto::bytes_to_hex(ciphertext) << "\n";
}

void run_console_rsa_decrypt(
    const crypto::RsaPrivateKey& private_key,
    std::size_t threads,
    const std::vector<Byte>& ciphertext) {
    const std::vector<Byte> restored = crypto::rsa_decrypt_bytes(private_key, ciphertext, threads);
    print_console_plaintext(restored);
}

void print_usage() {
    std::cout
    << "KursachKrypta (DES, TripleDES, DEAL, RC6, RC4, RSA)\n"
        << "\n"
        << "Команды:\n"
    << "  1) Симметричное шифрование (DES/3DES/DEAL/RC6):\n"
    << "  kursach_krypta encrypt --alg <des|3des|deal|rc6> --mode <ecb|cbc|pcbc|cfb|ofb|ctr|randomdelta> \\\n"
    << "      --padding <zeros|ansix923|pkcs7|iso10126> --key <HEX> --in <файл> --out <файл> [--iv <HEX>] [--delta <HEX>] [--threads N]\n"
    << "\n"
    << "  2) RC4 шифрование/дешифрование:\n"
    << "  kursach_krypta encrypt --alg rc4 --key <HEX> --in <файл> --out <файл>\n"
    << "  kursach_krypta decrypt --alg rc4 --key <HEX> --in <файл> --out <файл>\n"
    << "\n"
    << "  3) RSA шифрование:\n"
    << "  kursach_krypta encrypt --alg rsa --padding <zeros|random> --pub <public.rsa> --in <файл> --out <файл> [--threads N]\n"
        << "\n"
    << "  4) Симметричное дешифрование:\n"
    << "  kursach_krypta decrypt --key <HEX> --in <файл> --out <файл> [--threads N]\n"
    << "\n"
    << "  5) RSA дешифрование:\n"
    << "  kursach_krypta decrypt --alg rsa --priv <private.rsa> --in <файл> --out <файл> [--threads N]\n"
    << "\n"
    << "  6) Генерация RSA-ключей:\n"
    << "  kursach_krypta rsa-keygen --bits <24..62> --pub <public.rsa> --priv <private.rsa>\n"
    << "\n"
    << "  7) Атака Винера:\n"
    << "  kursach_krypta rsa-wiener --pub <public.rsa>\n"
    << "\n"
    << "  8) Демонстрация Диффи-Хеллмана + симметричное шифрование:\n"
    << "  kursach_krypta dh-demo --alg <des|3des|deal|rc6> --mode <...> --padding <...> \\\n"
    << "      --in <файл> --out-enc <файл> --out-dec <файл> [--bits <16..62>] [--keybits <...>] [--threads N]\n"
    << "\n"
    << "  9) Интерактивное меню:\n"
    << "  kursach_krypta menu\n"
        << "\n"
        << "  kursach_krypta selftest\n"
        << "\n"
        << "Примечания:\n"
        << "  - При encrypt параметры алгоритма/режима/набивки записываются в заголовок выходного файла.\n"
    << "  - При decrypt симметричных алгоритмов параметры читаются из заголовка автоматически.\n"
    << "  - Для RSA ключи хранятся в файлах, параметр --key не используется.\n"
    << "  - При запуске без аргументов открывается интерактивное меню.\n";
}

std::string trim_copy(std::string value) {
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front())) != 0) {
        value.erase(value.begin());
    }
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back())) != 0) {
        value.pop_back();
    }
    return value;
}

std::string prompt_line(const std::string& prompt) {
    std::cout << prompt;
    std::string value;
    if (!std::getline(std::cin, value)) {
        throw std::runtime_error("Ввод завершен");
    }
    return trim_copy(value);
}

std::string prompt_required_line(const std::string& prompt) {
    while (true) {
        const std::string value = prompt_line(prompt);
        if (!value.empty()) {
            return value;
        }
        std::cout << "Поле не должно быть пустым.\n";
    }
}

std::size_t prompt_choice(const std::string& title, std::size_t min_value, std::size_t max_value) {
    while (true) {
        const std::string raw = prompt_required_line(title);
        try {
            const std::size_t choice = static_cast<std::size_t>(std::stoul(raw));
            if (choice >= min_value && choice <= max_value) {
                return choice;
            }
        } catch (...) {
        }
        std::cout << "Некорректный выбор. Повторите ввод.\n";
    }
}

std::size_t prompt_optional_size_t(const std::string& title, std::size_t default_value) {
    while (true) {
        const std::string raw = prompt_line(title);
        if (raw.empty()) {
            return default_value;
        }
        try {
            return static_cast<std::size_t>(std::stoul(raw));
        } catch (...) {
            std::cout << "Некорректное число. Повторите ввод.\n";
        }
    }
}

crypto::AlgorithmType prompt_block_algorithm() {
    std::cout << "Выберите блочный алгоритм:\n";
    std::cout << "  1) DES\n";
    std::cout << "  2) TripleDES\n";
    std::cout << "  3) DEAL\n";
    std::cout << "  4) RC6\n";

    const std::size_t choice = prompt_choice("Ваш выбор: ", 1U, 4U);
    switch (choice) {
        case 1U:
            return crypto::AlgorithmType::Des;
        case 2U:
            return crypto::AlgorithmType::TripleDes;
        case 3U:
            return crypto::AlgorithmType::Deal;
        case 4U:
            return crypto::AlgorithmType::Rc6;
    }
    throw std::logic_error("Недостижимый код выбора алгоритма");
}

crypto::CipherMode prompt_mode() {
    std::cout << "Выберите режим шифрования:\n";
    std::cout << "  1) ECB\n";
    std::cout << "  2) CBC\n";
    std::cout << "  3) PCBC\n";
    std::cout << "  4) CFB\n";
    std::cout << "  5) OFB\n";
    std::cout << "  6) CTR\n";
    std::cout << "  7) Random Delta\n";

    const std::size_t choice = prompt_choice("Ваш выбор: ", 1U, 7U);
    return static_cast<crypto::CipherMode>(choice);
}

crypto::PaddingMode prompt_padding() {
    std::cout << "Выберите режим набивки:\n";
    std::cout << "  1) Zeros\n";
    std::cout << "  2) ANSI X9.23\n";
    std::cout << "  3) PKCS7\n";
    std::cout << "  4) ISO 10126\n";

    const std::size_t choice = prompt_choice("Ваш выбор: ", 1U, 4U);
    return static_cast<crypto::PaddingMode>(choice);
}

std::vector<Byte> prompt_hex_key(crypto::AlgorithmType algorithm) {
    while (true) {
        try {
            const std::string raw_key = prompt_required_line("Введите ключ (HEX, символы 0-9 A-F): ");
            const std::vector<Byte> key = crypto::hex_to_bytes(raw_key);
            crypto::validate_key_length(algorithm, key.size());
            return key;
        } catch (const std::exception& ex) {
            std::cout << "Ошибка ключа: " << ex.what() << "\n";
        }
    }
}

int run_interactive_menu() {
    while (true) {
        std::cout << "\n================== KursachKrypta Menu ==================\n";
        std::cout << "  1) Симметричное шифрование (файл/текст)\n";
        std::cout << "  2) Симметричное расшифрование (файл/текст)\n";
        std::cout << "  3) RC4 шифрование (файл/текст)\n";
        std::cout << "  4) RC4 расшифрование (файл/текст)\n";
        std::cout << "  5) Генерация RSA-ключей\n";
        std::cout << "  6) RSA шифрование (файл/текст)\n";
        std::cout << "  7) RSA расшифрование (файл/текст)\n";
        std::cout << "  8) Демо Diffie-Hellman + шифрование\n";
        std::cout << "  9) Selftest\n";
        std::cout << " 10) Показать справку команд\n";
        std::cout << "  0) Выход\n";

        const std::size_t action = prompt_choice("Выберите пункт: ", 0U, 10U);
        if (action == 0U) {
            return 0;
        }

        try {
            if (action == 1U) {
                const crypto::AlgorithmType algorithm = prompt_block_algorithm();
                const crypto::CipherMode mode = prompt_mode();
                const crypto::PaddingMode padding = prompt_padding();
                const std::vector<Byte> key = prompt_hex_key(algorithm);

                crypto::ModeParams mode_params{};
                mode_params.mode = mode;
                mode_params.padding = padding;
                mode_params.threads = prompt_optional_size_t("Потоки (Enter = авто): ", 0U);

                prompt_mode_vectors(mode_params);

                std::cout << "Источник входных данных:\n";
                std::cout << "  1) Файл\n";
                std::cout << "  2) Текст из консоли\n";
                const std::size_t source_choice = prompt_choice("Ваш выбор: ", 1U, 2U);

                if (source_choice == 2U) {
                    const std::string plain_text = prompt_required_line("Текст для шифрования: ");
                    run_console_block_encrypt(algorithm, key, mode_params, plain_text);
                    continue;
                }

                crypto::EncryptTask task{};
                task.algorithm = algorithm;
                task.mode_params = mode_params;
                task.key = key;
                task.input_path = prompt_required_line("Входной файл: ");
                task.output_path = prompt_required_line("Выходной файл: ");

                crypto::encrypt_file_async(task).get();
                std::cout << "Готово. Файл зашифрован: " << task.output_path << "\n";
                continue;
            }

            if (action == 2U) {
                std::cout << "Источник шифртекста:\n";
                std::cout << "  1) Файл\n";
                std::cout << "  2) HEX из консоли\n";
                const std::size_t source_choice = prompt_choice("Ваш выбор: ", 1U, 2U);

                if (source_choice == 1U) {
                    const std::string key_raw = prompt_required_line("Ключ в HEX: ");
                    const std::vector<Byte> key = crypto::hex_to_bytes(key_raw);

                    crypto::DecryptTask task{};
                    task.key = key;
                    task.input_path = prompt_required_line("Входной файл: ");
                    task.output_path = prompt_required_line("Выходной файл: ");
                    task.threads = prompt_optional_size_t("Потоки (Enter = авто): ", 0U);

                    crypto::decrypt_file_async(task).get();
                    std::cout << "Готово. Файл расшифрован: " << task.output_path << "\n";
                    continue;
                }

                const crypto::AlgorithmType algorithm = prompt_block_algorithm();
                const crypto::CipherMode mode = prompt_mode();
                const crypto::PaddingMode padding = prompt_padding();
                const std::vector<Byte> key = prompt_hex_key(algorithm);

                crypto::ModeParams mode_params{};
                mode_params.mode = mode;
                mode_params.padding = padding;
                prompt_mode_vectors(mode_params);

                const std::vector<Byte> ciphertext = prompt_required_hex_bytes("Шифртекст в HEX: ");
                run_console_block_decrypt(algorithm, key, mode_params, ciphertext);
                continue;
            }

            if (action == 3U || action == 4U) {
                const std::vector<Byte> key = prompt_hex_key(crypto::AlgorithmType::Rc4);
                std::cout << "Ключ RC4 (HEX): " << crypto::bytes_to_hex(key) << " (" << key.size()
                          << " байт)\n";
                std::cout << "Источник данных:\n";
                std::cout << "  1) Файл\n";
                std::cout << "  2) Консоль\n";
                const std::size_t source_choice = prompt_choice("Ваш выбор: ", 1U, 2U);

                if (source_choice == 1U) {
                    const std::string input_path = prompt_required_line("Входной файл: ");
                    const std::string output_path = prompt_required_line("Выходной файл: ");

                    if (action == 3U) {
                        crypto::rc4_encrypt_file_async(key, input_path, output_path).get();
                        std::cout << "Готово. RC4-шифрование завершено: " << output_path << "\n";
                    } else {
                        crypto::rc4_decrypt_file_async(key, input_path, output_path).get();
                        std::cout << "Готово. RC4-расшифровка завершена: " << output_path << "\n";
                    }
                    continue;
                }

                if (action == 3U) {
                    const std::string plain_text = prompt_required_line("Текст для шифрования: ");
                    run_console_rc4_encrypt(key, plain_text);
                } else {
                    const std::vector<Byte> ciphertext = prompt_required_hex_bytes("Шифртекст в HEX: ");
                    run_console_rc4_decrypt(key, ciphertext);
                }
                continue;
            }

            if (action == 5U) {
                const std::size_t bits = prompt_optional_size_t("Размер RSA-ключа в битах (Enter=40): ", 40U);
                const std::string pub_path = prompt_required_line("Путь к public ключу: ");
                const std::string priv_path = prompt_required_line("Путь к private ключу: ");

                const crypto::RsaKeyPair pair = crypto::generate_rsa_key_pair(bits);
                crypto::save_rsa_public_key(pub_path, pair.public_key);
                crypto::save_rsa_private_key(priv_path, pair);
                std::cout << "Готово. RSA-ключи сгенерированы. n=" << pair.public_key.n << " e=" << pair.public_key.e
                          << "\n";
                continue;
            }

            if (action == 6U || action == 7U) {
                const std::size_t threads = prompt_optional_size_t("Потоки (Enter = авто): ", 0U);
                std::cout << "Источник данных:\n";
                std::cout << "  1) Файл\n";
                std::cout << "  2) Консоль\n";
                const std::size_t source_choice = prompt_choice("Ваш выбор: ", 1U, 2U);

                if (action == 6U) {
                    const crypto::RsaPublicKey pub =
                        crypto::load_rsa_public_key(prompt_required_line("Путь к public ключу: "));
                    std::cout << "Padding RSA:\n  1) Zeros\n  2) Random\n";
                    const std::size_t p_choice = prompt_choice("Ваш выбор: ", 1U, 2U);
                    const crypto::RsaPadding padding =
                        (p_choice == 1U) ? crypto::RsaPadding::Zeros : crypto::RsaPadding::Random;

                    if (source_choice == 1U) {
                        const std::string input_path = prompt_required_line("Входной файл: ");
                        const std::string output_path = prompt_required_line("Выходной файл: ");
                        crypto::rsa_encrypt_file_async(pub, padding, input_path, output_path, threads).get();
                        std::cout << "Готово. RSA-шифрование завершено: " << output_path << "\n";
                    } else {
                        const std::string plain_text = prompt_required_line("Текст для шифрования: ");
                        run_console_rsa_encrypt(pub, padding, threads, plain_text);
                    }
                } else {
                    const crypto::RsaPrivateKey priv =
                        crypto::load_rsa_private_key(prompt_required_line("Путь к private ключу: "));

                    if (source_choice == 1U) {
                        const std::string input_path = prompt_required_line("Входной файл: ");
                        const std::string output_path = prompt_required_line("Выходной файл: ");
                        crypto::rsa_decrypt_file_async(priv, input_path, output_path, threads).get();
                        std::cout << "Готово. RSA-расшифровка завершена: " << output_path << "\n";
                    } else {
                        const std::vector<Byte> ciphertext = prompt_required_hex_bytes("RSA-шифртекст в HEX: ");
                        run_console_rsa_decrypt(priv, threads, ciphertext);
                    }
                }
                continue;
            }

            if (action == 8U) {
                const crypto::AlgorithmType algorithm = prompt_block_algorithm();
                const crypto::CipherMode mode = prompt_mode();
                const crypto::PaddingMode padding = prompt_padding();

                std::unordered_map<std::string, std::string> pseudo_options;

                const std::string keybits_raw =
                    prompt_line("Длина производного ключа (64/128/192/256, Enter=по умолчанию): ");
                if (!keybits_raw.empty()) {
                    pseudo_options["--keybits"] = keybits_raw;
                }

                const std::size_t dh_bits = prompt_optional_size_t("Размер DH-модуля в битах (Enter=40): ", 40U);
                const std::size_t threads = prompt_optional_size_t("Потоки (Enter = авто): ", 0U);

                const crypto::DhParams params = crypto::dh_generate_params(dh_bits);
                const crypto::DhKeyPair alice = crypto::dh_generate_key_pair(params);
                const crypto::DhKeyPair bob = crypto::dh_generate_key_pair(params);

                const std::uint64_t alice_shared =
                    crypto::dh_compute_shared_secret(params, alice.private_key, bob.public_key);
                const std::uint64_t bob_shared =
                    crypto::dh_compute_shared_secret(params, bob.private_key, alice.public_key);

                if (alice_shared != bob_shared) {
                    throw std::runtime_error("DH-demo: общий секрет у сторон не совпал");
                }

                const std::size_t key_size = resolve_demo_key_size(algorithm, pseudo_options);
                const std::vector<Byte> symmetric_key =
                    crypto::dh_derive_symmetric_key(alice_shared, key_size, params.p ^ params.g);

                crypto::ModeParams mode_params{};
                mode_params.mode = mode;
                mode_params.padding = padding;
                mode_params.threads = threads;

                prompt_mode_vectors(mode_params);

                crypto::EncryptTask encrypt_task{};
                encrypt_task.algorithm = algorithm;
                encrypt_task.mode_params = mode_params;
                encrypt_task.key = symmetric_key;
                encrypt_task.input_path = prompt_required_line("Входной файл: ");
                encrypt_task.output_path = prompt_required_line("Выходной файл (шифртекст): ");

                crypto::DecryptTask decrypt_task{};
                decrypt_task.key = symmetric_key;
                decrypt_task.input_path = encrypt_task.output_path;
                decrypt_task.output_path = prompt_required_line("Выходной файл (после расшифрования): ");
                decrypt_task.threads = threads;

                crypto::encrypt_file_async(encrypt_task).get();
                crypto::decrypt_file_async(decrypt_task).get();

                std::cout << "DH-demo успешно выполнен\n";
                std::cout << "  p=" << params.p << ", g=" << params.g << "\n";
                std::cout << "  Публичный Alice=" << alice.public_key << ", Bob=" << bob.public_key << "\n";
                std::cout << "  Общий секрет=" << alice_shared << "\n";
                std::cout << "  Производный ключ (HEX): " << crypto::bytes_to_hex(symmetric_key) << "\n";
                continue;
            }

            if (action == 9U) {
                (void)run_selftest();
                continue;
            }

            if (action == 10U) {
                print_usage();
                continue;
            }
        } catch (const std::exception& ex) {
            if (std::cin.eof()) {
                std::cout << "\nВвод завершен. Выход из меню.\n";
                return 0;
            }
            std::cout << "Ошибка: " << ex.what() << "\n";
        }
    }
}

std::unordered_map<std::string, std::string> parse_options(int argc, char** argv, int start_index) {
    std::unordered_map<std::string, std::string> options;

    for (int i = start_index; i < argc; ++i) {
        std::string key = argv[i];
        if (key.rfind("--", 0) != 0) {
            throw std::invalid_argument("Ожидался ключ вида --name, получено: " + key);
        }
        if (i + 1 >= argc) {
            throw std::invalid_argument("Для параметра " + key + " не задано значение");
        }
        std::string value = argv[++i];
        options[key] = value;
    }

    return options;
}

std::string require_option(const std::unordered_map<std::string, std::string>& options, const std::string& name) {
    const auto it = options.find(name);
    if (it == options.end()) {
        throw std::invalid_argument("Обязательный параметр не задан: " + name);
    }
    return it->second;
}

std::size_t parse_threads(const std::unordered_map<std::string, std::string>& options) {
    const auto it = options.find("--threads");
    if (it == options.end()) {
        return 0U;
    }

    const std::size_t threads = static_cast<std::size_t>(std::stoul(it->second));
    if (threads == 0U) {
        throw std::invalid_argument("--threads должен быть >= 1");
    }
    return threads;
}

std::string optional_option(const std::unordered_map<std::string, std::string>& options, const std::string& name) {
    const auto it = options.find(name);
    if (it == options.end()) {
        return {};
    }
    return it->second;
}

std::size_t parse_dh_bits(const std::unordered_map<std::string, std::string>& options) {
    const auto it = options.find("--bits");
    if (it == options.end()) {
        return 40U;
    }

    const std::size_t bits = static_cast<std::size_t>(std::stoul(it->second));
    if (bits < 16U || bits > 62U) {
        throw std::invalid_argument("DH: --bits должен быть в диапазоне 16..62");
    }
    return bits;
}

std::size_t resolve_demo_key_size(
    crypto::AlgorithmType algorithm,
    const std::unordered_map<std::string, std::string>& options) {
    const auto it = options.find("--keybits");

    if (algorithm == crypto::AlgorithmType::Des) {
        if (it != options.end() && std::stoul(it->second) != 64UL) {
            throw std::invalid_argument("Для DES поддерживается только --keybits 64");
        }
        return 8U;
    }

    if (algorithm == crypto::AlgorithmType::TripleDes) {
        if (it == options.end()) {
            return 24U;
        }

        const unsigned long bits = std::stoul(it->second);
        if (bits != 128UL && bits != 192UL) {
            throw std::invalid_argument("Для TripleDES --keybits должен быть 128 или 192");
        }
        return static_cast<std::size_t>(bits / 8UL);
    }

    if (algorithm == crypto::AlgorithmType::Deal || algorithm == crypto::AlgorithmType::Rc6) {
        const unsigned long bits = (it == options.end()) ? 256UL : std::stoul(it->second);
        if (bits != 128UL && bits != 192UL && bits != 256UL) {
            throw std::invalid_argument("Для DEAL/RC6 --keybits должен быть 128, 192 или 256");
        }
        return static_cast<std::size_t>(bits / 8UL);
    }

    throw std::invalid_argument("DH-demo поддерживает только симметричные алгоритмы (DES/3DES/DEAL/RC6)");
}

void write_bytes(const std::string& path, const std::vector<Byte>& data) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Не удалось открыть файл для записи: " + path);
    }
    if (!data.empty()) {
        out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    }
}

std::vector<Byte> read_bytes(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("Не удалось открыть файл для чтения: " + path);
    }

    in.seekg(0, std::ios::end);
    const auto size = in.tellg();
    if (size < 0) {
        throw std::runtime_error("Не удалось определить размер файла: " + path);
    }
    in.seekg(0, std::ios::beg);

    std::vector<Byte> out(static_cast<std::size_t>(size));
    if (!out.empty()) {
        in.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size()));
    }
    return out;
}

bool run_selftest() {
    constexpr std::size_t total_checks = 8U;
    std::size_t passed_checks = 0U;

    auto step_begin = [](std::size_t index, const std::string& title) {
        std::cout << "[" << index << "/" << total_checks << "] " << title << "\n";
    };

    auto step_ok = [&passed_checks](const std::string& details) {
        ++passed_checks;
        std::cout << "    OK: " << details << "\n";
    };

    auto step_fail = [](const std::string& details) {
        std::cerr << "    FAIL: " << details << "\n";
    };

    std::cout << "Selftest: старт (" << total_checks << " проверок)\n";

    {
        step_begin(1U, "DES: проверка эталонного тестового вектора");
        const std::vector<Byte> key = crypto::hex_to_bytes("133457799BBCDFF1");
        const std::vector<Byte> plain = crypto::hex_to_bytes("0123456789ABCDEF");
        const std::vector<Byte> expected = crypto::hex_to_bytes("85E813540F0AB405");

        crypto::DesCipher des(key);

        std::array<Byte, 8> out{};
        des.encrypt_block(plain.data(), out.data());

        if (!std::equal(out.begin(), out.end(), expected.begin())) {
            step_fail("DES: неверный результат тестового вектора");
            return false;
        }

        step_ok("DES вектор совпал");
    }

    {
        step_begin(2U, "TripleDES: round-trip шифрование/расшифрование блока");
        const std::vector<Byte> key = crypto::hex_to_bytes("0123456789ABCDEFFEDCBA98765432100123456789ABCDEF");
        const std::vector<Byte> plain = crypto::hex_to_bytes("1122334455667788");

        crypto::TripleDesCipher tdes(key);

        std::array<Byte, 8> encrypted{};
        std::array<Byte, 8> decrypted{};

        tdes.encrypt_block(plain.data(), encrypted.data());
        tdes.decrypt_block(encrypted.data(), decrypted.data());

        if (!std::equal(decrypted.begin(), decrypted.end(), plain.begin())) {
            step_fail("TripleDES: round-trip не совпал");
            return false;
        }

        step_ok("TripleDES round-trip успешен");
    }

    {
        step_begin(3U, "DEAL: round-trip шифрование/расшифрование блока");
        const std::vector<Byte> key = crypto::hex_to_bytes("00112233445566778899AABBCCDDEEFF");
        const std::vector<Byte> plain = crypto::hex_to_bytes("00112233445566778899AABBCCDDEEFF");

        crypto::DealCipher deal(key);

        std::array<Byte, 16> encrypted{};
        std::array<Byte, 16> decrypted{};

        deal.encrypt_block(plain.data(), encrypted.data());
        deal.decrypt_block(encrypted.data(), decrypted.data());

        if (!std::equal(decrypted.begin(), decrypted.end(), plain.begin())) {
            step_fail("DEAL: round-trip не совпал");
            return false;
        }

        step_ok("DEAL round-trip успешен");
    }

    {
        step_begin(4U, "RC6: round-trip шифрование/расшифрование блока");
        const std::vector<Byte> key = crypto::hex_to_bytes("000102030405060708090A0B0C0D0E0F");
        const std::vector<Byte> plain = crypto::hex_to_bytes("00112233445566778899AABBCCDDEEFF");

        crypto::Rc6Cipher rc6(key);
        std::array<Byte, 16> encrypted{};
        std::array<Byte, 16> decrypted{};

        rc6.encrypt_block(plain.data(), encrypted.data());
        rc6.decrypt_block(encrypted.data(), decrypted.data());

        if (!std::equal(decrypted.begin(), decrypted.end(), plain.begin())) {
            step_fail("RC6: round-trip не совпал");
            return false;
        }

        step_ok("RC6 round-trip успешен");
    }

    {
        step_begin(5U, "Diffie-Hellman: совпадение общего секрета и длины ключа");
        const crypto::DhParams params = crypto::dh_generate_params(32U);
        const crypto::DhKeyPair alice = crypto::dh_generate_key_pair(params);
        const crypto::DhKeyPair bob = crypto::dh_generate_key_pair(params);

        const std::uint64_t s1 = crypto::dh_compute_shared_secret(params, alice.private_key, bob.public_key);
        const std::uint64_t s2 = crypto::dh_compute_shared_secret(params, bob.private_key, alice.public_key);

        if (s1 != s2) {
            step_fail("DH: общий секрет у сторон не совпал");
            return false;
        }

        const std::vector<Byte> key = crypto::dh_derive_symmetric_key(s1, 16U, params.p ^ params.g);
        if (key.size() != 16U) {
            step_fail("DH: некорректная длина производного ключа");
            return false;
        }

        std::cout << "    p=" << params.p << ", g=" << params.g << "\n";
        std::cout << "    общий секрет=" << s1 << "\n";
        step_ok("Diffie-Hellman согласование успешно");
    }

    {
        step_begin(6U, "RC4: тестовый вектор и round-trip");
        const std::vector<Byte> key = crypto::hex_to_bytes("4B6579");
        const std::vector<Byte> plain = crypto::hex_to_bytes("506C61696E74657874");
        const std::vector<Byte> expected = crypto::hex_to_bytes("BBF316E8D940AF0AD3");

        crypto::Rc4Cipher rc4(key);
        const std::vector<Byte> cipher = rc4.process(plain);
        if (cipher != expected) {
            step_fail("RC4: неверный результат тестового вектора");
            return false;
        }

        const std::vector<Byte> restored = rc4.process(cipher);
        if (restored != plain) {
            step_fail("RC4: round-trip не совпал");
            return false;
        }

        step_ok("RC4 вектор и round-trip успешны");
    }

    {
        step_begin(7U, "RSA: генерация ключа, проверка Винера, шифрование/дешифрование файла");
        const crypto::RsaKeyPair pair = crypto::generate_rsa_key_pair(40);
        if (crypto::wiener_attack(pair.public_key).has_value()) {
            step_fail("RSA: сгенерирован уязвимый ключ (атака Винера сработала)");
            return false;
        }

        const std::vector<Byte> plain = {
            0x10, 0x20, 0x30, 0x40, 0x01, 0x02, 0x03, 0x55,
            0xAA, 0x00, 0x11, 0x22, 0x88, 0x99, 0xFE, 0xEF,
        };

        const std::string in_path = "_selftest_rsa_in.bin";
        const std::string enc_path = "_selftest_rsa_enc.bin";
        const std::string dec_path = "_selftest_rsa_dec.bin";

        write_bytes(in_path, plain);
        crypto::rsa_encrypt_file_async(pair.public_key, crypto::RsaPadding::Random, in_path, enc_path, 2).get();
        crypto::rsa_decrypt_file_async(pair.private_key, enc_path, dec_path, 2).get();

        const std::vector<Byte> restored = read_bytes(dec_path);
        if (restored != plain) {
            step_fail("RSA: round-trip файла не совпал");
            return false;
        }

        std::error_code ec;
        std::filesystem::remove(in_path, ec);
        std::filesystem::remove(enc_path, ec);
        std::filesystem::remove(dec_path, ec);

        std::cout << "    public n=" << pair.public_key.n << ", e=" << pair.public_key.e << "\n";
        step_ok("RSA проверка успешна");
    }

    {
        step_begin(8U, "Атака Винера: восстановление d на уязвимом ключе");
        // Специально уязвимый пример для демонстрации атаки Винера.
        const crypto::RsaPublicKey weak_pub{17947U, 11787U};
        const auto cracked = crypto::wiener_attack(weak_pub);
        if (!cracked.has_value() || cracked.value() != 3U) {
            step_fail("Wiener: не удалось восстановить d");
            return false;
        }

        std::cout << "    найдено d=" << cracked.value() << "\n";
        step_ok("Атака Винера работает на слабом ключе");
    }

    std::cout << "Selftest: успешно (" << passed_checks << "/" << total_checks << ")\n";
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    try {
        if (argc < 2) {
            return run_interactive_menu();
        }

        const std::string command = argv[1];

        if (command == "menu") {
            return run_interactive_menu();
        }

        if (command == "help" || command == "--help" || command == "-h") {
            print_usage();
            return 0;
        }

        if (command == "selftest") {
            return run_selftest() ? 0 : 2;
        }

        if (command == "dh-demo") {
            const auto options = parse_options(argc, argv, 2);

            const crypto::AlgorithmType algorithm = crypto::parse_algorithm(require_option(options, "--alg"));
            if (algorithm == crypto::AlgorithmType::Rsa || algorithm == crypto::AlgorithmType::Rc4) {
                throw std::invalid_argument("DH-demo работает только с блочными симметричными алгоритмами");
            }

            const crypto::CipherMode mode = crypto::parse_mode(require_option(options, "--mode"));
            const crypto::PaddingMode padding = crypto::parse_padding(require_option(options, "--padding"));
            const std::string input_path = require_option(options, "--in");
            const std::string out_enc_path = require_option(options, "--out-enc");
            const std::string out_dec_path = require_option(options, "--out-dec");

            const std::size_t bits = parse_dh_bits(options);
            const std::size_t threads = parse_threads(options);
            const crypto::DhParams params = crypto::dh_generate_params(bits);

            const crypto::DhKeyPair alice = crypto::dh_generate_key_pair(params);
            const crypto::DhKeyPair bob = crypto::dh_generate_key_pair(params);

            const std::uint64_t alice_shared =
                crypto::dh_compute_shared_secret(params, alice.private_key, bob.public_key);
            const std::uint64_t bob_shared =
                crypto::dh_compute_shared_secret(params, bob.private_key, alice.public_key);

            if (alice_shared != bob_shared) {
                throw std::runtime_error("DH-demo: общий секрет у сторон не совпал");
            }

            const std::size_t key_size = resolve_demo_key_size(algorithm, options);
            std::vector<Byte> symmetric_key =
                crypto::dh_derive_symmetric_key(alice_shared, key_size, params.p ^ params.g);

            crypto::ModeParams mode_params{};
            mode_params.mode = mode;
            mode_params.padding = padding;
            mode_params.threads = threads;

            const auto iv_it = options.find("--iv");
            if (iv_it != options.end()) {
                mode_params.iv = crypto::hex_to_bytes(iv_it->second);
            }

            const auto delta_it = options.find("--delta");
            if (delta_it != options.end()) {
                mode_params.delta = crypto::hex_to_bytes(delta_it->second);
            }

            crypto::EncryptTask encrypt_task{};
            encrypt_task.algorithm = algorithm;
            encrypt_task.mode_params = mode_params;
            encrypt_task.key = symmetric_key;
            encrypt_task.input_path = input_path;
            encrypt_task.output_path = out_enc_path;

            crypto::DecryptTask decrypt_task{};
            decrypt_task.key = symmetric_key;
            decrypt_task.input_path = out_enc_path;
            decrypt_task.output_path = out_dec_path;
            decrypt_task.threads = threads;

            crypto::encrypt_file_async(encrypt_task).get();
            crypto::decrypt_file_async(decrypt_task).get();

            const std::vector<Byte> original = read_bytes(input_path);
            const std::vector<Byte> restored = read_bytes(out_dec_path);
            if (original != restored) {
                throw std::runtime_error("DH-demo: после шифрования/дешифрования данные не совпали");
            }

            std::cout << "DH-demo успешно выполнен\n";
            std::cout << "  Параметры: p=" << params.p << ", g=" << params.g << "\n";
            std::cout << "  Открытый ключ Alice: " << alice.public_key << "\n";
            std::cout << "  Открытый ключ Bob:   " << bob.public_key << "\n";
            std::cout << "  Общий секрет: " << alice_shared << "\n";
            std::cout << "  Производный ключ (HEX): " << crypto::bytes_to_hex(symmetric_key) << "\n";
            std::cout << "  Зашифрованный файл: " << out_enc_path << "\n";
            std::cout << "  Расшифрованный файл: " << out_dec_path << "\n";
            return 0;
        }

        if (command == "encrypt") {
            const auto options = parse_options(argc, argv, 2);

            const crypto::AlgorithmType algorithm = crypto::parse_algorithm(require_option(options, "--alg"));

            if (algorithm == crypto::AlgorithmType::Rc4) {
                const std::vector<Byte> key = crypto::hex_to_bytes(require_option(options, "--key"));
                crypto::validate_key_length(algorithm, key.size());

                const std::string input_path = require_option(options, "--in");
                const std::string output_path = require_option(options, "--out");

                crypto::rc4_encrypt_file_async(key, input_path, output_path).get();
                std::cout << "RC4-шифрование завершено: " << output_path << "\n";
                return 0;
            }

            if (algorithm == crypto::AlgorithmType::Rsa) {
                const crypto::RsaPublicKey public_key = crypto::load_rsa_public_key(require_option(options, "--pub"));
                const std::string padding_raw = optional_option(options, "--padding");
                const crypto::RsaPadding rsa_padding = padding_raw.empty()
                    ? crypto::RsaPadding::Zeros
                    : crypto::parse_rsa_padding(padding_raw);

                const std::string input_path = require_option(options, "--in");
                const std::string output_path = require_option(options, "--out");
                const std::size_t threads = parse_threads(options);

                crypto::rsa_encrypt_file_async(public_key, rsa_padding, input_path, output_path, threads).get();
                std::cout << "RSA-шифрование завершено: " << output_path << "\n";
                return 0;
            }

            const crypto::CipherMode mode = crypto::parse_mode(require_option(options, "--mode"));
            const crypto::PaddingMode padding = crypto::parse_padding(require_option(options, "--padding"));
            const std::vector<Byte> key = crypto::hex_to_bytes(require_option(options, "--key"));

            crypto::validate_key_length(algorithm, key.size());

            crypto::ModeParams mode_params{};
            mode_params.mode = mode;
            mode_params.padding = padding;
            mode_params.threads = parse_threads(options);

            const auto iv_it = options.find("--iv");
            if (iv_it != options.end()) {
                mode_params.iv = crypto::hex_to_bytes(iv_it->second);
            }

            const auto delta_it = options.find("--delta");
            if (delta_it != options.end()) {
                mode_params.delta = crypto::hex_to_bytes(delta_it->second);
            }

            crypto::EncryptTask task{};
            task.algorithm = algorithm;
            task.mode_params = mode_params;
            task.key = key;
            task.input_path = require_option(options, "--in");
            task.output_path = require_option(options, "--out");

            std::future<void> future = crypto::encrypt_file_async(task);
            future.get();

            std::cout << "Шифрование завершено: " << task.output_path << "\n";
            return 0;
        }

        if (command == "decrypt") {
            const auto options = parse_options(argc, argv, 2);

            const std::string alg_opt = optional_option(options, "--alg");
            const bool rsa_requested = !optional_option(options, "--priv").empty() ||
                                       (!alg_opt.empty() && crypto::parse_algorithm(alg_opt) == crypto::AlgorithmType::Rsa);
            const bool rc4_requested =
                (!alg_opt.empty() && crypto::parse_algorithm(alg_opt) == crypto::AlgorithmType::Rc4);

            if (rsa_requested) {
                const crypto::RsaPrivateKey private_key = crypto::load_rsa_private_key(require_option(options, "--priv"));
                const std::string input_path = require_option(options, "--in");
                const std::string output_path = require_option(options, "--out");
                const std::size_t threads = parse_threads(options);

                crypto::rsa_decrypt_file_async(private_key, input_path, output_path, threads).get();
                std::cout << "RSA-расшифровка завершена: " << output_path << "\n";
                return 0;
            }

            if (rc4_requested) {
                const std::vector<Byte> key = crypto::hex_to_bytes(require_option(options, "--key"));
                crypto::validate_key_length(crypto::AlgorithmType::Rc4, key.size());

                const std::string input_path = require_option(options, "--in");
                const std::string output_path = require_option(options, "--out");

                crypto::rc4_decrypt_file_async(key, input_path, output_path).get();
                std::cout << "RC4-расшифровка завершена: " << output_path << "\n";
                return 0;
            }

            crypto::DecryptTask task{};
            task.key = crypto::hex_to_bytes(require_option(options, "--key"));
            task.input_path = require_option(options, "--in");
            task.output_path = require_option(options, "--out");
            task.threads = parse_threads(options);

            std::future<void> future = crypto::decrypt_file_async(task);
            future.get();

            std::cout << "Расшифровка завершена: " << task.output_path << "\n";
            return 0;
        }

        if (command == "rsa-keygen") {
            const auto options = parse_options(argc, argv, 2);
            const std::size_t bits = static_cast<std::size_t>(std::stoul(require_option(options, "--bits")));
            const std::string pub_path = require_option(options, "--pub");
            const std::string priv_path = require_option(options, "--priv");

            const crypto::RsaKeyPair pair = crypto::generate_rsa_key_pair(bits);
            crypto::save_rsa_public_key(pub_path, pair.public_key);
            crypto::save_rsa_private_key(priv_path, pair);

            std::cout << "RSA-ключи сгенерированы:\n";
            std::cout << "  public: " << pub_path << "\n";
            std::cout << "  private: " << priv_path << "\n";
            std::cout << "  n=" << pair.public_key.n << ", e=" << pair.public_key.e << "\n";
            return 0;
        }

        if (command == "rsa-wiener") {
            const auto options = parse_options(argc, argv, 2);
            const crypto::RsaPublicKey public_key = crypto::load_rsa_public_key(require_option(options, "--pub"));
            const auto cracked = crypto::wiener_attack(public_key);

            if (cracked.has_value()) {
                std::cout << "Ключ уязвим к атаке Винера. Восстановлен d=" << cracked.value() << "\n";
                return 0;
            }

            std::cout << "Атака Винера не сработала: ключ не уязвим (или недостаточно уязвим).\n";
            return 0;
        }

        print_usage();
        return 1;
    } catch (const std::exception& ex) {
        std::cerr << "Ошибка: " << ex.what() << "\n";
        return 1;
    }
}
