// zeta_obfuscate2.hpp
#pragma once

// req: c++ 20 (consteval, std::bit_cast)

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>

namespace zobf {

constexpr double czeta(int s, int terms = 500) {

    double sum = 0.0;

    for (int n = 1; n <= terms; ++n) {
        double denom = 1.0;

        for (int i = 0; i < s; ++i) denom *= static_cast<double>(n);
        sum += 1.0 / denom;
    }

    return sum;

}

constexpr std::uint64_t double_bits(double d) { return std::bit_cast<std::uint64_t>(d); }

constexpr std::uint64_t fnv1a(const char* s) {

    std::uint64_t h = 0xcbf29ce484222325ULL;

    for (; *s; ++s) {

        h ^= static_cast<std::uint8_t>(*s);
        h *= 0x100000001b3ULL;
    }

    return h;

}

constexpr std::uint64_t splitmix64_next(std::uint64_t& state) {

    std::uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;

    return z ^ (z >> 31);
}

constexpr std::uint64_t zeta_seed(int s, std::uint64_t salt, const char* build_time, int terms = 500) {

    std::uint64_t z = double_bits(czeta(s, terms));
    std::uint64_t t = fnv1a(build_time);

    return z ^ (t * 0x9E3779B97F4A7C15ULL) ^ (salt * 0xBF58476D1CE4E5B9ULL);
}

constexpr std::uint8_t rotl8(std::uint8_t v, int r) { r &= 7; return static_cast<std::uint8_t>((v << r) | (v >> ((8 - r) & 7))); }
constexpr std::uint8_t rotr8(std::uint8_t v, int r) { r &= 7; return static_cast<std::uint8_t>((v >> r) | (v << ((8 - r) & 7))); }

template <std::size_t N>
class ObfString {
public:
    // s
    consteval ObfString(const char (&str)[N], int s, int variant, const char* build_time, int terms = 500)
        : seed_(zeta_seed(s, static_cast<std::uint64_t>(N) ^ static_cast<std::uint64_t>(variant), build_time, terms)), variant_(variant & 0x3) {

        std::uint64_t state = seed_;

        for (std::size_t i = 0; i < N; ++i) {

            std::uint8_t k1 = static_cast<std::uint8_t>(splitmix64_next(state) & 0xFF);
            std::uint8_t k2 = static_cast<std::uint8_t>(splitmix64_next(state) & 0xFF);
            std::uint8_t k3 = static_cast<std::uint8_t>(splitmix64_next(state) & 0xFF);

            std::uint8_t b = static_cast<std::uint8_t>(str[i]);

            switch (variant_) {

                case 0: b = rotl8(static_cast<std::uint8_t>(b ^ k1), k2 & 7); b = static_cast<std::uint8_t>(b + k3); break;
                case 1: b = static_cast<std::uint8_t>(b + k1); b = static_cast<std::uint8_t>(rotr8(b, k2 & 7) ^ k3); break;
                case 2: b = static_cast<std::uint8_t>(b ^ k1); b = static_cast<std::uint8_t>(b - k2); b = rotl8(b, k3 & 7); break;
                default: b = rotr8(static_cast<std::uint8_t>(b ^ k3), k1 & 7); b = static_cast<std::uint8_t>(b + k2); break;

            }

            data_[i] = static_cast<char>(b);

        }
    }

    struct Decrypted {

        std::array<char, N> buf{};

        Decrypted() = default;

        ~Decrypted() {

            volatile char* p = buf.data();
            for (std::size_t i = 0; i < N; ++i) p[i] = 0;

        }

        Decrypted(const Decrypted&) = delete;
        Decrypted& operator=(const Decrypted&) = delete;
        Decrypted(Decrypted&&) = default;

        operator const char*() const { return buf.data(); }
        const char* c_str() const { return buf.data(); }
    };

    [[nodiscard]] Decrypted decrypt() const {

        Decrypted out;

        std::uint64_t state = seed_;

        for (std::size_t i = 0; i < N; ++i) {

            std::uint8_t k1 = static_cast<std::uint8_t>(splitmix64_next(state) & 0xFF);
            std::uint8_t k2 = static_cast<std::uint8_t>(splitmix64_next(state) & 0xFF);
            std::uint8_t k3 = static_cast<std::uint8_t>(splitmix64_next(state) & 0xFF);

            std::uint8_t b = static_cast<std::uint8_t>(data_[i]);

            switch (variant_) {

                case 0: b = static_cast<std::uint8_t>(b - k3); b = static_cast<std::uint8_t>(rotr8(b, k2 & 7) ^ k1); break;
                case 1: b = static_cast<std::uint8_t>(b ^ k3); b = rotl8(b, k2 & 7); b = static_cast<std::uint8_t>(b - k1); break;
                case 2: b = rotr8(b, k3 & 7); b = static_cast<std::uint8_t>(b + k2); b = static_cast<std::uint8_t>(b ^ k1); break;
                default: b = static_cast<std::uint8_t>(b - k2); b = static_cast<std::uint8_t>(rotl8(b, k1 & 7) ^ k3); break;

            }

            out.buf[i] = static_cast<char>(b);

        }

        return out;

    }

private:
    char data_[N]{};
    std::uint64_t seed_{};
    int variant_{};
};

} // namespace
#define ZSTR(literal) \
    (::zobf::ObfString<sizeof(literal)>((literal), 2 + (__LINE__ % 7), __COUNTER__, __TIME__).decrypt())
