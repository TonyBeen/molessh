#pragma once

#include <string>
#include <array>
#include <cstddef>
#include <cstdint>

namespace molessh {
namespace string_obfuscation {

#if defined(MOLESSH_OBFUSCATE_STRINGS)
constexpr uint64_t Mix(uint64_t value) {
    value += 0x9e3779b97f4a7c15ULL;
    value = (value ^ (value >> 30)) * 0xbf58476d1ce4e5b9ULL;
    value = (value ^ (value >> 27)) * 0x94d049bb133111ebULL;
    return value ^ (value >> 31);
}

template <std::size_t N, uint64_t Seed>
class EncodedString {
public:
    constexpr explicit EncodedString(const char (&text)[N]) : bytes_{} {
        for (std::size_t i = 0; i < N - 1; ++i) {
            bytes_[i] = static_cast<unsigned char>(text[i]) ^ Key(i);
        }
    }

    std::string decode() const {
        const volatile unsigned char* bytes = bytes_.data();
        std::string result(N - 1, '\0');
        for (std::size_t i = 0; i < N - 1; ++i) {
            result[i] = static_cast<char>(bytes[i] ^ Key(i));
        }
        return result;
    }

private:
    static constexpr unsigned char Key(std::size_t i) {
        return static_cast<unsigned char>(Mix((Seed << 32) ^ static_cast<uint64_t>(i)) >> 56);
    }
    std::array<unsigned char, N - 1> bytes_;
};

template <uint64_t Seed, std::size_t N>
constexpr EncodedString<N, Seed> Encode(const char (&text)[N]) {
    return EncodedString<N, Seed>(text);
}

#define MOLESSH_ENDPOINT(text) ([] { \
    static constexpr auto encoded = ::molessh::string_obfuscation::Encode<__LINE__>(text); \
    return encoded.decode(); \
}())
#else
#define MOLESSH_ENDPOINT(text) std::string(text)
#endif

}  // namespace string_obfuscation
}  // namespace molessh
