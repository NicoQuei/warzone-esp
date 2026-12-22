#pragma once

// Compile-time XOR-encrypted string literals. The ciphertext lives in .rdata
// as an array of unsigned chars; decryption happens on first use into a local
// buffer and the ciphertext itself is never readable with `strings`.
//
// Usage:
//   auto proc = XORSTR_W(L"cod.exe");      // std::wstring_view
//   auto api  = XORSTR_A("NtReadVirtualMemory");
//
// The key is derived from __TIME__ / __COUNTER__, so each literal has a
// distinct key within a TU, and successive builds produce different keys.

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace stealth {

namespace detail {

// A tiny constexpr PRNG seeded from __TIME__ and __COUNTER__; gives a
// per-literal key byte sequence that differs between literals and builds.
constexpr std::uint32_t seed_mix(std::uint32_t s) noexcept {
    s ^= s << 13;
    s ^= s >> 17;
    s ^= s << 5;
    return s;
}

constexpr std::uint32_t make_seed(const char* t) noexcept {
    // __TIME__ format "HH:MM:SS".
    std::uint32_t s = 0xBADF00Du;
    for (int i = 0; i < 8; ++i) {
        s = seed_mix(s + static_cast<std::uint8_t>(t[i]));
    }
    return s;
}

template <typename Ch, std::size_t N>
struct XorBuf {
    std::array<Ch, N> data{};
    std::uint32_t     key{};

    constexpr XorBuf(const Ch (&s)[N], std::uint32_t seed) noexcept : key(seed) {
        std::uint32_t k = seed;
        for (std::size_t i = 0; i < N; ++i) {
            k = seed_mix(k + static_cast<std::uint32_t>(i));
            data[i] = static_cast<Ch>(s[i] ^ static_cast<Ch>(k & 0xFF));
        }
    }
};

// Decrypts into a fixed-capacity local buffer on first use. Returns a
// string_view into that buffer; the buffer lives until the end of the
// enclosing full-expression's scope, so bind to a local variable.
template <typename Ch, std::size_t N>
class DecBuf {
public:
    constexpr DecBuf(const XorBuf<Ch, N>& x) noexcept {
        std::uint32_t k = x.key;
        for (std::size_t i = 0; i < N; ++i) {
            k = seed_mix(k + static_cast<std::uint32_t>(i));
            buf_[i] = static_cast<Ch>(x.data[i] ^ static_cast<Ch>(k & 0xFF));
        }
    }
    const Ch* c_str() const noexcept { return buf_; }
    std::basic_string_view<Ch> view() const noexcept { return { buf_, N - 1 }; }
    operator const Ch*() const noexcept { return buf_; }

private:
    Ch buf_[N]{};
};

} // namespace detail

} // namespace stealth

#define XORSTR_SEED_ (::stealth::detail::make_seed(__TIME__) ^ (__COUNTER__ * 2654435761u))

#define XORSTR_A(s) ([]() noexcept {                                            \
    constexpr auto _buf = ::stealth::detail::XorBuf<char, sizeof(s)>(          \
        s, XORSTR_SEED_);                                                      \
    return ::stealth::detail::DecBuf<char, sizeof(s)>(_buf);                   \
}())

#define XORSTR_W(s) ([]() noexcept {                                            \
    constexpr auto _buf = ::stealth::detail::XorBuf<wchar_t, sizeof(s)/sizeof(wchar_t)>( \
        s, XORSTR_SEED_);                                                      \
    return ::stealth::detail::DecBuf<wchar_t, sizeof(s)/sizeof(wchar_t)>(_buf); \
}())
