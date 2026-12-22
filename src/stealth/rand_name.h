#pragma once

#include <chrono>
#include <random>
#include <string>

namespace stealth {

// Random alphanumeric name for the overlay's window class, so a static
// signature on L"SysNotifyProxy" (or any other constant we'd pick) is
// useless. Seeded from a strong source — not the C `rand()` default.
inline std::wstring random_class_name(std::size_t len = 12) {
    static const wchar_t kAlpha[] =
        L"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
    std::mt19937_64 rng(static_cast<std::uint64_t>(now) ^ 0xA5A5A5A5A5A5A5A5ull);
    std::uniform_int_distribution<int> dist(0, (sizeof(kAlpha) / sizeof(kAlpha[0])) - 2);

    std::wstring out;
    out.reserve(len);
    for (std::size_t i = 0; i < len; ++i) out.push_back(kAlpha[dist(rng)]);
    return out;
}

} // namespace stealth
