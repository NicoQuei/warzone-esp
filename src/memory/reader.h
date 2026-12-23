#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <type_traits>

#include <windows.h>

namespace mem {

// Reader is a thin abstraction over the mechanism used to read the target
// process's address space. Three implementations are selected at runtime:
//   1. Driver IOCTL — production stealth path; no usermode handle to cod.exe.
//   2. Direct syscall to NtReadVirtualMemory — bypasses user-mode hooks on
//      ntdll but still needs a handle; useful on test targets where the
//      anti-cheat only inline-hooks ntdll.
//   3. ReadProcessMemory — dev-only fallback; highest detection surface.
//
// `attach_dev_handle` chooses path 2 or 3 based on whether a direct-syscall
// SSN was successfully resolved at startup. Path 1 (driver) replaces both
// of these when the driver IOCTL contract is wired up (see memory/driver.h
// in the stealth build).
//
// All reads are *validated*. A short read, a read to an address below 0x10000
// or above the user-mode ceiling, or a read of zero size is treated as
// failure and returns false. Callers treat read failure as "stale frame —
// skip entity / skip draw", never as "zero value".
class Reader {
public:
    Reader() = default;
    ~Reader();

    Reader(const Reader&) = delete;
    Reader& operator=(const Reader&) = delete;

    bool attach_dev_handle(DWORD pid) noexcept;

    bool is_attached() const noexcept { return proc_ != nullptr; }
    HANDLE raw_handle() const noexcept { return proc_; }
    std::uint64_t get_peb_address() const noexcept;

    bool read_bytes(std::uintptr_t addr, void* out, std::size_t n) const noexcept;

    template <typename T>
    std::optional<T> read(std::uintptr_t addr) const noexcept {
        static_assert(std::is_trivially_copyable_v<T>,
                      "read<T>() requires a trivially-copyable T");
        T value{};
        if (!read_bytes(addr, &value, sizeof(T))) return std::nullopt;
        return value;
    }

    template <std::size_t N>
    std::optional<std::uintptr_t> chain(std::uintptr_t base,
                                        const std::uintptr_t (&offsets)[N]) const noexcept {
        std::uintptr_t cur = base;
        for (std::size_t i = 0; i + 1 < N; ++i) {
            auto next = read<std::uintptr_t>(cur + offsets[i]);
            if (!next || !plausible_ptr(*next)) return std::nullopt;
            cur = *next;
        }
        return cur + offsets[N - 1];
    }

    static bool plausible_ptr(std::uintptr_t p) noexcept {
        return p >= 0x10000ULL && p < 0x00007FFFFFFFFFFFULL;
    }

private:
    HANDLE proc_{nullptr};
    bool   use_syscall_{false};
};

} // namespace mem
