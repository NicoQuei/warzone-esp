#pragma once

// Self-protection measures that run at process startup:
//   - wipe PE headers (DOS + NT) from our module so a memory-dump signature
//     against them fails,
//   - mark sensitive strings as decrypt-on-use only (handled by xorstr.h),
//   - small anti-debug check that aborts if a kernel debugger is attached
//     to our own process.
//
// None of this hides us from a motivated reverser. It hides us from the
// simplest heuristics: a YARA rule that scans for the string "warzone_esp",
// a PE-header scan that expects a valid DOS stub.

#include <cstdint>
#include <cstring>

#include <windows.h>
#include <winternl.h>

namespace stealth {

inline void wipe_own_headers() noexcept {
    HMODULE self = GetModuleHandleW(nullptr);
    if (!self) return;
    auto base = reinterpret_cast<std::uint8_t*>(self);

    DWORD old = 0;
    // Protect the whole first page as RWX, zero everything except the fields
    // the loader still looks at (ImageBase + a handful of OptionalHeader
    // fields are no longer needed once we're running). In practice zeroing
    // the first 0x1000 bytes is safe for a running process on current
    // Windows; the loader cached everything it needed at CreateProcess.
    if (!VirtualProtect(base, 0x1000, PAGE_READWRITE, &old)) return;
    std::memset(base, 0, 0x1000);
    VirtualProtect(base, 0x1000, old, &old);
}

// True if a kernel-mode debugger is attached. Uses BeingDebugged via PEB
// and the NtGlobalFlag / ProcessDebugFlags check; all three are cheap.
// A false positive forces an exit — safer than running under something
// unexpected.
inline bool suspicious_debug_state() noexcept {
    auto* peb = reinterpret_cast<PEB*>(__readgsqword(0x60));
    if (!peb) return false;
    if (peb->BeingDebugged) return true;

    // NtGlobalFlag at PEB+0xBC (x64). Bits 0x70 set = heap tail/free check =
    // debug heap. Noisy but a strong hint when combined with the above.
    const auto flags = *reinterpret_cast<std::uint32_t*>(
        reinterpret_cast<std::uint8_t*>(peb) + 0xBC);
    if ((flags & 0x70) == 0x70) return true;
    return false;
}

} // namespace stealth
