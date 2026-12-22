#pragma once

// Hell's Gate style direct syscalls.
//
// Each Nt* function in ntdll on Windows 10/11 x64 starts with the same stub:
//     4c 8b d1          mov   r10, rcx
//     b8 <ssn> 00 00 00 mov   eax, <SSN>
//     f6 04 25 ...      test  byte ptr [0x7FFE0308], 1
//     75 03             jne   +3
//     0f 05             syscall
//     c3                ret
//     cd 2e             int   2E       ; fallback for old OS
//     c3                ret
//
// We scrape the SSN byte from `mov eax, imm32` and call the syscall ourselves,
// so a user-mode hook placed at the top of NtReadVirtualMemory (which the
// anti-cheat may install to intercept reads) is bypassed. The MSR entrypoint
// is a kernel-level choke point, not a user-mode one, so this is "around
// user-mode hooks", never "around the kernel".
//
// Direct syscall is **not invisible to kernel anti-cheat**. It is a specific
// defence against user-mode inline hooks in ntdll. The protection matters
// because some anti-cheats patch their own usermode stubs into our process to
// watch which Nt* we call.

#include <cstdint>

#include <windows.h>
#include <winternl.h>

#include "stealth/imports.h"

namespace stealth {

// Extracts the 4-byte SSN immediate from the "mov eax, imm32" at offset 4 of
// a syscall stub. Returns 0xFFFFFFFF if the stub doesn't match the shape.
inline std::uint32_t resolve_ssn(FARPROC fn) noexcept {
    if (!fn) return 0xFFFFFFFFu;
    auto p = reinterpret_cast<const std::uint8_t*>(fn);
    // mov r10, rcx ; mov eax, imm32
    if (p[0] != 0x4C || p[1] != 0x8B || p[2] != 0xD1) return 0xFFFFFFFFu;
    if (p[3] != 0xB8) return 0xFFFFFFFFu;
    std::uint32_t ssn = 0;
    ssn |= static_cast<std::uint32_t>(p[4]);
    ssn |= static_cast<std::uint32_t>(p[5]) << 8;
    ssn |= static_cast<std::uint32_t>(p[6]) << 16;
    ssn |= static_cast<std::uint32_t>(p[7]) << 24;
    return ssn;
}

// The actual syscall trampoline lives in a tiny .asm file so it can emit the
// raw syscall opcode. Declared here so callers can link against it.
extern "C" NTSTATUS __fastcall sys_NtReadVirtualMemory_stub(
    std::uint32_t ssn,
    HANDLE process,
    PVOID  base_address,
    PVOID  buffer,
    SIZE_T size,
    PSIZE_T bytes_read) noexcept;

// Cached SSN; resolved on first use.
inline std::uint32_t& ssn_NtReadVirtualMemory() noexcept {
    static std::uint32_t s = 0xFFFFFFFFu;
    return s;
}

inline bool syscall_available() noexcept {
    if (ssn_NtReadVirtualMemory() != 0xFFFFFFFFu) return true;
    HMODULE nt = module_by_hash(h::ntdll);
    FARPROC fn = proc_by_hash(nt, h::NtReadVirtualMemory);
    const auto s = resolve_ssn(fn);
    if (s == 0xFFFFFFFFu) return false;
    ssn_NtReadVirtualMemory() = s;
    return true;
}

inline NTSTATUS syscall_NtReadVirtualMemory(HANDLE process,
                                            PVOID  base_address,
                                            PVOID  buffer,
                                            SIZE_T size,
                                            PSIZE_T bytes_read) noexcept {
    if (!syscall_available()) return STATUS_NOT_IMPLEMENTED;
    return sys_NtReadVirtualMemory_stub(ssn_NtReadVirtualMemory(),
                                        process, base_address,
                                        buffer, size, bytes_read);
}

} // namespace stealth
