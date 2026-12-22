#pragma once

// Hash-based import resolver. Walks the PEB's loader data to find a module,
// then walks that module's export directory and resolves an export by its
// FNV-1a hash — never by its plaintext name.
//
// The IAT of our own module therefore does not contain the strings we care
// about (OpenProcess, ReadProcessMemory, NtReadVirtualMemory, etc.). This
// doesn't fool a motivated reverser, but it defeats trivial `strings` sweeps
// and the simplest IAT-based YARA signatures.

#include <cstdint>
#include <cstddef>

#include <windows.h>
#include <winternl.h>

namespace stealth {

constexpr std::uint32_t FNV_OFFSET = 0x811c9dc5u;
constexpr std::uint32_t FNV_PRIME  = 0x01000193u;

constexpr std::uint32_t fnv1a(const char* s) noexcept {
    std::uint32_t h = FNV_OFFSET;
    while (*s) {
        h ^= static_cast<std::uint8_t>(*s++);
        h *= FNV_PRIME;
    }
    return h;
}

constexpr std::uint32_t fnv1a_w_lower(const wchar_t* s) noexcept {
    std::uint32_t h = FNV_OFFSET;
    while (*s) {
        wchar_t c = *s++;
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c + (L'a' - L'A'));
        h ^= static_cast<std::uint8_t>(c & 0xFFu);
        h *= FNV_PRIME;
        h ^= static_cast<std::uint8_t>((c >> 8) & 0xFFu);
        h *= FNV_PRIME;
    }
    return h;
}

// Finds a loaded module by lowercase FNV-1a of its base name. Returns
// nullptr when not found.
inline HMODULE module_by_hash(std::uint32_t name_hash) noexcept {
    auto* peb = reinterpret_cast<PEB*>(__readgsqword(0x60));
    if (!peb || !peb->Ldr) return nullptr;
    auto& list = peb->Ldr->InMemoryOrderModuleList;
    for (auto* cur = list.Flink; cur != &list; cur = cur->Flink) {
        auto* entry = CONTAINING_RECORD(cur, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        if (!entry->FullDllName.Buffer) continue;
        // BaseDllName sits past InMemoryOrderLinks; use the published field
        // via the undocumented but stable LDR_DATA_TABLE_ENTRY layout.
        UNICODE_STRING* base = &entry->FullDllName;
        // Find the base name (last '\\').
        const wchar_t* p = base->Buffer;
        const wchar_t* last = p;
        for (USHORT i = 0; i < base->Length / sizeof(wchar_t); ++i) {
            if (p[i] == L'\\' || p[i] == L'/') last = &p[i + 1];
        }
        // Compute lowercase FNV-1a over the base name (NUL-terminated by
        // construction via Buffer offset; the loader always NUL-terminates).
        wchar_t buf[256]{};
        std::size_t j = 0;
        for (; last[j] && j < 255; ++j) buf[j] = last[j];
        buf[j] = 0;
        if (fnv1a_w_lower(buf) == name_hash) {
            return reinterpret_cast<HMODULE>(entry->DllBase);
        }
    }
    return nullptr;
}

// Resolves an exported function by its FNV-1a hash in the given module.
// Forwarded exports are *not* followed — if the real target lives in another
// DLL, resolve it there directly (ntdll's own exports never forward).
inline FARPROC proc_by_hash(HMODULE mod, std::uint32_t api_hash) noexcept {
    if (!mod) return nullptr;
    auto base = reinterpret_cast<std::uint8_t*>(mod);
    auto dos  = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
    auto nt   = reinterpret_cast<IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;

    auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir.VirtualAddress || !dir.Size) return nullptr;

    auto exports = reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(base + dir.VirtualAddress);
    auto names  = reinterpret_cast<DWORD*>(base + exports->AddressOfNames);
    auto ords   = reinterpret_cast<WORD*>(base + exports->AddressOfNameOrdinals);
    auto funcs  = reinterpret_cast<DWORD*>(base + exports->AddressOfFunctions);

    for (DWORD i = 0; i < exports->NumberOfNames; ++i) {
        const char* n = reinterpret_cast<const char*>(base + names[i]);
        if (fnv1a(n) == api_hash) {
            DWORD rva = funcs[ords[i]];
            // Reject forwarded exports (rva inside the export directory).
            if (rva >= dir.VirtualAddress && rva < dir.VirtualAddress + dir.Size) {
                return nullptr;
            }
            return reinterpret_cast<FARPROC>(base + rva);
        }
    }
    return nullptr;
}

// Precomputed hashes for the modules and APIs we resolve.
namespace h {
// Precompute at compile time for ntdll.dll and kernel32.dll.
inline constexpr std::uint32_t ntdll            = fnv1a_w_lower(L"ntdll.dll");
inline constexpr std::uint32_t kernel32         = fnv1a_w_lower(L"kernel32.dll");
inline constexpr std::uint32_t user32           = fnv1a_w_lower(L"user32.dll");

inline constexpr std::uint32_t NtReadVirtualMemory  = fnv1a("NtReadVirtualMemory");
inline constexpr std::uint32_t NtOpenProcess        = fnv1a("NtOpenProcess");
inline constexpr std::uint32_t NtClose              = fnv1a("NtClose");
inline constexpr std::uint32_t NtQueryInformationProcess = fnv1a("NtQueryInformationProcess");
}

} // namespace stealth
