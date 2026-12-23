#include "memory/process.h"

#include <algorithm>
#include <cwctype>

#include <psapi.h>
#include <tlhelp32.h>

namespace mem {
namespace {

bool iequals(std::wstring_view a, std::wstring_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (std::towlower(a[i]) != std::towlower(b[i])) return false;
    }
    return true;
}

} // namespace

std::optional<DWORD> find_process_by_name(std::wstring_view image_name) noexcept {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return std::nullopt;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);

    std::optional<DWORD> pid;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (iequals(pe.szExeFile, image_name)) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }

    CloseHandle(snap);
    return pid;
}

std::optional<ModuleInfo> find_module(HANDLE process, std::wstring_view module_name) noexcept {
    if (!process || process == INVALID_HANDLE_VALUE) return std::nullopt;

    // If 'process' is actually a PID (cast from reader_intel), use TH32 snapshot
    auto pid_val = static_cast<DWORD>(reinterpret_cast<std::uintptr_t>(process));

    // Try toolhelp module snapshot first (no VM_READ handle needed)
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid_val);
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W me{};
        me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me)) {
            do {
                if (iequals(me.szModule, module_name)) {
                    ModuleInfo info{
                        reinterpret_cast<std::uintptr_t>(me.modBaseAddr),
                        me.modBaseSize,
                        me.szExePath,
                    };
                    CloseHandle(snap);
                    return info;
                }
            } while (Module32NextW(snap, &me));
        }
        CloseHandle(snap);
    }

    // Fallback: EnumProcessModulesEx (needs real handle with VM_READ)
    HMODULE mods[1024];
    DWORD needed = 0;
    if (!EnumProcessModulesEx(process, mods, sizeof(mods), &needed, LIST_MODULES_ALL)) {
        return std::nullopt;
    }

    const std::size_t count = needed / sizeof(HMODULE);
    for (std::size_t i = 0; i < count; ++i) {
        wchar_t name[MAX_PATH]{};
        if (!GetModuleBaseNameW(process, mods[i], name, MAX_PATH)) continue;
        if (!iequals(name, module_name)) continue;

        MODULEINFO mi{};
        if (!GetModuleInformation(process, mods[i], &mi, sizeof(mi))) continue;

        wchar_t path[MAX_PATH]{};
        GetModuleFileNameExW(process, mods[i], path, MAX_PATH);

        return ModuleInfo{
            reinterpret_cast<std::uintptr_t>(mi.lpBaseOfDll),
            mi.SizeOfImage,
            path,
        };
    }
    return std::nullopt;
}

std::optional<MainModuleInfo> find_main_module(DWORD pid, ReadFn read_fn, void* ctx) noexcept {
    // Open minimal handle — PROCESS_QUERY_LIMITED_INFORMATION is very low access
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProc) return std::nullopt;

    // Get PEB address via NtQueryInformationProcess(ProcessBasicInformation)
    using NQQSI = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    auto ntdll = GetModuleHandleW(L"ntdll.dll");
    auto fn = reinterpret_cast<NQQSI>(GetProcAddress(ntdll, "NtQueryInformationProcess"));
    if (!fn) { CloseHandle(hProc); return std::nullopt; }

    struct PBI {
        PVOID Reserved1;
        PVOID PebBaseAddress;
        PVOID Reserved2[2];
        ULONG_PTR UniqueProcessId;
        PVOID Reserved3;
    } pbi{};

    ULONG ret_len = 0;
    auto st = fn(hProc, 0 /*ProcessBasicInformation*/, &pbi, sizeof(pbi), &ret_len);
    CloseHandle(hProc);
    if (st < 0 || !pbi.PebBaseAddress) return std::nullopt;

    auto peb_addr = reinterpret_cast<std::uintptr_t>(pbi.PebBaseAddress);
    wprintf(L"[MOD]  PEB = 0x%llX\n", (unsigned long long)peb_addr);

    // Read PEB.ImageBaseAddress (offset 0x10 on x64)
    std::uintptr_t image_base = 0;
    if (!read_fn(peb_addr + 0x10, &image_base, 8, ctx) || !image_base) {
        wprintf(L"[MOD]  PEB.ImageBaseAddress read falhou\n");
        return std::nullopt;
    }
    wprintf(L"[MOD]  ImageBase = 0x%llX\n", (unsigned long long)image_base);

    // Read PE header to get SizeOfImage
    std::uint8_t dos[0x40]{};
    if (!read_fn(image_base, dos, sizeof(dos), ctx)) {
        wprintf(L"[MOD]  DOS header read falhou\n");
        return std::nullopt;
    }
    if (dos[0] != 'M' || dos[1] != 'Z') {
        wprintf(L"[MOD]  MZ signature invalida\n");
        return std::nullopt;
    }

    std::uint32_t pe_off = 0;
    std::memcpy(&pe_off, dos + 0x3C, 4);

    std::uint8_t pe_hdr[0x18 + 0x70]{}; // COFF + first part of optional
    if (!read_fn(image_base + pe_off, pe_hdr, sizeof(pe_hdr), ctx)) {
        wprintf(L"[MOD]  PE header read falhou\n");
        return std::nullopt;
    }
    if (pe_hdr[0] != 'P' || pe_hdr[1] != 'E') {
        wprintf(L"[MOD]  PE signature invalida\n");
        return std::nullopt;
    }

    // SizeOfImage is at optional header offset 0x38 (for PE32+)
    std::uint32_t size_of_image = 0;
    std::memcpy(&size_of_image, pe_hdr + 0x18 + 0x38, 4);

    wprintf(L"[MOD]  SizeOfImage = 0x%X\n", size_of_image);
    return MainModuleInfo{ image_base, size_of_image };
}

} // namespace mem
