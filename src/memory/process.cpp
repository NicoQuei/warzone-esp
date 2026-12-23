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

} // namespace mem
