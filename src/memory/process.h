#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include <windows.h>

namespace mem {

struct ModuleInfo {
    std::uintptr_t base{0};
    std::size_t size{0};
    std::wstring path;
};

// Finds the first running process whose executable image name matches
// `image_name` (case-insensitive, e.g. L"cod.exe"). Returns the pid, or
// std::nullopt if none is running.
std::optional<DWORD> find_process_by_name(std::wstring_view image_name) noexcept;

// Finds a module loaded into `pid` by image name.
std::optional<ModuleInfo> find_module(HANDLE process, std::wstring_view module_name) noexcept;

// Gets the main module base and size by reading PEB.ImageBaseAddress + PE header
// via driver memory reads. peb_addr comes from EPROCESS scan (no OpenProcess).
struct MainModuleInfo {
    std::uintptr_t base{0};
    std::uint32_t  size{0};
};
using ReadFn = bool(*)(std::uintptr_t addr, void* out, std::size_t n, void* ctx);
std::optional<MainModuleInfo> find_main_module(std::uint64_t peb_addr, ReadFn read_fn, void* ctx) noexcept;

} // namespace mem
