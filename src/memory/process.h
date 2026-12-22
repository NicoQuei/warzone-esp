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

// Finds a module loaded into `pid` by image name. The handle MUST be a kernel
// driver IOCTL interface in a stealthy build; the user-mode OpenProcess path
// here is for development on an unprotected test target only and is replaced
// by the Reader abstraction in production.
std::optional<ModuleInfo> find_module(HANDLE process, std::wstring_view module_name) noexcept;

} // namespace mem
