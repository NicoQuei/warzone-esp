// Reader implementation that talks to our mapped kernel driver via IOCTL.
// Linked in **place of** memory/reader.cpp when the stealth build target
// is selected; the exe never touches the game process with OpenProcess.
//
// This file is not in the default CMake target. Add it to warzone_esp's
// sources and remove memory/reader.cpp once the driver side is in place.

#include "memory/reader.h"
#include "driver/ioctl.h"

#include <cstring>

#include <windows.h>

namespace mem {

// Shared state between the attach step (writes handle_) and read_bytes.
namespace {
HANDLE  g_driver{INVALID_HANDLE_VALUE};
DWORD   g_target_pid{0};

HANDLE open_random_device(const wchar_t* name) {
    wchar_t path[64];
    _snwprintf_s(path, 64, _TRUNCATE, L"\\\\.\\%s", name);
    return CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                       OPEN_EXISTING, 0, nullptr);
}
} // namespace

// Exported by the mapper step: the random name of the device object the
// driver created. Set by the manual-mapper right after DriverEntry.
extern const wchar_t* g_random_device_name;

Reader::~Reader() {
    if (g_driver != INVALID_HANDLE_VALUE) {
        CloseHandle(g_driver);
        g_driver = INVALID_HANDLE_VALUE;
    }
}

bool Reader::attach_dev_handle(DWORD /*pid*/) noexcept {
    if (!g_random_device_name) return false;
    g_driver = open_random_device(g_random_device_name);
    if (g_driver == INVALID_HANDLE_VALUE) return false;

    // Ask the driver to look up cod.exe. The usermode side owns the image
    // name string; the driver only verifies the match.
    WzespPidRequest req{};
    const wchar_t* image = L"cod.exe";
    for (int i = 0; i < 63 && image[i]; ++i) req.image_name[i] = image[i];

    WzespPidResponse res{};
    DWORD got = 0;
    if (!DeviceIoControl(g_driver, IOCTL_WZESP_PID, &req, sizeof(req),
                         &res, sizeof(res), &got, nullptr)) return false;
    if (got < sizeof(res) || res.pid == 0) return false;
    g_target_pid = res.pid;
    proc_ = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(res.pid)); // non-handle marker
    use_syscall_ = false;
    return true;
}

bool Reader::read_bytes(std::uintptr_t addr, void* out, std::size_t n) const noexcept {
    if (!g_target_pid || !out || n == 0 || n > (1u << 20)) return false;
    if (!plausible_ptr(addr)) return false;

    WzespReadRequest req{};
    req.pid     = g_target_pid;
    req.address = addr;
    req.size    = static_cast<std::uint32_t>(n);

    DWORD got = 0;
    if (!DeviceIoControl(g_driver, IOCTL_WZESP_READ, &req, sizeof(req),
                         out, static_cast<DWORD>(n), &got, nullptr)) {
        return false;
    }
    return got == n;
}

} // namespace mem
