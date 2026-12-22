// Reader implementation backed by DriversCloud_amd64.sys.
//
// Reads game memory via physical-memory access + page-table walk.
// No handle to the target process is ever opened, so RICOCHET's
// handle-creation callback sees nothing.
//
// Build switch: link this file INSTEAD OF reader.cpp or reader_driver.cpp.
// In CMakeLists.txt, replace `src/memory/reader.cpp` with
// `src/memory/reader_driverscloud.cpp`.

#include "memory/reader.h"
#include "driver/driverscloud.h"

#include <memory>

namespace mem {

namespace {
std::unique_ptr<drv::DriversCloudPrimitive> g_dc;
DWORD g_target_pid = 0;
} // namespace

Reader::~Reader() {
    // DriversCloudPrimitive cleans up its device handle in its own destructor.
}

bool Reader::attach_dev_handle(DWORD pid) noexcept {
    if (!g_dc) {
        g_dc = std::make_unique<drv::DriversCloudPrimitive>();
        if (!g_dc->init()) {
            g_dc.reset();
            return false;
        }
    }
    // Verify we can resolve the target process's page directory base
    auto cr3 = g_dc->get_process_cr3(pid);
    if (!cr3) return false;

    g_target_pid = pid;
    // Store a non-null sentinel so is_attached() returns true.
    proc_ = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(pid));
    use_syscall_ = false;
    return true;
}

bool Reader::read_bytes(std::uintptr_t addr, void* out, std::size_t n) const noexcept {
    if (!g_dc || !g_target_pid || !out || n == 0 || n > (1u << 20))
        return false;
    if (!plausible_ptr(addr)) return false;
    return g_dc->read_process_memory(g_target_pid, addr, out, n);
}

} // namespace mem
