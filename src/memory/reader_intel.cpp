// Reader implementation backed by Intel iqvw64e.sys (CVE-2015-2291).
//
// Reads game memory via kernel MemCopy + page-table walk.
// No handle to the target process is ever opened, so RICOCHET's
// handle-creation callback sees nothing.
//
// Build switch: -DREADER_BACKEND=INTEL_NAL

#include "memory/reader.h"
#include "driver/intel_nal.h"

#include <memory>

namespace mem {

namespace {
std::unique_ptr<drv::IntelNalPrimitive> g_nal;
DWORD g_target_pid = 0;
std::uint64_t g_target_peb = 0;
}

Reader::~Reader() {}

bool Reader::attach_dev_handle(DWORD pid) noexcept {
    if (!g_nal) {
        g_nal = std::make_unique<drv::IntelNalPrimitive>();
        if (!g_nal->init()) {
            auto e = g_nal->last_error();
            if (e) {
                wprintf(L"[NAL]  init erro: %s\n", e);
            }
            g_nal.reset();
            return false;
        }
    }
    auto cr3 = g_nal->get_process_cr3(pid);
    if (!cr3) {
        wprintf(L"[NAL]  get_process_cr3 falhou para PID %u\n", pid);
        return false;
    }

    auto peb = g_nal->get_process_peb(pid);
    g_target_peb = peb.value_or(0);

    g_target_pid = pid;
    proc_ = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(pid));
    use_syscall_ = false;
    return true;
}

std::uint64_t Reader::get_peb_address() const noexcept {
    return g_target_peb;
}

bool Reader::read_bytes(std::uintptr_t addr, void* out, std::size_t n) const noexcept {
    if (!g_nal || !g_target_pid || !out || n == 0 || n > (1u << 20))
        return false;
    if (!plausible_ptr(addr)) return false;
    return g_nal->read_process_memory(g_target_pid, addr, out, n);
}

} // namespace mem
