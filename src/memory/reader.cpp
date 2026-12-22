#include "memory/reader.h"

#include "stealth/syscall.h"

namespace mem {

Reader::~Reader() {
    if (proc_) {
        CloseHandle(proc_);
        proc_ = nullptr;
    }
}

bool Reader::attach_dev_handle(DWORD pid) noexcept {
    if (proc_) {
        CloseHandle(proc_);
        proc_ = nullptr;
    }
    // PROCESS_VM_READ only. Never ask for VM_WRITE or VM_OPERATION — this
    // cheat is strictly read-only on the game's address space.
    proc_ = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!proc_) return false;

    // Try to resolve the SSN for NtReadVirtualMemory. If present, every
    // subsequent read goes through sys_NtReadVirtualMemory_stub instead of
    // ntdll's exported stub, bypassing any inline user-mode hook on that
    // export.
    use_syscall_ = stealth::syscall_available();
    return true;
}

bool Reader::read_bytes(std::uintptr_t addr, void* out, std::size_t n) const noexcept {
    if (!proc_ || !out || n == 0) return false;
    if (!plausible_ptr(addr)) return false;

    if (use_syscall_) {
        SIZE_T read = 0;
        NTSTATUS st = stealth::syscall_NtReadVirtualMemory(
            proc_, reinterpret_cast<PVOID>(addr), out, n, &read);
        return st == 0 /*STATUS_SUCCESS*/ && read == n;
    }

    SIZE_T read = 0;
    if (!ReadProcessMemory(proc_, reinterpret_cast<LPCVOID>(addr), out, n, &read)) {
        return false;
    }
    return read == n;
}

} // namespace mem
