#pragma once

// A Primitive is an abstract kernel memory access channel supplied by some
// signed-but-vulnerable driver. The mapper uses it to allocate and write a
// region of executable kernel memory, then invoke the mapped image's
// entry point.
//
// The framework does NOT ship a concrete primitive. You supply one that
// matches whichever vulnerable driver is still loading on your system,
// and the mapper is agnostic to its internals. Common vulnerability
// shapes that map to this interface:
//
//   - MmMapIoSpace exposed to user: gives "read/write physical memory" —
//     the derived class walks the system page tables to translate
//     kernel VA ↔ PA.
//   - MmCopyVirtualMemory exposed with KernelMode source: gives
//     "read/write arbitrary kernel VA" directly.
//   - Arbitrary kernel execution via a hijacked driver function pointer
//     or an exposed ZwLoadDriver: gives "run a stub" that then builds
//     the rest of the primitive.
//
// None of these are implemented here — the user plugs in the current week's
// pick.

#include <cstdint>
#include <cstddef>

namespace drv {

class Primitive {
public:
    virtual ~Primitive() = default;

    // Reads from an arbitrary kernel VA into `out`. Returns false on failure.
    virtual bool kread(std::uintptr_t kva, void* out, std::size_t n) = 0;

    // Writes to an arbitrary kernel VA from `in`. Returns false on failure.
    virtual bool kwrite(std::uintptr_t kva, const void* in, std::size_t n) = 0;

    // Allocates `size` bytes of NonPagedPool (RWX). Returns the kernel VA
    // of the allocation, or 0 on failure. Many vulnerable drivers do not
    // expose an "alloc" primitive directly; a common workaround is to use
    // the vulnerable driver to call ExAllocatePool via a function-pointer
    // hijack, or to carve space out of an existing NonPagedPool allocation
    // the driver owns.
    virtual std::uintptr_t kalloc(std::size_t size) = 0;

    // Invokes the function at `kva` with no arguments, in kernel mode.
    // Many primitives implement this by hijacking a scheduled callback
    // (NtSetTimer, IOCTL handler) and then triggering it from usermode.
    virtual bool kcall(std::uintptr_t kva) = 0;

    // Human-readable name for diagnostics, e.g. "Intel iqvw64e / physmem".
    virtual const char* name() const = 0;
};

} // namespace drv
