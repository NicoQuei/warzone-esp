#pragma once

// Concrete Primitive for Intel iqvw64e.sys (Network Adapter Diagnostic Driver)
//
// CVE-2015-2291 — single IOCTL 0x80862007 dispatches on a case_number field:
//   case 0x33 — MemCopy(src, dst, len)        arbitrary kernel memory copy
//   case 0x30 — SetMemory(addr, val, len)      memset-like fill
//   case 0x25 — GetPhysicalAddress(va)          MmGetPhysicalAddress wrapper
//   case 0x19 — MapIoSpace(pa, size)            MmMapIoSpace wrapper
//   case 0x1A — UnmapIoSpace(va, size)          MmUnmapIoSpace wrapper
//
// SHA256 of known vulnerable builds (all share the same IOCTL interface):
//   4429f32db1cc70567919d7d47b844a91cf1329a6cd116f582305f3b7b60cd60b
//   2d2c7ee9547738a8a676ab785c151e8b48ed40fe7cf6174650814c7f5f58513b
//   1f8168036d636aad1680dd0f577ef9532dbb2dad3591d63e752b0ba3ee6fd501
//
// Device path: \\.\Nal
// Signed by Intel Corporation / VeriSign Class 3 Code Signing 2010 CA
//
// Capabilities built from these IOCTLs:
//
//   1) Arbitrary kernel VA read/write — MemCopy(case 0x33) directly.
//      The driver runs in the calling thread's context so usermode
//      addresses are accessible as source or destination.
//
//   2) Physical memory read — PTE remapping method.
//      Finds PTE_BASE from ntoskrnl, allocates window pages, modifies
//      their PTEs to point to target physical pages, reads via MemCopy.
//      Works on Windows 11 24H2 where MmMapIoSpace(MmNonCached) fails
//      for RAM pages.
//
//   3) Arbitrary kernel call — NtAddAtom hook method. Patches the
//      first bytes of NtAddAtom in ntoskrnl with a jmp to the target
//      function, calls NtAddAtom from usermode, restores original bytes.
//      Used by the mapper for kalloc/kcall.

#include "driver/primitive.h"

#include "primitive.h"
#include <cstdint>
#include <cstddef>
#include <optional>

#ifdef _WIN32
#include <windows.h>
#else
using HANDLE = void*;
using DWORD  = unsigned long;
using ULONG  = unsigned long;
using BOOL   = int;
#define INVALID_HANDLE_VALUE ((HANDLE)(long long)-1)
#endif

namespace drv {

namespace nal {
    inline constexpr DWORD IOCTL_CODE = 0x80862007;

    inline constexpr std::uint64_t CASE_MEMCOPY      = 0x33;
    inline constexpr std::uint64_t CASE_SETMEMORY     = 0x30;
    inline constexpr std::uint64_t CASE_GET_PHYS_ADDR = 0x25;
    inline constexpr std::uint64_t CASE_MAP_IO_SPACE  = 0x19;
    inline constexpr std::uint64_t CASE_UNMAP_IO_SPACE = 0x1A;
}

#pragma pack(push, 1)

struct CopyMemoryBuffer {
    std::uint64_t case_number;
    std::uint64_t reserved;
    std::uint64_t source;
    std::uint64_t destination;
    std::uint64_t length;
};

struct GetPhysAddrBuffer {
    std::uint64_t case_number;
    std::uint64_t reserved;
    std::uint64_t return_physical_address;
    std::uint64_t address_to_translate;
};

struct MapIoSpaceBuffer {
    std::uint64_t case_number;
    std::uint64_t reserved;
    std::uint64_t return_value;
    std::uint64_t return_virtual_address;
    std::uint64_t physical_address_to_map;
    std::uint32_t size;
};

struct UnmapIoSpaceBuffer {
    std::uint64_t case_number;
    std::uint64_t reserved1;
    std::uint64_t reserved2;
    std::uint64_t virt_address;
    std::uint64_t reserved3;
    std::uint32_t number_of_bytes;
};

#pragma pack(pop)

class IntelNalPrimitive : public Primitive {
public:
    IntelNalPrimitive();
    ~IntelNalPrimitive() override;

    bool init();
    const wchar_t* last_error() const { return err_; }

    // --- Primitive interface (used by mapper) ---
    bool           kread (std::uintptr_t kva, void* out, std::size_t n) override;
    bool           kwrite(std::uintptr_t kva, const void* in, std::size_t n) override;
    std::uintptr_t kalloc(std::size_t size) override;
    bool           kcall (std::uintptr_t kva) override;
    const char*    name  () const override;

    // --- Direct process memory read (for the ESP) ---
    bool read_process_memory(DWORD pid, std::uintptr_t va,
                             void* out, std::size_t n);

    std::optional<std::uint64_t> get_process_cr3(DWORD pid);
    std::optional<std::uint64_t> get_process_peb(DWORD pid);
    std::optional<std::uint64_t> translate(std::uint64_t cr3, std::uint64_t va);

private:
    HANDLE        dev_             = INVALID_HANDLE_VALUE;
    std::uintptr_t nt_base_       = 0;
    const wchar_t* err_           = nullptr;

    // EPROCESS layout
    std::uint64_t  system_eproc_  = 0;
    std::uint32_t  off_pid_       = 0;
    std::uint32_t  off_links_     = 0;
    static constexpr std::uint32_t kDirTableOff = 0x28;

    // Cached target process CR3
    DWORD          cached_pid_    = 0;
    std::uint64_t  cached_cr3_   = 0;

    // NtAddAtom hook state
    std::uintptr_t nt_add_atom_   = 0;
    std::uint8_t   atom_orig_[12] = {};
    std::uintptr_t alloc_pool_    = 0;

    // PTE remapping state
    std::uint64_t  pte_base_      = 0;
    std::uint8_t*  window_base_   = nullptr;
    std::uint64_t* window_orig_ptes_ = nullptr;
    std::uint32_t  window_idx_    = 0;
    static constexpr std::uint32_t kWindowCount = 4096;

    // --- Raw IO wrappers ---
    bool mem_copy(std::uint64_t dst, std::uint64_t src, std::uint64_t len);
    bool phys_read(std::uint64_t pa, void* out, std::size_t n);
    std::optional<std::uint64_t> get_phys_addr(std::uint64_t va);
    std::optional<std::uint64_t> map_io_space(std::uint64_t pa, std::uint32_t sz);
    bool unmap_io_space(std::uint64_t va, std::uint32_t sz);

    // --- PTE remapping ---
    bool find_pte_base();
    bool init_phys_window();
    void free_phys_window();
    bool phys_read_pte(std::uint64_t pa, void* out, std::size_t n);

    // --- Setup helpers ---
    bool resolve_ntoskrnl();
    bool detect_eprocess_layout();
    std::uintptr_t resolve_export(const char* fn_name);

    // --- NtAddAtom hook ---
    bool hook_atom(std::uintptr_t target);
    bool unhook_atom();
};

} // namespace drv
