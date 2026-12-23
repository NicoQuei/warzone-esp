#include "driver/intel_nal.h"

#include <algorithm>
#include <cstring>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#include <winternl.h>
#include <psapi.h>
#pragma comment(lib, "psapi.lib")
#else
static inline bool DeviceIoControl(...) { return false; }
static inline void* CreateFileW(...) { return INVALID_HANDLE_VALUE; }
static inline bool CloseHandle(void*) { return false; }
static inline void* LoadLibraryExW(...) { return nullptr; }
static inline void* GetProcAddress(void*, const char*) { return nullptr; }
static inline bool FreeLibrary(void*) { return false; }
static inline void* GetModuleHandleW(const wchar_t*) { return nullptr; }
#define GENERIC_READ          0x80000000UL
#define GENERIC_WRITE         0x40000000UL
#define OPEN_EXISTING         3UL
#define FILE_ATTRIBUTE_NORMAL 0x80UL
#define DONT_RESOLVE_DLL_REFERENCES 0x01UL
#define IMAGE_DIRECTORY_ENTRY_EXPORT 0
typedef unsigned short WORD;
typedef unsigned long  DWORD;
typedef long           LONG;
struct IMAGE_DOS_HEADER { WORD e_magic; char pad[58]; LONG e_lfanew; };
struct IMAGE_DATA_DIRECTORY { DWORD VirtualAddress, Size; };
struct IMAGE_OPTIONAL_HEADER64 { char pad[112]; IMAGE_DATA_DIRECTORY DataDirectory[16]; };
struct IMAGE_FILE_HEADER { char pad[2]; WORD NumberOfSections; char pad2[16]; };
struct IMAGE_NT_HEADERS64 { DWORD Signature; IMAGE_FILE_HEADER FileHeader; IMAGE_OPTIONAL_HEADER64 OptionalHeader; };
struct IMAGE_EXPORT_DIRECTORY { DWORD pad[6]; DWORD NumberOfFunctions; DWORD NumberOfNames; DWORD AddressOfFunctions; DWORD AddressOfNames; DWORD AddressOfNameOrdinals; };
struct IMAGE_SECTION_HEADER { char Name[8]; DWORD Misc; DWORD VirtualAddress; DWORD SizeOfRawData; DWORD PointerToRawData; char pad[16]; DWORD Characteristics; };
#define IMAGE_FIRST_SECTION(nt) ((IMAGE_SECTION_HEADER*)((char*)&(nt)->OptionalHeader + (nt)->FileHeader.SizeOfOptionalHeader))
#endif

namespace drv {

// ============================================================================
// Construction / destruction
// ============================================================================

IntelNalPrimitive::IntelNalPrimitive() = default;

IntelNalPrimitive::~IntelNalPrimitive() {
    if (dev_ != INVALID_HANDLE_VALUE) CloseHandle(dev_);
}

const char* IntelNalPrimitive::name() const {
    return "Intel iqvw64e / MemCopy+NtAddAtom";
}

// ============================================================================
// Raw IO wrappers
// ============================================================================

bool IntelNalPrimitive::mem_copy(std::uint64_t dst, std::uint64_t src, std::uint64_t len) {
    if (!len || dev_ == INVALID_HANDLE_VALUE) return false;

    CopyMemoryBuffer buf{};
    buf.case_number = nal::CASE_MEMCOPY;
    buf.source      = src;
    buf.destination  = dst;
    buf.length       = len;

    DWORD returned = 0;
    return DeviceIoControl(dev_, nal::IOCTL_CODE,
                           &buf, sizeof(buf),
                           &buf, sizeof(buf),
                           &returned, nullptr) != 0;
}

std::optional<std::uint64_t>
IntelNalPrimitive::map_io_space(std::uint64_t pa, std::uint32_t sz) {
    if (dev_ == INVALID_HANDLE_VALUE) return std::nullopt;

    MapIoSpaceBuffer buf{};
    buf.case_number           = nal::CASE_MAP_IO_SPACE;
    buf.physical_address_to_map = pa;
    buf.size                   = sz;

    DWORD returned = 0;
    if (!DeviceIoControl(dev_, nal::IOCTL_CODE,
                         &buf, sizeof(buf),
                         &buf, sizeof(buf),
                         &returned, nullptr))
        return std::nullopt;

    if (!buf.return_virtual_address) return std::nullopt;
    return buf.return_virtual_address;
}

bool IntelNalPrimitive::unmap_io_space(std::uint64_t va, std::uint32_t sz) {
    if (dev_ == INVALID_HANDLE_VALUE) return false;

    UnmapIoSpaceBuffer buf{};
    buf.case_number    = nal::CASE_UNMAP_IO_SPACE;
    buf.virt_address   = va;
    buf.number_of_bytes = sz;

    DWORD returned = 0;
    return DeviceIoControl(dev_, nal::IOCTL_CODE,
                           &buf, sizeof(buf),
                           &buf, sizeof(buf),
                           &returned, nullptr) != 0;
}

bool IntelNalPrimitive::phys_read(std::uint64_t pa, void* out, std::size_t n) {
    if (!n || n > 0x200000) return false;

    // Fast path: direct KVA from pre-computed physical mapping base
    if (phys_base_) {
        auto kva = static_cast<std::uint64_t>(phys_base_ + static_cast<std::int64_t>(pa));
        if (kva >= 0xFFFF'0000'0000'0000ULL)
            return mem_copy(reinterpret_cast<std::uint64_t>(out), kva, n);
    }

    // Fallback: MapIoSpace
    auto mapped = map_io_space(pa, static_cast<std::uint32_t>(n));
    if (!mapped) return false;

    bool ok = mem_copy(reinterpret_cast<std::uint64_t>(out), *mapped, n);
    unmap_io_space(*mapped, static_cast<std::uint32_t>(n));
    return ok;
}

// ============================================================================
// Page-table walk (4-level, handles 2 MB and 1 GB large pages)
// ============================================================================

std::optional<std::uint64_t>
IntelNalPrimitive::translate(std::uint64_t cr3, std::uint64_t va) {
    constexpr std::uint64_t PRESENT  = 1;
    constexpr std::uint64_t LARGE    = 0x80;
    constexpr std::uint64_t PFN_MASK = 0x000F'FFFF'FFFF'F000ULL;

    auto read_entry = [&](std::uint64_t table_pa, unsigned idx)
        -> std::optional<std::uint64_t>
    {
        std::uint64_t entry = 0;
        if (!phys_read(table_pa + idx * 8, &entry, 8)) return std::nullopt;
        return entry;
    };

    auto pml4e = read_entry(cr3 & PFN_MASK, (va >> 39) & 0x1FF);
    if (!pml4e || !(*pml4e & PRESENT)) return std::nullopt;

    auto pdpte = read_entry(*pml4e & PFN_MASK, (va >> 30) & 0x1FF);
    if (!pdpte || !(*pdpte & PRESENT)) return std::nullopt;
    if (*pdpte & LARGE)
        return (*pdpte & 0x000F'FFFF'C000'0000ULL) | (va & 0x3FFF'FFFF);

    auto pde = read_entry(*pdpte & PFN_MASK, (va >> 21) & 0x1FF);
    if (!pde || !(*pde & PRESENT)) return std::nullopt;
    if (*pde & LARGE)
        return (*pde & 0x000F'FFFF'FFE0'0000ULL) | (va & 0x1F'FFFF);

    auto pte = read_entry(*pde & PFN_MASK, (va >> 12) & 0x1FF);
    if (!pte || !(*pte & PRESENT)) return std::nullopt;
    return (*pte & PFN_MASK) | (va & 0xFFF);
}

// ============================================================================
// ntoskrnl resolution
// ============================================================================

bool IntelNalPrimitive::resolve_ntoskrnl() {
#ifdef _WIN32
    // Method 1: EnumDeviceDrivers (psapi) — more reliable on Win11
    {
        LPVOID drivers[1024];
        DWORD cb_needed = 0;
        if (EnumDeviceDrivers(drivers, sizeof(drivers), &cb_needed)) {
            if (cb_needed >= sizeof(LPVOID) && drivers[0]) {
                nt_base_ = reinterpret_cast<std::uintptr_t>(drivers[0]);
                wprintf(L"[NAL]  ntoskrnl base = 0x%llX (via EnumDeviceDrivers)\n",
                        (unsigned long long)nt_base_);
                return true;
            }
        }
        wprintf(L"[NAL]  EnumDeviceDrivers falhou (err=%u), tentando NtQuerySystemInformation...\n",
                GetLastError());
    }

    // Method 2: NtQuerySystemInformation fallback
    constexpr ULONG SystemModuleInformation = 11;
    using QSI = NTSTATUS(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
    auto nt = GetModuleHandleW(L"ntdll.dll");
    if (!nt) { wprintf(L"[NAL]  ntdll nao encontrada\n"); return false; }
    auto fn = reinterpret_cast<QSI>(GetProcAddress(nt, "NtQuerySystemInformation"));
    if (!fn) { wprintf(L"[NAL]  NtQuerySystemInformation nao encontrada\n"); return false; }

    ULONG need = 0;
    auto st = fn(SystemModuleInformation, nullptr, 0, &need);
    wprintf(L"[NAL]  NtQSI probe: status=0x%lX need=%u\n", (unsigned long)st, need);
    if (!need) return false;
    std::vector<std::uint8_t> buf(static_cast<std::size_t>(need) * 2);
    st = fn(SystemModuleInformation, buf.data(),
            static_cast<ULONG>(buf.size()), &need);
    if (st < 0) {
        wprintf(L"[NAL]  NtQSI falhou: status=0x%lX\n", (unsigned long)st);
        return false;
    }

    struct SYS_MOD {
        PVOID Reserved[2]; PVOID Base; ULONG Size; ULONG Flags;
        USHORT Index, Unknown, LoadCount, ModuleNameOffset;
        CHAR ImageName[256];
    };
    struct SYS_MOD_INFO { ULONG Count; SYS_MOD Module[1]; };

    auto* smi = reinterpret_cast<SYS_MOD_INFO*>(buf.data());
    nt_base_ = reinterpret_cast<std::uintptr_t>(smi->Module[0].Base);
    wprintf(L"[NAL]  ntoskrnl base = 0x%llX (via NtQSI)\n", (unsigned long long)nt_base_);
    return nt_base_ != 0;
#else
    return false;
#endif
}

std::uintptr_t IntelNalPrimitive::resolve_export(const char* fn_name) {
#ifdef _WIN32
    auto local = LoadLibraryExW(L"ntoskrnl.exe", nullptr,
                                DONT_RESOLVE_DLL_REFERENCES);
    if (!local) return 0;
    auto proc = GetProcAddress(local, fn_name);
    std::uintptr_t rva = 0;
    if (proc) rva = reinterpret_cast<std::uintptr_t>(proc)
                   - reinterpret_cast<std::uintptr_t>(local);
    FreeLibrary(local);
    return rva ? (nt_base_ + rva) : 0;
#else
    (void)fn_name;
    return 0;
#endif
}

// ============================================================================
// EPROCESS layout detection
// ============================================================================

bool IntelNalPrimitive::detect_eprocess_layout() {
    auto ptr_va = resolve_export("PsInitialSystemProcess");
    if (!ptr_va) {
        wprintf(L"[NAL]  PsInitialSystemProcess export nao encontrado\n");
        return false;
    }
    wprintf(L"[NAL]  PsInitialSystemProcess VA = 0x%llX\n", (unsigned long long)ptr_va);

    if (!kread(ptr_va, &system_eproc_, 8) || !system_eproc_) {
        wprintf(L"[NAL]  kread PsInitialSystemProcess falhou (eproc=0x%llX)\n",
                (unsigned long long)system_eproc_);
        return false;
    }
    wprintf(L"[NAL]  System EPROCESS = 0x%llX\n", (unsigned long long)system_eproc_);

    std::uint8_t eproc[0xA00];
    if (!kread(system_eproc_, eproc, sizeof(eproc))) {
        wprintf(L"[NAL]  kread EPROCESS body falhou\n");
        return false;
    }

    std::uint64_t dtb = 0;
    std::memcpy(&dtb, eproc + kDirTableOff, 8);
    if (!dtb) {
        wprintf(L"[NAL]  DirectoryTableBase = 0 (offset 0x%X)\n", kDirTableOff);
        return false;
    }
    wprintf(L"[NAL]  System CR3 = 0x%llX\n", (unsigned long long)dtb);

    for (std::uint32_t off = 0x080; off < 0x900; off += 8) {
        std::uint64_t val = 0;
        std::memcpy(&val, eproc + off, 8);
        if (val != 4) continue;

        std::uint64_t flink = 0, blink = 0;
        std::memcpy(&flink, eproc + off + 8,  8);
        std::memcpy(&blink, eproc + off + 16, 8);
        constexpr std::uint64_t K_LO = 0xFFFF'0000'0000'0000ULL;
        if ((flink & K_LO) != K_LO || (blink & K_LO) != K_LO) continue;

        off_pid_   = off;
        off_links_ = off + 8;
        wprintf(L"[NAL]  EPROCESS offsets: PID=0x%X Links=0x%X\n", off_pid_, off_links_);
        return true;
    }
    // Dump all offsets where value == 4 in the whole buffer
    wprintf(L"[NAL]  PID=4 nao encontrado no scan padrao. Buscando em todo o buffer...\n");
    for (std::uint32_t off = 0; off < sizeof(eproc) - 24; off += 8) {
        std::uint64_t val = 0;
        std::memcpy(&val, eproc + off, 8);
        if (val == 4) {
            std::uint64_t flink = 0, blink = 0;
            std::memcpy(&flink, eproc + off + 8,  8);
            std::memcpy(&blink, eproc + off + 16, 8);
            wprintf(L"[NAL]  offset 0x%03X: val=4  flink=0x%llX  blink=0x%llX",
                    off, (unsigned long long)flink, (unsigned long long)blink);
            constexpr std::uint64_t K_LO = 0xFFFF'0000'0000'0000ULL;
            if ((flink & K_LO) == K_LO && (blink & K_LO) == K_LO)
                wprintf(L"  <-- MATCH!\n");
            else
                wprintf(L"\n");
        }
    }
    return false;
}

// ============================================================================
// NtAddAtom hook — call a kernel function from usermode
// ============================================================================

bool IntelNalPrimitive::hook_atom(std::uintptr_t target) {
    if (!nt_add_atom_) return false;

    // Save original bytes
    if (!kread(nt_add_atom_, atom_orig_, sizeof(atom_orig_)))
        return false;

    // Build shellcode: mov rax, target; jmp rax  (48 B8 [addr] FF E0)
    std::uint8_t shell[12] = {};
    shell[0] = 0x48;
    shell[1] = 0xB8;
    std::memcpy(shell + 2, &target, 8);
    shell[10] = 0xFF;
    shell[11] = 0xE0;

    return kwrite(nt_add_atom_, shell, sizeof(shell));
}

bool IntelNalPrimitive::unhook_atom() {
    if (!nt_add_atom_) return false;
    return kwrite(nt_add_atom_, atom_orig_, sizeof(atom_orig_));
}

// ============================================================================
// init
// ============================================================================

bool IntelNalPrimitive::init() {
#ifdef _WIN32
    dev_ = CreateFileW(L"\\\\.\\Nal",
                       GENERIC_READ | GENERIC_WRITE,
                       0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (dev_ == INVALID_HANDLE_VALUE) {
        err_ = L"Cannot open \\\\.\\Nal — is the Intel driver loaded?";
        return false;
    }

    if (!resolve_ntoskrnl()) {
        err_ = L"Cannot resolve ntoskrnl base.";
        return false;
    }

    if (!detect_eprocess_layout()) {
        err_ = L"EPROCESS layout detection failed.";
        return false;
    }

    // Resolve NtAddAtom for the hook method (used by kalloc/kcall)
    nt_add_atom_ = resolve_export("NtAddAtom");
    if (!nt_add_atom_) {
        err_ = L"Cannot resolve NtAddAtom in ntoskrnl.";
        return false;
    }

    alloc_pool_ = resolve_export("ExAllocatePoolWithTag");
    if (!alloc_pool_) {
        err_ = L"Cannot resolve ExAllocatePoolWithTag.";
        return false;
    }

    mm_get_virt_ = resolve_export("MmGetVirtualForPhysical");
    if (mm_get_virt_) {
        wprintf(L"[NAL]  MmGetVirtualForPhysical = 0x%llX\n",
                (unsigned long long)mm_get_virt_);

        // Call once to discover the physical-to-virtual mapping base.
        // system CR3 is a known valid physical address.
        std::uint64_t test_pa = 0;
        if (kread(system_eproc_ + kDirTableOff, &test_pa, 8) && test_pa) {
            test_pa &= ~0xFULL;
            if (hook_atom(mm_get_virt_)) {
                using Fn64 = std::uint64_t(NTAPI*)(PVOID, ULONG, PUSHORT);
                auto ntfn = reinterpret_cast<Fn64>(
                    GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtAddAtom"));
                if (ntfn) {
                    auto kva = ntfn(reinterpret_cast<PVOID>(
                        static_cast<std::uintptr_t>(test_pa)), 0, nullptr);
                    if (kva >= 0xFFFF'0000'0000'0000ULL) {
                        phys_base_ = static_cast<std::int64_t>(kva) -
                                     static_cast<std::int64_t>(test_pa);
                        wprintf(L"[NAL]  phys mapping: PA 0x%llX -> KVA 0x%llX (base=0x%llX)\n",
                                (unsigned long long)test_pa, (unsigned long long)kva,
                                (unsigned long long)phys_base_);
                    }
                }
                unhook_atom();
            }
        }
    }

    return true;
#else
    return false;
#endif
}

// ============================================================================
// kread — MemCopy from kernel VA to usermode buffer
// ============================================================================

bool IntelNalPrimitive::kread(std::uintptr_t kva, void* out, std::size_t n) {
    if (!n) return true;
    return mem_copy(reinterpret_cast<std::uint64_t>(out), kva, n);
}

// ============================================================================
// kwrite — MemCopy from usermode buffer to kernel VA
// ============================================================================

bool IntelNalPrimitive::kwrite(std::uintptr_t kva, const void* in, std::size_t n) {
    if (!n) return true;
    return mem_copy(kva, reinterpret_cast<std::uint64_t>(in), n);
}

// ============================================================================
// kalloc — NtAddAtom hook calls ExAllocatePoolWithTag
// ============================================================================

std::uintptr_t IntelNalPrimitive::kalloc(std::size_t size) {
#ifdef _WIN32
    if (!hook_atom(alloc_pool_)) return 0;

    // Return type must be uint64_t — NtAddAtom normally returns NTSTATUS (32-bit)
    // which would truncate the kernel pointer from ExAllocatePoolWithTag.
    using Fn64 = std::uint64_t(NTAPI*)(PVOID, ULONG, PUSHORT);
    auto fn = reinterpret_cast<Fn64>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtAddAtom"));
    if (!fn) { unhook_atom(); return 0; }

    constexpr ULONG Tag = 0x5345'5A57;
    auto addr = fn(nullptr, static_cast<ULONG>(size),
                   reinterpret_cast<PUSHORT>(static_cast<std::uintptr_t>(Tag)));

    unhook_atom();

    if (addr < 0xFFFF'0000'0000'0000ULL) return 0;
    return static_cast<std::uintptr_t>(addr);
#else
    return 0;
#endif
}

// ============================================================================
// kcall — NtAddAtom hook calls target function
// ============================================================================

bool IntelNalPrimitive::kcall(std::uintptr_t kva) {
#ifdef _WIN32
    if (!hook_atom(kva)) return false;

    using NtAddAtom_t = NTSTATUS(NTAPI*)(PVOID, ULONG, PUSHORT);
    auto NtAddAtom = reinterpret_cast<NtAddAtom_t>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtAddAtom"));
    if (!NtAddAtom) { unhook_atom(); return false; }

    NtAddAtom(nullptr, 0, nullptr);

    unhook_atom();
    return true;
#else
    return false;
#endif
}

// ============================================================================
// Process CR3 lookup — walk ActiveProcessLinks
// ============================================================================

std::optional<std::uint64_t>
IntelNalPrimitive::get_process_cr3(DWORD pid) {
    if (cached_pid_ == pid && cached_cr3_) return cached_cr3_;

    std::uint64_t head_flink = 0;
    if (!kread(system_eproc_ + off_links_, &head_flink, 8)) return std::nullopt;

    std::uint64_t cur = head_flink;
    for (int guard = 0; guard < 4096; ++guard) {
        auto eproc = cur - off_links_;
        std::uint64_t epid = 0;
        if (!kread(eproc + off_pid_, &epid, 8)) break;

        if (static_cast<DWORD>(epid) == pid) {
            // Try UserDirectoryTableBase first (offset 0x280) — needed
            // when KVAS (Meltdown mitigation) is active, which makes
            // DirectoryTableBase (0x28) the kernel-only CR3.
            std::uint64_t udcr3 = 0;
            if (kread(eproc + 0x280, &udcr3, 8) && udcr3 && (udcr3 & ~0xFULL) != 0) {
                udcr3 &= ~0xFULL;
                wprintf(L"[NAL]  UserDirTableBase = 0x%llX\n", (unsigned long long)udcr3);
                cached_pid_ = pid;
                cached_cr3_ = udcr3;
                return udcr3;
            }
            // Fallback to DirectoryTableBase (0x28)
            std::uint64_t dtb = 0;
            if (!kread(eproc + kDirTableOff, &dtb, 8) || !dtb) break;
            dtb &= ~0xFULL;
            wprintf(L"[NAL]  DirTableBase = 0x%llX\n", (unsigned long long)dtb);
            cached_pid_ = pid;
            cached_cr3_ = dtb;
            return dtb;
        }

        std::uint64_t next = 0;
        if (!kread(cur, &next, 8)) break;
        if (next == head_flink) break;
        cur = next;
    }
    return std::nullopt;
}

// ============================================================================
// Process PEB lookup — walk ActiveProcessLinks, scan EPROCESS for PEB
// ============================================================================

std::optional<std::uint64_t>
IntelNalPrimitive::get_process_peb(DWORD pid) {
    std::uint64_t head_flink = 0;
    if (!kread(system_eproc_ + off_links_, &head_flink, 8)) return std::nullopt;

    std::uint64_t cur = head_flink;
    for (int guard = 0; guard < 4096; ++guard) {
        auto eproc = cur - off_links_;
        std::uint64_t epid = 0;
        if (!kread(eproc + off_pid_, &epid, 8)) break;

        if (static_cast<DWORD>(epid) == pid) {
            wprintf(L"[NAL]  Found target EPROCESS at 0x%llX\n", (unsigned long long)eproc);

            // Scan EPROCESS for PEB: page-aligned user-mode pointer
            // Scan wide range 0x200..0xC00
            constexpr std::uint32_t kScanStart = 0x200;
            constexpr std::uint32_t kScanSize  = 0xA00;
            std::uint8_t buf[kScanSize]{};
            if (!kread(eproc + kScanStart, buf, sizeof(buf))) {
                wprintf(L"[NAL]  EPROCESS read failed\n");
                break;
            }

            auto cr3 = get_process_cr3(pid);
            if (!cr3) break;

            // First pass: dump all user-mode page-aligned pointers for debug
            int candidates = 0;
            for (std::uint32_t off = 0; off < kScanSize; off += 8) {
                std::uint64_t val = 0;
                std::memcpy(&val, buf + off, 8);
                if (val >= 0x10000 && val < 0x00007FFFFFFFFFFFULL && (val & 0xFFF) == 0) {
                    wprintf(L"[NAL]  UM ptr at +0x%X = 0x%llX",
                            kScanStart + off, (unsigned long long)val);

                    // Try reading PEB.ImageBaseAddress
                    std::uint64_t img_base = 0;
                    bool read_ok = read_process_memory(pid, val + 0x10, &img_base, 8);
                    if (read_ok && img_base >= 0x10000 && img_base < 0x7FFFFFFFFFFFULL) {
                        std::uint16_t mz = 0;
                        bool mz_ok = read_process_memory(pid, img_base, &mz, 2);
                        if (mz_ok && mz == 0x5A4D) {
                            wprintf(L" -> ImageBase=0x%llX MZ OK!\n", (unsigned long long)img_base);
                            return val;
                        }
                        wprintf(L" -> ImageBase=0x%llX mz=%04X\n",
                                (unsigned long long)img_base, (unsigned)mz);
                    } else {
                        wprintf(L" -> read_img %s base=0x%llX\n",
                                read_ok ? L"range_fail" : L"FAIL",
                                (unsigned long long)img_base);
                    }
                    ++candidates;
                }
            }
            wprintf(L"[NAL]  PEB not found (%d candidates tested)\n", candidates);
            break;
        }

        std::uint64_t next = 0;
        if (!kread(cur, &next, 8)) break;
        if (next == head_flink) break;
        cur = next;
    }
    return std::nullopt;
}

// ============================================================================
// Direct process memory read (for the ESP)
// ============================================================================

bool IntelNalPrimitive::read_process_memory(
    DWORD pid, std::uintptr_t va, void* out, std::size_t n)
{
    if (!n) return true;
    auto cr3 = get_process_cr3(pid);
    if (!cr3) return false;

    auto* dst = static_cast<std::uint8_t*>(out);
    std::size_t done = 0;
    while (done < n) {
        auto pa = translate(*cr3, va + done);
        if (!pa) return false;
        std::size_t page_remain = 0x1000 - (*pa & 0xFFF);
        std::size_t chunk = (std::min)(n - done, page_remain);
        if (!phys_read(*pa, dst + done, chunk)) return false;
        done += chunk;
    }
    return true;
}

} // namespace drv
