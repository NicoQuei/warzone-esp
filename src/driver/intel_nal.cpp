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
    free_phys_window();
    if (dev_ != INVALID_HANDLE_VALUE) CloseHandle(dev_);
}

const char* IntelNalPrimitive::name() const {
    return "Intel iqvw64e / PTE-remap";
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
IntelNalPrimitive::get_phys_addr(std::uint64_t va) {
#ifdef _WIN32
    if (dev_ == INVALID_HANDLE_VALUE) return std::nullopt;

    GetPhysAddrBuffer buf{};
    buf.case_number         = nal::CASE_GET_PHYS_ADDR;
    buf.address_to_translate = va;

    DWORD returned = 0;
    if (!DeviceIoControl(dev_, nal::IOCTL_CODE,
                         &buf, sizeof(buf),
                         &buf, sizeof(buf),
                         &returned, nullptr))
        return std::nullopt;

    if (!buf.return_physical_address) return std::nullopt;
    return buf.return_physical_address;
#else
    return std::nullopt;
#endif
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

// ============================================================================
// PTE remapping — physical memory read without MapIoSpace
// ============================================================================

bool IntelNalPrimitive::find_pte_base() {
#ifdef _WIN32
    // Scan ntoskrnl .text for MiGetPteAddress pattern:
    //   48 C1 E8 09    shr rax, 9        (or E9 09 for rcx)
    //   48 B9 xx*8     mov rcx, PTE_BASE (or 48 B8 for rax)
    //
    // The 8-byte immediate is PTE_BASE (a canonical kernel address).

    // Read PE header to find .text section
    std::uint8_t pe_hdr[0x1000];
    if (!kread(nt_base_, pe_hdr, sizeof(pe_hdr))) {
        wprintf(L"[NAL]  find_pte_base: cannot read ntoskrnl PE header\n");
        return false;
    }

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(pe_hdr);
    auto* nt  = reinterpret_cast<IMAGE_NT_HEADERS64*>(pe_hdr + dos->e_lfanew);
    auto* sec = IMAGE_FIRST_SECTION(nt);
    std::uint32_t text_rva = 0, text_size = 0;
    for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (std::memcmp(sec[i].Name, ".text", 5) == 0) {
            text_rva  = sec[i].VirtualAddress;
            text_size = sec[i].SizeOfRawData;
            break;
        }
    }
    if (!text_rva) {
        wprintf(L"[NAL]  find_pte_base: .text section not found\n");
        return false;
    }

    // Scan first 1MB of .text (MiGetPteAddress is typically near the start)
    std::uint32_t scan_size = (std::min)(text_size, 0x100000u);
    std::vector<std::uint8_t> code(scan_size);
    if (!kread(nt_base_ + text_rva, code.data(), scan_size)) {
        wprintf(L"[NAL]  find_pte_base: cannot read .text section\n");
        return false;
    }

    for (std::uint32_t i = 0; i + 16 < scan_size; ++i) {
        // Look for: shr rax/rcx, 9
        if (code[i] != 0x48) continue;
        if (code[i+1] != 0xC1) continue;
        if (code[i+2] != 0xE8 && code[i+2] != 0xE9) continue;
        if (code[i+3] != 0x09) continue;

        // Search ahead for mov rcx/rax, imm64 within next 20 bytes
        for (std::uint32_t j = i + 4; j < i + 24 && j + 10 < scan_size; ++j) {
            if (code[j] != 0x48) continue;
            if (code[j+1] != 0xB8 && code[j+1] != 0xB9) continue;

            std::uint64_t candidate = 0;
            std::memcpy(&candidate, &code[j+2], 8);

            // PTE_BASE is a canonical kernel address (0xFFFF8...)
            if ((candidate >> 47) != 0x1FFFF) continue;
            // PTE_BASE is page-aligned
            if (candidate & 0xFFF) continue;

            wprintf(L"[NAL]  PTE_BASE = 0x%llX (found at .text+0x%X)\n",
                    (unsigned long long)candidate, i);
            pte_base_ = candidate;
            return true;
        }
    }

    wprintf(L"[NAL]  find_pte_base: pattern not found in first %u bytes of .text\n", scan_size);
    return false;
#else
    return false;
#endif
}

bool IntelNalPrimitive::init_phys_window() {
#ifdef _WIN32
    // Allocate window pages for PTE remapping
    window_base_ = static_cast<std::uint8_t*>(
        VirtualAlloc(nullptr, kWindowCount * 0x1000,
                     MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!window_base_) {
        wprintf(L"[NAL]  init_phys_window: VirtualAlloc failed\n");
        return false;
    }

    // Touch every page to force physical backing
    for (std::uint32_t i = 0; i < kWindowCount; ++i) {
        volatile auto* p = window_base_ + i * 0x1000;
        *p = 0;
    }

    // Lock pages in RAM so they don't get paged out
    if (!VirtualLock(window_base_, kWindowCount * 0x1000)) {
        wprintf(L"[NAL]  init_phys_window: VirtualLock failed (err=%u), continuing...\n",
                GetLastError());
        // Not fatal — pages might still work
    }

    // Allocate storage for original PTEs
    window_orig_ptes_ = new std::uint64_t[kWindowCount]{};

    // Read and cache original PTEs
    for (std::uint32_t i = 0; i < kWindowCount; ++i) {
        std::uint64_t va = reinterpret_cast<std::uint64_t>(window_base_ + i * 0x1000);
        std::uint64_t pte_va = pte_base_ + ((va >> 12) << 3);
        if (!kread(pte_va, &window_orig_ptes_[i], 8)) {
            wprintf(L"[NAL]  init_phys_window: cannot read PTE for window page %u (pte_va=0x%llX)\n",
                    i, (unsigned long long)pte_va);
            free_phys_window();
            return false;
        }
    }

    window_idx_ = 0;
    wprintf(L"[NAL]  PTE window: %u pages at 0x%llX\n",
            kWindowCount, (unsigned long long)(std::uintptr_t)window_base_);
    return true;
#else
    return false;
#endif
}

void IntelNalPrimitive::free_phys_window() {
#ifdef _WIN32
    if (window_base_) {
        // Restore all used PTEs before freeing
        if (window_orig_ptes_) {
            for (std::uint32_t i = 0; i < window_idx_ && i < kWindowCount; ++i) {
                std::uint64_t va = reinterpret_cast<std::uint64_t>(window_base_ + i * 0x1000);
                std::uint64_t pte_va = pte_base_ + ((va >> 12) << 3);
                kwrite(pte_va, &window_orig_ptes_[i], 8);
            }
        }
        VirtualUnlock(window_base_, kWindowCount * 0x1000);
        VirtualFree(window_base_, 0, MEM_RELEASE);
        window_base_ = nullptr;
    }
    delete[] window_orig_ptes_;
    window_orig_ptes_ = nullptr;
    window_idx_ = 0;
#endif
}

bool IntelNalPrimitive::phys_read_pte(std::uint64_t pa, void* out, std::size_t n) {
#ifdef _WIN32
    if (!window_base_ || !pte_base_ || !window_orig_ptes_) return false;
    if (n > 0x1000) return false;

    // If all window pages consumed, reallocate
    if (window_idx_ >= kWindowCount) {
        free_phys_window();
        if (!init_phys_window()) return false;
    }

    std::uint32_t idx = window_idx_++;
    std::uint64_t window_va = reinterpret_cast<std::uint64_t>(window_base_ + idx * 0x1000);
    std::uint64_t pte_va = pte_base_ + ((window_va >> 12) << 3);
    std::uint64_t orig_pte = window_orig_ptes_[idx];

    // Build new PTE: keep original flags, change PFN to target
    std::uint64_t target_pfn = pa >> 12;
    constexpr std::uint64_t PFN_MASK = 0x000F'FFFF'FFFF'F000ULL;
    std::uint64_t new_pte = (orig_pte & ~PFN_MASK) | (target_pfn << 12);
    // Ensure Present + Accessed + Write bits are set
    new_pte |= 0x63; // Present(1) + Write(2) + Accessed(0x20) + Dirty(0x40)

    // Write modified PTE
    if (!kwrite(pte_va, &new_pte, 8)) {
        // Restore original PTE
        kwrite(pte_va, &orig_pte, 8);
        return false;
    }

    // Read target physical page via kernel-mode MemCopy.
    // The kernel (different PCID from usermode) has no TLB entry for this
    // window VA, so the hardware page walker loads our modified PTE.
    std::uint32_t page_offset = static_cast<std::uint32_t>(pa & 0xFFF);
    bool ok = mem_copy(reinterpret_cast<std::uint64_t>(out),
                       window_va + page_offset, n);

    // Restore original PTE
    kwrite(pte_va, &orig_pte, 8);

    return ok;
#else
    return false;
#endif
}

// phys_read: try PTE remapping first, fall back to MapIoSpace
bool IntelNalPrimitive::phys_read(std::uint64_t pa, void* out, std::size_t n) {
    if (!n || n > 0x200000) return false;

    // Handle reads that cross page boundaries
    auto* dst = static_cast<std::uint8_t*>(out);
    std::size_t done = 0;
    while (done < n) {
        std::size_t page_remain = 0x1000 - ((pa + done) & 0xFFF);
        std::size_t chunk = (std::min)(n - done, page_remain);

        if (pte_base_) {
            if (!phys_read_pte(pa + done, dst + done, chunk))
                return false;
        } else {
            // Legacy MapIoSpace fallback
            auto mapped = map_io_space(pa + done, static_cast<std::uint32_t>(chunk));
            if (!mapped) return false;
            bool ok = mem_copy(reinterpret_cast<std::uint64_t>(dst + done), *mapped, chunk);
            unmap_io_space(*mapped, static_cast<std::uint32_t>(chunk));
            if (!ok) return false;
        }
        done += chunk;
    }
    return true;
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
    wprintf(L"[NAL]  PID=4 nao encontrado no scan 0x080-0x900\n");
    return false;
}

// ============================================================================
// NtAddAtom hook — call a kernel function from usermode
// ============================================================================

bool IntelNalPrimitive::hook_atom(std::uintptr_t target) {
    if (!nt_add_atom_) return false;

    if (!kread(nt_add_atom_, atom_orig_, sizeof(atom_orig_)))
        return false;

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

    // Find PTE_BASE from ntoskrnl for PTE remapping
    if (!find_pte_base()) {
        wprintf(L"[NAL]  PTE_BASE nao encontrado, tentando MapIoSpace...\n");
        // Try legacy MapIoSpace as fallback
        std::uint64_t test_pa = 0;
        if (kread(system_eproc_ + kDirTableOff, &test_pa, 8) && test_pa) {
            test_pa &= ~0xFULL;
            std::uint64_t test_val = 0;
            if (!phys_read(test_pa, &test_val, 8)) {
                err_ = L"Nao conseguiu ler memoria fisica. PTE_BASE nao encontrado e MapIoSpace falhou.";
                return false;
            }
            wprintf(L"[NAL]  MapIoSpace fallback OK\n");
        }
    } else {
        // Initialize PTE window pages
        if (!init_phys_window()) {
            err_ = L"Falha ao inicializar janela PTE para leitura fisica.";
            return false;
        }

        // Verify PTE remapping works
        std::uint64_t test_pa = 0;
        if (kread(system_eproc_ + kDirTableOff, &test_pa, 8) && test_pa) {
            test_pa &= ~0xFULL;
            std::uint64_t test_val = 0;
            if (!phys_read(test_pa, &test_val, 8)) {
                wprintf(L"[NAL]  PTE remap phys_read FALHOU, tentando MapIoSpace...\n");
                // Fall back to MapIoSpace
                free_phys_window();
                pte_base_ = 0;
                auto mapped = map_io_space(test_pa, 8);
                if (!mapped) {
                    err_ = L"Nenhum metodo de leitura fisica funcionou.";
                    return false;
                }
                bool ok = mem_copy(reinterpret_cast<std::uint64_t>(&test_val), *mapped, 8);
                unmap_io_space(*mapped, 8);
                if (!ok) {
                    err_ = L"Nenhum metodo de leitura fisica funcionou.";
                    return false;
                }
                wprintf(L"[NAL]  MapIoSpace fallback OK\n");
            } else {
                wprintf(L"[NAL]  PTE remap phys_read OK (val=0x%llX)\n",
                        (unsigned long long)test_val);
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
            // Try UserDirectoryTableBase first (offset 0x280)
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

            auto cr3 = get_process_cr3(pid);
            if (!cr3) break;

            // Helper to validate PEB: read PEB.ImageBaseAddress (+0x10), check MZ
            auto validate_peb = [&](std::uint64_t peb_va) -> bool {
                if (peb_va < 0x10000 || peb_va > 0x7FFFFFFFFFFFULL) return false;
                if (peb_va & 0xFFF) return false;
                std::uint64_t img_base = 0;
                if (!read_process_memory(pid, peb_va + 0x10, &img_base, 8)) return false;
                if (img_base < 0x10000 || img_base > 0x7FFFFFFFFFFFULL) return false;
                std::uint16_t mz = 0;
                if (!read_process_memory(pid, img_base, &mz, 2)) return false;
                return mz == 0x5A4D;
            };

            // Try known EPROCESS PEB offsets for Windows 11 24H2 first
            constexpr std::uint32_t known_peb_offsets[] = {
                0x550, 0x548, 0x558, 0x3F8, 0x3E8, 0x560,
            };
            for (auto off : known_peb_offsets) {
                std::uint64_t val = 0;
                if (kread(eproc + off, &val, 8) && validate_peb(val)) {
                    wprintf(L"[NAL]  PEB at known offset +0x%X = 0x%llX (validated)\n",
                            off, (unsigned long long)val);
                    return val;
                }
            }

            // Fallback: brute-force scan EPROCESS, collect ALL valid candidates
            constexpr std::uint32_t kScanStart = 0x200;
            constexpr std::uint32_t kScanSize  = 0xA00;
            std::uint8_t buf[kScanSize]{};
            if (!kread(eproc + kScanStart, buf, sizeof(buf))) {
                wprintf(L"[NAL]  EPROCESS read failed\n");
                break;
            }

            std::uint64_t best_peb = 0;
            std::uint32_t best_off = 0;
            int candidates = 0;
            for (std::uint32_t off = 0; off < kScanSize; off += 8) {
                std::uint64_t val = 0;
                std::memcpy(&val, buf + off, 8);
                if (validate_peb(val)) {
                    wprintf(L"[NAL]  PEB candidate at +0x%X = 0x%llX\n",
                            kScanStart + off, (unsigned long long)val);
                    // Prefer higher offset (PEB is typically after other fields)
                    best_peb = val;
                    best_off = kScanStart + off;
                    ++candidates;
                }
            }
            if (best_peb) {
                wprintf(L"[NAL]  Using PEB at +0x%X = 0x%llX (%d candidates found)\n",
                        best_off, (unsigned long long)best_peb, candidates);
                return best_peb;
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
