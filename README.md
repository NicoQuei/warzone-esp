# warzone-esp

External, read-only visual ESP overlay for Call of Duty: Warzone.

Architecture: usermode process + transparent click-through overlay
(Direct2D on top of DirectComposition) + background thread sampling the
game at a bounded, jittered rate. All game-build-dependent data lives
in `offsets.ini` next to the exe, overlaid on top of UNKNOWN defaults
in `src/config/offsets.h`. The resolver refuses to run until every
required value is known and the live module size matches the dumped
build.

The bypass half (a self-loaded kernel driver via BYOVD that replaces
the usermode `OpenProcess`/syscall path entirely) is a separate
component; the read interface in `src/memory/reader.cpp` is the
drop-in point.

## Build

Windows 10 ou 11, MSVC 2022, Windows 10 SDK ≥ 10.0.20348.

**Pra quem só quer testar:** siga o `QUICKSTART.md`.

Four reader backends are available; choose one at configure time:

```powershell
# Dev / testing (ReadProcessMemory + direct syscall — no driver needed)
cmake -S . -B build -A x64
cmake --build build --config Release

# Intel iqvw64e.sys bypass (MemCopy + page-table walk, recommended)
cmake -S . -B build -A x64 -DREADER_BACKEND=INTEL_NAL
cmake --build build --config Release

# DriversCloud_amd64.sys bypass (physmem + page-table walk, legacy)
cmake -S . -B build -A x64 -DREADER_BACKEND=DRIVERSCLOUD
cmake --build build --config Release

# Custom kernel driver IOCTL (requires mapper + BYOVD load)
cmake -S . -B build -A x64 -DREADER_BACKEND=DRIVER
cmake --build build --config Release
```

Output: `build/Release/warzone_esp.exe`. The .asm files in
`src/stealth/syscall_stub.asm` and `src/driver/lstar_stub.asm` are
assembled by MASM via the `ASM_MASM` language in `CMakeLists.txt`.

## First run

1. Copy `offsets.ini.template` to `offsets.ini` next to the exe.
2. Fill in every value by following `OFFSETS.md`. Nothing runs until
   each required field is a real value.
3. Transcribe the entity-array decrypt in
   `decrypt_entity_array_ptr()` in `src/game/game.cpp` (IW family uses
   per-session pointer encryption).
4. Start Warzone. Join a match.
5. Launch `warzone_esp.exe`. Overlay appears over the game.

## Hotkeys

- `F7` — toggle ESP visibility
- `F8` — exit

## Features

- Enemy boxes with distance-based sizing (head-bone when bones are
  dumped, approximate box from distance otherwise).
- Vertical health bar left of each box; colour lerps empty→full.
- Player name above box, distance below.
- Optional skeleton (head/neck/chest/pelvis/limbs) when bone offsets
  are filled.
- Draws depth-sorted (far first), so near boxes never hide behind far
  ones.
- 2D radar in the top-right corner — range 150 m default, local
  camera at centre, forward is up.
- Centre crosshair.
- Status line at top-left.

## Not in this build

- No aimbot, triggerbot, or input injection. The overlay is strictly
  a read-only visual tool, which keeps the server-side signal at zero.
- No kernel driver included. `reader.cpp` is the usermode path.

## Stealth measures present

- **Window**: `WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_NOACTIVATE
  | WS_EX_TOOLWINDOW`, topmost, per-pixel alpha via DirectComposition
  + swapchain in `DXGI_ALPHA_MODE_PREMULTIPLIED`. Hidden from Alt+Tab
  and the taskbar.
- **Screenshot resistance**: `WDA_EXCLUDEFROMCAPTURE` on the overlay
  HWND — skipped by PrintWindow, DWM thumbnails and the capture path
  most anti-cheats use (Windows 10 2004+).
- **Window class name**: randomly generated per session, so no static
  signature (`stealth/rand_name.h`).
- **Imports**: sensitive APIs resolved by FNV-1a hash walking the PEB
  and export directory, so the IAT does not contain strings like
  `NtReadVirtualMemory` (`stealth/imports.h`).
- **String literals**: compile-time XOR encryption for sensitive
  strings, round-tripped on use (`stealth/xorstr.h`, use via
  `XORSTR_A("...")` / `XORSTR_W(L"...")`).
- **Syscall path**: direct `syscall` to `NtReadVirtualMemory` with
  the SSN scraped from a live `ntdll` mov-eax stub, bypassing any
  user-mode inline hook on that export (`stealth/syscall.h` +
  `syscall_stub.asm`).
- **Debug check**: PEB `BeingDebugged` + `NtGlobalFlag` sanity check
  at startup; abnormal state exits cleanly.
- **PE header wipe**: DOS + NT headers of our own module zeroed after
  startup, so a memory dump of the process does not expose the usual
  stub.
- **Sampling cadence**: jittered by ±20% to avoid a perfectly periodic
  access pattern on the target's address space.
- **Entity pointer cache**: 2-second TTL so we don't re-decrypt the
  entity-array pointer every frame (reduces reads of the encrypted
  globals from 60 Hz to 0.5 Hz).

- **Intel NAL bypass** (INTEL_NAL backend, recommended): reads game
  memory via kernel MemCopy IOCTL + page-table walk. No handle to
  `cod.exe` is ever opened — `OpenProcess`, `NtReadVirtualMemory`,
  and their associated callbacks are never triggered.
- **DriversCloud bypass** (DRIVERSCLOUD backend, legacy): same approach
  via physical-memory read + LSTAR hijack for kernel calls.
- **NtAddAtom hook** (DRIVER backend mapper): write, alloc, and call
  into kernel by temporarily patching NtAddAtom's first bytes with
  a jmp to the target function. Used by the mapper for loading a
  custom driver.

What these measures are and aren't:

They defeat the trivial detection path: string sweeps, IAT scans,
simple inline hooks on ntdll, static window-class signatures, PE
header matches, and handle-creation callbacks. The INTEL_NAL backend
eliminates the entire usermode handle surface. What it does **not**
hide: the Intel NAL device object (`\\.\Nal`), MemCopy/MapIoSpace
calls from that driver, and our overlay window in the window manager.
Those require additional countermeasures that depend on the
anti-cheat's specific checks at the time of deployment.

## Pattern-based offsets

For globals referenced by RIP-relative instructions (IW's refdef, entity
array, local client index, client-info array) the INI accepts a byte
**pattern** instead of a numeric RVA:

```ini
pat_refdef        = "48 8B 05 ?? ?? ?? ?? 48 85 C0 74"
pat_refdef_disp   = 3    ; where the rel32 lives inside the match
pat_refdef_isize  = 7    ; full instruction size
```

At startup, `src/stealth/patternscan.cpp` scans every executable section
of the live module for the pattern, reads the 32-bit displacement at the
hit, and computes the absolute address. If that address is inside the
module, the corresponding `offsets.*` RVA is overwritten with it. A
failing pattern falls back silently to the numeric value.

Patterns survive any patch that only shuffles struct layout or rebuilds
the exe without touching the instruction around the reference. That's
most minor-version bumps.

## Driver component

### Intel iqvw64e.sys (recommended bypass)

`src/driver/intel_nal.{h,cpp}` is the **concrete** BYOVD primitive
wrapping the Intel Network Adapter Diagnostic Driver (CVE-2015-2291).
Single IOCTL `0x80862007` dispatches on a `case_number` field:

- **kread / kwrite**: MemCopy (case 0x33) directly between kernel
  VA and usermode buffer. No page-table walk needed for kernel
  addresses — the driver runs in the caller's thread context.
- **phys_read**: MapIoSpace (case 0x19) → MemCopy → UnmapIoSpace
  (case 0x1A). Used for page-table walks.
- **kalloc / kcall**: NtAddAtom hook method. Patches NtAddAtom's
  first bytes with `mov rax, target; jmp rax`, calls from usermode,
  restores original bytes. Used by the mapper.

`src/memory/reader_intel.cpp` feeds the ESP via page-table walk +
physical read without ever opening a handle to `cod.exe`. Build
with `-DREADER_BACKEND=INTEL_NAL`.

**Loading the driver**: iqvw64e.sys is signed by Intel Corporation
via VeriSign, so it loads via `sc create` / `sc start` on any
Windows 10/11 machine with Memory Integrity disabled. No test
signing needed.

### DriversCloud_amd64.sys (legacy bypass)

`src/driver/driverscloud.{h,cpp}` is the legacy BYOVD primitive
using the CYBELSOFT DriversCloud driver. Build with
`-DREADER_BACKEND=DRIVERSCLOUD`. Requires `lstar_stub.asm`.

### Custom kernel driver (alternative)

`driver/driver_main.c` is a minimal WDM driver that processes two
IOCTLs: look up a process by image name, and read arbitrary bytes from
it via `MmCopyVirtualMemory`. It's built separately with the WDK.

`src/driver/` also provides:

- `ioctl.h` — the IOCTL contract (shared verbatim with the kernel .c).
- `primitive.h` — abstract kernel-primitive interface (`kread`,
  `kwrite`, `kalloc`, `kcall`).
- `mapper.{h,cpp}` — PE-aware manual mapper on top of `Primitive`.

`src/memory/reader_driver.cpp` is the IOCTL client for the mapped
custom driver. Build with `-DREADER_BACKEND=DRIVER`.

## Project layout

```
warzone-esp/
├── CMakeLists.txt
├── QUICKSTART.md           ← guia rápido em português para testar
├── OFFSETS.md              ← how to find every unknown value
├── offsets.ini.template    ← rename to offsets.ini, fill, deploy
├── setup.bat               ← carrega driver + builda + roda dumper (admin)
├── cleanup.bat             ← remove o driver do sistema
├── README.md
├── driver/
│   ├── driver_main.c       ← kernel driver (WDK, built separately)
│   └── README.md           ← driver build + load notes
└── src/
    ├── main.cpp
    ├── config/
    │   ├── offsets.h       ← defaults (all UNKNOWN) + load_offsets_ini
    │   ├── offsets_ini.cpp ← INI overlay parser
    │   └── settings.h      ← toggles, colors, hotkeys
    ├── math/               ← Vec2/Vec3/Matrix4x4 + world_to_screen
    ├── memory/             ← process + module lookup, validated reader
    │   ├── reader.cpp      ← RPM/syscall path (dev, default)
    │   ├── reader_driver.cpp       ← custom IOCTL path
    │   ├── reader_intel.cpp          ← Intel NAL MemCopy path (recommended)
    │   └── reader_driverscloud.cpp ← DriversCloud physmem path (legacy)
    ├── dumper/
    │   ├── autodump.{h,cpp}  ← auto offset finder (scans live game memory)
    │   └── dumper_main.cpp   ← standalone dumper exe
    ├── game/               ← structs + sampler + resolver + decrypt hook
    ├── render/             ← transparent overlay + drawing primitives
    ├── features/           ← esp, radar, crosshair
    ├── driver/
    │   ├── ioctl.h         ← IOCTL contract (shared with driver_main.c)
    │   ├── primitive.h     ← abstract kernel primitive
    │   ├── intel_nal.{h,cpp}     ← Intel iqvw64e.sys concrete primitive (recommended)
    │   ├── driverscloud.{h,cpp}  ← DriversCloud_amd64.sys concrete primitive (legacy)
    │   ├── lstar_stub.asm  ← LSTAR hijack syscall shim (legacy, MASM x64)
    │   └── mapper.{h,cpp}  ← PE-aware manual mapper over Primitive
    └── stealth/
        ├── xorstr.h        ← compile-time XOR string literals
        ├── imports.h       ← FNV-1a hashed import resolver
        ├── syscall.{h,asm} ← direct NtReadVirtualMemory
        ├── patternscan.{h,cpp} ← AOB + RIP32 decode for live globals
        ├── rand_name.h     ← random window class name
        └── self.h          ← PE header wipe + debug state check
```
