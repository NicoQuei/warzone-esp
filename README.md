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

Three reader backends are available; choose one at configure time:

```powershell
# Dev / testing (ReadProcessMemory + direct syscall — no driver needed)
cmake -S . -B build -A x64
cmake --build build --config Release

# DriversCloud_amd64.sys bypass (physmem + page-table walk, recommended)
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

- **DriversCloud bypass** (DRIVERSCLOUD backend): reads game memory
  purely through physical-memory access + page-table walk. No handle
  to `cod.exe` is ever opened — `OpenProcess`, `NtReadVirtualMemory`,
  and their associated callbacks are never triggered.
- **LSTAR hijack** (DRIVER backend mapper): write, alloc, and call
  into kernel via MSR-based syscall-handler redirect + ROP. Single-
  core affinity pinning, interrupt-safe chain, automatic LSTAR
  restore.

What these measures are and aren't:

They defeat the trivial detection path: string sweeps, IAT scans,
simple inline hooks on ntdll, static window-class signatures, PE
header matches, and handle-creation callbacks. The DRIVERSCLOUD
backend eliminates the entire usermode handle surface. What it does
**not** hide: the DriversCloud device object (signature: device name),
periodic MmMapIoSpace calls from that driver, and our overlay window
in the window manager. Those require additional countermeasures that
depend on the anti-cheat's specific checks at the time of deployment.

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

### DriversCloud_amd64.sys (recommended bypass)

`src/driver/driverscloud.{h,cpp}` is the **concrete** BYOVD primitive
wrapping the CYBELSOFT DriversCloud_amd64.sys WHQL-signed driver.
It exposes physical memory read (MmMapIoSpace, up to 2 MB) and
MSR read/write — enough to build a full kernel R/W primitive:

- **kread**: physical read + 4-level page-table walk (handles
  2 MB / 1 GB large pages). System CR3 found via self-referencing
  PML4 scan over the first 256 MB of physical memory.
- **kwrite / kalloc / kcall**: IA32\_LSTAR hijack. Writes the
  LSTAR MSR to a ROP gadget chain in ntoskrnl, switches RSP to
  a ROP buffer, triggers `syscall`, the chain calls
  memmove / ExAllocatePoolWithTag / target func in ring 0, then
  returns via iretq. `src/driver/lstar_stub.asm` is the
  assembly shim.

`src/memory/reader_driverscloud.cpp` feeds the ESP directly from
physical reads without ever opening a handle to `cod.exe`. Build
with `-DREADER_BACKEND=DRIVERSCLOUD`.

**Loading the driver**: DriversCloud\_amd64.sys is WHQL-signed, so
it loads via `sc create` / `sc start` on any Windows 10/11 machine.
No test signing or manual mapping needed for the vulnerable driver
itself. It is the helper that maps our *own* unsigned driver if
you use the DRIVER backend.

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
    │   └── reader_driverscloud.cpp ← DriversCloud physmem path (recommended)
    ├── dumper/
    │   ├── autodump.{h,cpp}  ← auto offset finder (scans live game memory)
    │   └── dumper_main.cpp   ← standalone dumper exe
    ├── game/               ← structs + sampler + resolver + decrypt hook
    ├── render/             ← transparent overlay + drawing primitives
    ├── features/           ← esp, radar, crosshair
    ├── driver/
    │   ├── ioctl.h         ← IOCTL contract (shared with driver_main.c)
    │   ├── primitive.h     ← abstract kernel primitive
    │   ├── driverscloud.{h,cpp}  ← DriversCloud_amd64.sys concrete primitive
    │   ├── lstar_stub.asm  ← LSTAR hijack syscall shim (MASM x64)
    │   └── mapper.{h,cpp}  ← PE-aware manual mapper over Primitive
    └── stealth/
        ├── xorstr.h        ← compile-time XOR string literals
        ├── imports.h       ← FNV-1a hashed import resolver
        ├── syscall.{h,asm} ← direct NtReadVirtualMemory
        ├── patternscan.{h,cpp} ← AOB + RIP32 decode for live globals
        ├── rand_name.h     ← random window class name
        └── self.h          ← PE header wipe + debug state check
```
