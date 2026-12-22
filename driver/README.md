# warzone-esp kernel driver

Minimal companion driver for `warzone_esp.exe`. Exposes two IOCTLs
(`IOCTL_WZESP_PID`, `IOCTL_WZESP_READ`) over a session-random device
name. All reads flow through `MmCopyVirtualMemory` — the usermode
process never opens a handle on the game.

## Build (WDK)

1. Install the Windows Driver Kit (WDK) matching your Windows SDK.
2. Create a new project in Visual Studio: `WDM Empty Driver`.
3. Replace the stub `.c` with `driver_main.c` here.
4. Add the include path `../src` so `../src/driver/ioctl.h` resolves.
5. Build x64 Release. Output is `warzone_esp_drv.sys`.

The resulting `.sys` is unsigned. Three ways to load it into kernel:

### A. Test signing (development)
```
bcdedit /set testsigning on
sc create warzesp type= kernel binPath= C:\path\to\warzone_esp_drv.sys
sc start warzesp
```
Test Mode watermark appears on the desktop. **Does not bypass RICOCHET**;
this is for iterating on the driver code against a dummy target.

### B. Manual map via BYOVD (production)
The `src/driver/mapper.cpp` in the parent project is a framework for
loading an unsigned driver into kernel via a signed-but-vulnerable
driver. The mapper exports an abstract `Primitive` interface — implement
it against whichever vulnerable driver is still loading on your system
this week. No specific vulnerable driver is bundled; the current
Microsoft Vulnerable Driver Blocklist takes care of the obvious
candidates.

The mapper patches `g_device_name` with a random 12-char string before
calling `DriverEntry`, and tells the usermode client which name to open.

### C. DSE disable via kernel R/W (advanced)
If your primitive gives arbitrary kernel write, flip `g_CiOptions` on
`ci.dll` to 0, load normally via `sc`, flip back. Fragile; survives
until the next reboot of the game session.

## IOCTL contract

See `../src/driver/ioctl.h`. Request/response structs are packed, stable,
and shared verbatim between kernel and user.
