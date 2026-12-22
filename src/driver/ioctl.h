#pragma once

// IOCTL contract shared by the usermode client (reader_driver.cpp) and the
// kernel driver (driver/driver_main.c). The two sides include this exact
// file — never two copies that drift.
//
// Device name is NOT a static string here: both sides derive it from a
// session-random 12-char name baked into the driver image at manual-map
// time (the usermode caller writes the name into a known pointer inside
// the mapped driver's .data). This defeats a simple scan for a well-known
// device object name in the object manager.

#include <stdint.h>

#ifdef _KERNEL_MODE
#include <ntifs.h>
#else
#include <windows.h>
#endif

#define WZESP_DEVICE_TYPE 0x8911   // in the user-defined range (0x8000-0xFFFF)

// Input: WzespReadRequest. Output: the read bytes, written into the user
// buffer the caller passes via DeviceIoControl's OutputBuffer. Status is
// NTSTATUS, and Information is the number of bytes actually copied.
#define IOCTL_WZESP_READ   CTL_CODE(WZESP_DEVICE_TYPE, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

// Input: WzespPidRequest with a target image name (NUL-terminated wide).
// Output: WzespPidResponse with the resolved pid and the main module base
// and size. On no match, pid is 0.
#define IOCTL_WZESP_PID    CTL_CODE(WZESP_DEVICE_TYPE, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)

#pragma pack(push, 1)

typedef struct _WzespReadRequest {
    uint32_t pid;              // target pid as returned by IOCTL_WZESP_PID
    uint32_t pad0;
    uint64_t address;          // absolute VA in the target process
    uint32_t size;             // bytes to read (bounded to 1 MiB by the driver)
    uint32_t pad1;
} WzespReadRequest;

typedef struct _WzespPidRequest {
    // NUL-terminated wide image name, e.g. L"cod.exe". Bounded to 63 chars.
    uint16_t image_name[64];
} WzespPidRequest;

typedef struct _WzespPidResponse {
    uint32_t pid;
    uint32_t pad0;
    uint64_t module_base;
    uint64_t module_size;
} WzespPidResponse;

#pragma pack(pop)
