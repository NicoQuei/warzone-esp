#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "driver/primitive.h"

namespace drv {

struct MapResult {
    bool          ok{false};
    std::wstring  error;

    // After a successful map, these name the random device the mapped
    // driver created. The usermode client opens them to IOCTL in.
    std::wstring  random_name;    // e.g. L"aB3kJ9xP7Qr2"
    std::wstring  symlink_path;   // L"\\??\\aB3kJ9xP7Qr2"
};

// Manual-map a .sys image into kernel memory via `prim`.
//
// Steps:
//   1. Parse PE headers of `sys_image`. Compute total SizeOfImage.
//   2. Allocate that many bytes of RWX kernel pool via prim.kalloc.
//   3. Write each section to its VA offset in the allocation
//      via prim.kwrite.
//   4. Resolve the image's import table: for every IAT entry,
//      prim.kread the ntoskrnl export table and patch the IAT slot
//      with the resolved kernel VA. (The mapper gets the ntoskrnl
//      base from NtQuerySystemInformation(SystemModuleInformation).)
//   5. Apply base relocations against the final load VA.
//   6. Generate a random 12-char name and prim.kwrite it into the
//      mapped image's exported `g_device_name` global.
//   7. Build a fake DRIVER_OBJECT on the kernel heap, fill in the
//      fields DriverEntry needs, and prim.kcall into the image's
//      entry point.
//   8. If DriverEntry returns STATUS_SUCCESS, record the random name
//      in MapResult.
//
// This function does NOT touch the vulnerable driver — that's `prim`'s
// responsibility. After this returns, prim.kwrite can optionally zero
// the first page of the mapped image to erase PE headers from memory.
MapResult map_driver(Primitive& prim, const std::vector<std::uint8_t>& sys_image);

// Small helper: generate the session-random device name the mapper will
// patch into g_device_name.
std::wstring random_device_name();

} // namespace drv
