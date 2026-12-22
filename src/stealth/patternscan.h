#pragma once

// IDA-style byte-pattern scanner that reads through our Reader abstraction,
// so it works whether the live read path is RPM, direct syscall, or the
// driver IOCTL — nothing in this header cares.
//
// Pattern syntax (IDA):
//   "48 8B 05 ?? ?? ?? ?? 48 85 C0 74"
// Each space-separated token is either a hex byte or "?" / "??" for a
// wildcard. The scan returns the absolute address of the FIRST byte of the
// first match in the module's executable section(s), or 0 on no match.
//
// RIP-relative decode helper:
//   resolve_rip32(reader, pattern_hit, dsp_offset, instr_size)
// Reads a signed 32-bit displacement at `pattern_hit + dsp_offset` and
// returns `pattern_hit + instr_size + displacement`. Useful for turning a
// pattern that lands on a `mov reg, [rip+disp32]` into the absolute address
// of the global the instruction references.

#include <cstdint>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "memory/reader.h"

namespace stealth {

struct Pattern {
    std::vector<std::uint8_t> bytes;
    std::vector<bool>         mask;   // true = exact byte, false = wildcard
    bool                      valid{false};

    std::size_t size() const noexcept { return bytes.size(); }
};

// Parses a text pattern. Returns an invalid Pattern (`valid == false`) on
// malformed input. The parser ignores extra whitespace and accepts both
// "?" and "??" as wildcards.
Pattern parse_pattern(std::string_view text);

// Scans `[range_begin, range_begin + range_size)` of the target process for
// the first match of `p`. Reads via `reader` in chunks; chunks are sized
// so a match straddling a boundary is still found. Returns the absolute
// address of the first match, or std::nullopt.
std::optional<std::uintptr_t> scan(const mem::Reader& reader,
                                   std::uintptr_t range_begin,
                                   std::size_t range_size,
                                   const Pattern& p);

// Scans the executable section(s) of a module. `module_base` is the live
// base address; `module_size` is the image size. Returns the first match
// across all PE sections marked IMAGE_SCN_MEM_EXECUTE, or std::nullopt.
std::optional<std::uintptr_t> scan_module_text(const mem::Reader& reader,
                                               std::uintptr_t module_base,
                                               std::size_t module_size,
                                               const Pattern& p);

// Reads a signed int32 at `hit + dsp_offset` and returns
// `hit + instr_size + disp`. Returns std::nullopt on read failure.
std::optional<std::uintptr_t> resolve_rip32(const mem::Reader& reader,
                                            std::uintptr_t hit,
                                            int dsp_offset,
                                            int instr_size);

} // namespace stealth
