#include "stealth/patternscan.h"

#include <algorithm>
#include <cctype>

#include <windows.h>

namespace stealth {
namespace {

int hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + c - 'a';
    if (c >= 'A' && c <= 'F') return 10 + c - 'A';
    return -1;
}

} // namespace

Pattern parse_pattern(std::string_view text) {
    Pattern p;
    std::size_t i = 0;
    while (i < text.size()) {
        while (i < text.size() && std::isspace(static_cast<unsigned char>(text[i]))) ++i;
        if (i >= text.size()) break;

        if (text[i] == '?') {
            p.bytes.push_back(0);
            p.mask.push_back(false);
            ++i;
            if (i < text.size() && text[i] == '?') ++i;
            continue;
        }
        if (i + 1 >= text.size()) return {}; // half byte
        int hi = hex_nibble(text[i]);
        int lo = hex_nibble(text[i + 1]);
        if (hi < 0 || lo < 0) return {};
        p.bytes.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
        p.mask.push_back(true);
        i += 2;
    }
    if (p.bytes.empty()) return {};
    p.valid = true;
    return p;
}

std::optional<std::uintptr_t> scan(const mem::Reader& reader,
                                   std::uintptr_t range_begin,
                                   std::size_t range_size,
                                   const Pattern& p) {
    if (!p.valid || p.bytes.empty() || p.size() > range_size) return std::nullopt;

    constexpr std::size_t kChunk = 0x10000; // 64 KB
    std::vector<std::uint8_t> buf;
    buf.resize(kChunk + p.size()); // tail overlap so matches across boundaries are found

    std::size_t pos = 0;
    while (pos + p.size() <= range_size) {
        const std::size_t want = std::min<std::size_t>(buf.size(), range_size - pos);
        if (!reader.read_bytes(range_begin + pos, buf.data(), want)) {
            // Skip unreadable region.
            pos += kChunk;
            continue;
        }

        const std::size_t end = want - p.size();
        for (std::size_t j = 0; j <= end; ++j) {
            bool match = true;
            for (std::size_t k = 0; k < p.size(); ++k) {
                if (p.mask[k] && buf[j + k] != p.bytes[k]) { match = false; break; }
            }
            if (match) return range_begin + pos + j;
        }

        // Advance by chunk - overlap, so a pattern straddling the chunk end
        // is caught in the next iteration.
        pos += (want >= p.size()) ? (want - p.size() + 1) : want;
        if (pos >= range_size) break;
    }
    return std::nullopt;
}

std::optional<std::uintptr_t> scan_module_text(const mem::Reader& reader,
                                               std::uintptr_t module_base,
                                               std::size_t module_size,
                                               const Pattern& p) {
    // Read the PE headers from the live module so we iterate its actual
    // sections instead of scanning the entire image including .rdata.
    IMAGE_DOS_HEADER dos{};
    if (!reader.read_bytes(module_base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        // Fall back to scanning the whole image.
        return scan(reader, module_base, module_size, p);
    }
    IMAGE_NT_HEADERS64 nt{};
    if (!reader.read_bytes(module_base + dos.e_lfanew, &nt, sizeof(nt))
        || nt.Signature != IMAGE_NT_SIGNATURE) {
        return scan(reader, module_base, module_size, p);
    }

    const std::uintptr_t sec_off = static_cast<std::uintptr_t>(dos.e_lfanew)
                                 + offsetof(IMAGE_NT_HEADERS64, OptionalHeader)
                                 + nt.FileHeader.SizeOfOptionalHeader;
    for (WORD i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER sh{};
        const auto sh_addr = module_base + sec_off + i * sizeof(sh);
        if (!reader.read_bytes(sh_addr, &sh, sizeof(sh))) continue;
        if (!(sh.Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;

        const std::uintptr_t sec_base = module_base + sh.VirtualAddress;
        const std::size_t    sec_size = sh.Misc.VirtualSize;
        if (auto hit = scan(reader, sec_base, sec_size, p)) return hit;
    }
    return std::nullopt;
}

std::optional<std::uintptr_t> resolve_rip32(const mem::Reader& reader,
                                            std::uintptr_t hit,
                                            int dsp_offset,
                                            int instr_size) {
    auto disp = reader.read<std::int32_t>(hit + dsp_offset);
    if (!disp) return std::nullopt;
    return hit + static_cast<std::uintptr_t>(instr_size) + static_cast<std::intptr_t>(*disp);
}

} // namespace stealth
