#pragma once
// autodump.h — automatic offset discovery for IW engine (Warzone)
// Runs alongside the live game, reads memory via DriversCloud,
// outputs a filled offsets.ini.

#include <cstdint>
#include <string>
#include <vector>
#include <optional>
#include <functional>

struct FoundOffset {
    std::string name;
    uint64_t    value;        // RVA from module base
    std::string pattern;      // the byte pattern that matched (for INI pat_ lines)
    int         disp_offset;  // displacement offset within pattern
    int         isize;        // instruction size for RIP-relative resolve
    int         confidence;   // 0-100
    std::string note;
};

struct FoundField {
    std::string name;
    uint32_t    offset;       // offset within entity struct
    int         confidence;
    std::string note;
};

struct DumpResult {
    bool     success;
    uint64_t module_base;
    uint32_t module_size;

    std::vector<FoundOffset> globals;
    std::vector<FoundField>  entity_fields;
    uint32_t entity_stride;   // guessed entity struct size

    std::string decrypt_hint; // description of what was found for decrypt
    std::string decrypt_code; // best-effort C++ for decrypt_entity_array_ptr

    std::string warnings;
};

// Run the full auto-dump against a live cod.exe process.
// Requires DriversCloud driver loaded.
DumpResult run_autodump(uint32_t pid);

// Write results to offsets.ini format
bool write_offsets_ini(const DumpResult& r, const std::string& path);
