#pragma once

#include <cstdint>
#include <string>

// =============================================================================
//                                   OFFSETS
// =============================================================================
//
// Every value in this file is BUILD-DEPENDENT and MUST be re-dumped against
// the exact Warzone build you intend to run against. The sentinel
// `OFFSET_UNKNOWN` marks any field that has not been verified on the current
// build. The resolver refuses to run while any required field is UNKNOWN.
//
// Fill them in by following OFFSETS.md. Do NOT paste values from a random
// pastebin: the IW engine reshuffles layout and re-keys pointer encryption
// every patch.
//
// Record the build you dumped against in BUILD_TAG, so a mismatch at runtime
// is caught by the resolver, not by you after a confusing afternoon.
//
// Nothing in this file is "current" until you write it in from a real dump
// and check in the game that the resolver passes its self-tests.
//
// =============================================================================

namespace cfg {

inline constexpr std::uintptr_t OFFSET_UNKNOWN = static_cast<std::uintptr_t>(-1);

struct BuildTag {
    // Human-readable build identifier, e.g. L"Warzone 1.X.Y.Z (steam, YYYY-MM-DD)".
    // The resolver prints this on startup so a stale config is obvious.
    const wchar_t* label;
    // The main module's SizeOfImage as seen in PE headers. The resolver
    // refuses to run if the live module reports a different size. This is a
    // cheap sanity check — not a security measure.
    std::size_t    expected_module_size;
};

// A Pattern entry gives three fields — pattern, dsp_offset, instr_size —
// that together yield an absolute address at runtime via
// stealth::scan_module_text + resolve_rip32. If the pattern is empty the
// numeric field alone is used. Patterns survive minor patches, numeric
// offsets don't; prefer patterns for refdef and entity_array.
struct PatternRef {
    std::string pattern;      // IDA syntax, "48 8B 05 ?? ?? ?? ?? ..."
    int         dsp_offset{3};// where the rel32 lives inside the match
    int         instr_size{7};// size of the full instruction
};

struct Offsets {
    BuildTag build;

    // ---- Client module (where the offsets below are rooted). -------------
    // Typically the main EXE itself for IW-family titles. Set to L"cod.exe"
    // in settings.h unless you've confirmed another module.
    // Nothing to fill here — the module name lives in Settings.

    // ---- Refdef / camera. ------------------------------------------------
    // RVA, from the client module base, of a struct containing the current
    // view-projection matrix and viewport.
    std::uintptr_t refdef;                  // RVA
    std::uintptr_t refdef_view_matrix;      // offset inside refdef, row-major float[16]
    std::uintptr_t refdef_fov;              // offset inside refdef, float
    std::uintptr_t refdef_width;            // offset inside refdef, int (pixels)
    std::uintptr_t refdef_height;           // offset inside refdef, int (pixels)

    // ---- Local player. ---------------------------------------------------
    // RVA of the local client index (int). Used to skip self when iterating
    // entities, and to resolve the local team for enemy filtering.
    std::uintptr_t local_client_index;      // RVA

    // ---- Client info array (names, team ids, etc). -----------------------
    std::uintptr_t client_info_array;       // RVA
    std::uintptr_t client_info_stride;      // bytes per entry
    std::uintptr_t client_info_name;        // offset inside entry, char[]
    std::uintptr_t client_info_team;        // offset inside entry, int
    std::uintptr_t client_info_valid;       // offset inside entry, int/byte
    std::size_t    client_info_name_size;   // bytes

    // ---- Entity (centity_t) list. ----------------------------------------
    // IW-family titles usually store entities as a packed array with a fixed
    // stride, indexed by client number for players.
    std::uintptr_t entity_array;            // RVA (or RVA of an encrypted pointer, see entity_array_encrypted)
    bool           entity_array_encrypted;  // true if a decrypt pass is required (see game.cpp)
    std::uintptr_t entity_stride;           // bytes per entity
    std::uintptr_t entity_max_count;        // array capacity (bounded iteration)

    // Fields inside one entity entry:
    std::uintptr_t entity_pos;              // Vec3 world position
    std::uintptr_t entity_team;             // int
    std::uintptr_t entity_health;           // int
    std::uintptr_t entity_max_health;       // int
    std::uintptr_t entity_valid;            // int / byte — alive + in-use flag
    std::uintptr_t entity_dead;             // int / byte — dead flag (0 = alive)
    std::uintptr_t entity_client_num;       // int — index into client_info_array

    // ---- Bone / skeleton. ------------------------------------------------
    // Optional — the ESP works without these (box + name + distance + hp).
    // Fill them in only if you want a skeleton drawn.
    std::uintptr_t entity_bone_base;        // offset inside entity to bone matrix array
    std::uintptr_t bone_stride;             // bytes per bone matrix
    std::uintptr_t bone_count;              // bones per entity (bounded iteration)
    std::uintptr_t bone_pos_in_matrix;      // offset inside one bone matrix to Vec3 world pos
    // Named bone indices for a skeleton draw. These are game-specific and
    // UNKNOWN until you confirm them by scrubbing the matrix array live.
    int            bone_head;
    int            bone_neck;
    int            bone_chest;
    int            bone_pelvis;
    int            bone_shoulder_l;
    int            bone_shoulder_r;
    int            bone_elbow_l;
    int            bone_elbow_r;
    int            bone_hand_l;
    int            bone_hand_r;
    int            bone_knee_l;
    int            bone_knee_r;
    int            bone_foot_l;
    int            bone_foot_r;

    // ---- Patterns (preferred over numeric for globals). ------------------
    // Each pattern that resolves at startup overrides the corresponding
    // numeric field. Patterns that fail to resolve fall back to the
    // numeric value.
    PatternRef     pat_refdef;
    PatternRef     pat_entity_array;
    PatternRef     pat_local_client_index;
    PatternRef     pat_client_info_array;
};

// Header defaults for every field. They start UNKNOWN so a half-filled
// config can't accidentally run against live memory. The INI loader at
// startup overlays user-supplied values on top of these; whatever remains
// UNKNOWN gates the resolver.
inline Offsets kOffsetsDefault = {
    {
        /*.label                */ L"UNKNOWN BUILD — fill offsets.ini",
        /*.expected_module_size */ 0,
    },

    OFFSET_UNKNOWN, // refdef
    OFFSET_UNKNOWN, // refdef_view_matrix
    OFFSET_UNKNOWN, // refdef_fov
    OFFSET_UNKNOWN, // refdef_width
    OFFSET_UNKNOWN, // refdef_height

    OFFSET_UNKNOWN, // local_client_index

    OFFSET_UNKNOWN, // client_info_array
    OFFSET_UNKNOWN, // client_info_stride
    OFFSET_UNKNOWN, // client_info_name
    OFFSET_UNKNOWN, // client_info_team
    OFFSET_UNKNOWN, // client_info_valid
    32,             // client_info_name_size

    OFFSET_UNKNOWN, // entity_array
    true,           // entity_array_encrypted
    OFFSET_UNKNOWN, // entity_stride
    200,            // entity_max_count

    OFFSET_UNKNOWN, // entity_pos
    OFFSET_UNKNOWN, // entity_team
    OFFSET_UNKNOWN, // entity_health
    OFFSET_UNKNOWN, // entity_max_health
    OFFSET_UNKNOWN, // entity_valid
    OFFSET_UNKNOWN, // entity_dead
    OFFSET_UNKNOWN, // entity_client_num

    OFFSET_UNKNOWN, // entity_bone_base
    OFFSET_UNKNOWN, // bone_stride
    0,              // bone_count
    OFFSET_UNKNOWN, // bone_pos_in_matrix
    -1, -1, -1, -1, // head, neck, chest, pelvis
    -1, -1,         // shoulder l/r
    -1, -1,         // elbow l/r
    -1, -1,         // hand l/r
    -1, -1,         // knee l/r
    -1, -1,         // foot l/r
    {},             // pat_refdef
    {},             // pat_entity_array
    {},             // pat_local_client_index
    {},             // pat_client_info_array
};

// Mutable, overlaid by load_offsets_ini() at startup. All reads throughout
// the project go through offsets().
inline Offsets& offsets() noexcept { return kOffsetsDefault; }

inline constexpr bool is_known(std::uintptr_t v) noexcept {
    return v != OFFSET_UNKNOWN;
}

// Overlays `offsets.ini` (next to the exe) on top of kOffsetsDefault.
// Format: `key = 0xNNN` per line, `#` for comments, `[section]` ignored.
// Unknown keys are ignored (forward-compatible). Returns the number of
// fields written.
std::size_t load_offsets_ini(const wchar_t* ini_path);

} // namespace cfg
