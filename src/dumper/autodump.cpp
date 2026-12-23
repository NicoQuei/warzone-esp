// autodump.cpp — automatic offset discovery for IW engine (Warzone)
//
// Strategy:
//   1. Find cod.exe module base + size via toolhelp snapshot
//   2. Read .text section via DriversCloud physical reads
//   3. Scan for RIP-relative mov patterns → candidate global pointers
//   4. Validate each candidate (refdef = has view matrix, entity = has array)
//   5. Profile entity struct fields (health, pos, team, name, etc.)
//   6. Try to extract entity-array decrypt by disassembling access code
//   7. Output offsets.ini

#ifdef _WIN32

#include "autodump.h"
#include "../driver/intel_nal.h"
#include <Windows.h>
#include <TlHelp32.h>
#include <Psapi.h>
#include <cstdio>
#include <cstring>
#include <cmath>
#include <algorithm>
#include <memory>
#include <sstream>
#include <fstream>
#include <set>

// ----------------------------------------------------------------
// helpers
// ----------------------------------------------------------------

static std::unique_ptr<drv::IntelNalPrimitive> g_dc;
static uint64_t g_mod_base = 0;
static uint32_t g_mod_size = 0;
static uint32_t g_target_pid = 0;

static bool rpm(uint64_t va, void* out, size_t n) {
    return g_dc->read_process_memory(g_target_pid, va, out, n);
}

template<typename T>
static std::optional<T> rpm_val(uint64_t va) {
    T v{};
    if (!rpm(va, &v, sizeof(T))) return std::nullopt;
    return v;
}

static bool is_kernel_ptr(uint64_t v) {
    return (v >> 48) == 0xFFFF;
}

static bool is_user_ptr(uint64_t v) {
    return v > 0x10000 && v < 0x7FFF'FFFF'FFFFULL;
}

// ----------------------------------------------------------------
// find cod.exe module via toolhelp
// ----------------------------------------------------------------

struct ModInfo { uint64_t base; uint32_t size; };

static std::optional<ModInfo> find_module(uint32_t pid) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return std::nullopt;

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (!Module32FirstW(snap, &me)) { CloseHandle(snap); return std::nullopt; }

    // first module is the exe itself
    ModInfo mi{ (uint64_t)me.modBaseAddr, me.modBaseSize };
    CloseHandle(snap);
    return mi;
}

static uint32_t find_pid(const wchar_t* name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (!Process32FirstW(snap, &pe)) { CloseHandle(snap); return 0; }
    do {
        if (_wcsicmp(pe.szExeFile, name) == 0) {
            CloseHandle(snap);
            return pe.th32ProcessID;
        }
    } while (Process32NextW(snap, &pe));
    CloseHandle(snap);
    return 0;
}

// ----------------------------------------------------------------
// PE parsing helpers (read from target process)
// ----------------------------------------------------------------

struct SectionInfo {
    uint32_t rva;
    uint32_t vsize;
    uint32_t characteristics;
    char     name[9];
};

static std::vector<SectionInfo> read_sections(uint64_t base) {
    std::vector<SectionInfo> out;
    IMAGE_DOS_HEADER dos{};
    if (!rpm(base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) return out;

    IMAGE_NT_HEADERS64 nt{};
    if (!rpm(base + dos.e_lfanew, &nt, sizeof(nt))) return out;
    if (nt.Signature != IMAGE_NT_SIGNATURE) return out;

    uint64_t sec_addr = base + dos.e_lfanew + sizeof(DWORD)
        + sizeof(IMAGE_FILE_HEADER) + nt.FileHeader.SizeOfOptionalHeader;

    for (WORD i = 0; i < nt.FileHeader.NumberOfSections; i++) {
        IMAGE_SECTION_HEADER sh{};
        if (!rpm(sec_addr + i * sizeof(sh), &sh, sizeof(sh))) break;
        SectionInfo si{};
        si.rva = sh.VirtualAddress;
        si.vsize = sh.Misc.VirtualSize;
        si.characteristics = sh.Characteristics;
        memcpy(si.name, sh.Name, 8);
        si.name[8] = 0;
        out.push_back(si);
    }
    return out;
}

// ----------------------------------------------------------------
// pattern scanning in target process
// ----------------------------------------------------------------

struct PatternHit {
    uint64_t address;        // VA of the start of the match
    uint64_t resolved_va;    // the target address (RIP + disp32 + isize)
    uint64_t resolved_rva;   // resolved_va - module_base
};

// Scan for a RIP-relative MOV: 48 8B [05-3D] ?? ?? ?? ??
// Returns all hits with resolved addresses inside the module
static std::vector<PatternHit> scan_rip_mov(
    const uint8_t* text, size_t text_size, uint64_t text_va)
{
    std::vector<PatternHit> hits;
    if (text_size < 7) return hits;

    for (size_t i = 0; i + 7 <= text_size; i++) {
        // REX.W prefix
        if (text[i] != 0x48) continue;
        // MOV r64, [rip+disp32]  =>  8B /r  with mod=00, r/m=101 (RIP)
        if (text[i+1] != 0x8B) continue;
        uint8_t modrm = text[i+2];
        if ((modrm & 0xC7) != 0x05) continue; // mod=00, r/m=101

        int32_t disp = *(int32_t*)&text[i+3];
        uint64_t instr_va = text_va + i;
        uint64_t target = instr_va + 7 + disp; // isize = 7

        // must resolve inside the module
        if (target < g_mod_base || target >= g_mod_base + g_mod_size)
            continue;

        hits.push_back({ instr_va, target, target - g_mod_base });
    }
    return hits;
}

// ----------------------------------------------------------------
// refdef validation
// ----------------------------------------------------------------

// A valid view-projection matrix has:
//  - at least some values in [-2, 2] (rotation/scale)
//  - at least some values outside [-0.001, 0.001] (not all zero)
//  - the bottom row is typically [0, 0, something, 1] or similar
static bool looks_like_viewproj(const float* m) {
    int reasonable = 0;
    int nonzero = 0;
    for (int i = 0; i < 16; i++) {
        float v = m[i];
        if (std::isnan(v) || std::isinf(v)) return false;
        if (std::fabs(v) < 100.0f) reasonable++;
        if (std::fabs(v) > 0.001f) nonzero++;
    }
    return reasonable >= 12 && nonzero >= 6;
}

struct RefdefCandidate {
    uint64_t ptr_rva;        // RVA of the global pointer
    uint32_t viewproj_off;   // offset of view-proj matrix within the struct
    int      confidence;
};

static std::vector<RefdefCandidate> find_refdef(
    const std::vector<PatternHit>& hits)
{
    std::vector<RefdefCandidate> candidates;

    for (auto& h : hits) {
        // read the pointer at the global address
        auto ptr = rpm_val<uint64_t>(h.resolved_va);
        if (!ptr || !is_user_ptr(*ptr)) continue;

        // read a chunk of the target struct
        uint8_t buf[2048];
        if (!rpm(*ptr, buf, sizeof(buf))) continue;

        // scan for a 4x4 float matrix within the struct
        for (uint32_t off = 0; off + 64 <= sizeof(buf); off += 4) {
            float* m = (float*)(buf + off);
            if (looks_like_viewproj(m)) {
                RefdefCandidate rc;
                rc.ptr_rva = h.resolved_rva;
                rc.viewproj_off = off;
                rc.confidence = 60;

                // bonus: check if there's a FOV-like float nearby
                for (int foff = -32; foff <= 32; foff += 4) {
                    int check = (int)off + foff;
                    if (check < 0 || check + 4 > (int)sizeof(buf)) continue;
                    float fv = *(float*)(buf + check);
                    if (fv > 30.0f && fv < 130.0f && foff != 0) {
                        rc.confidence = 80;
                    }
                }

                // bonus: check instruction context (test rax,rax; jz after)
                uint8_t after[4]{};
                rpm(h.address + 7, after, 4);
                if (after[0] == 0x48 && after[1] == 0x85 && after[2] == 0xC0) {
                    rc.confidence = 90; // test rax,rax after mov
                }

                candidates.push_back(rc);
                break; // one matrix per hit is enough
            }
        }
    }

    // sort by confidence descending
    std::sort(candidates.begin(), candidates.end(),
        [](auto& a, auto& b) { return a.confidence > b.confidence; });

    return candidates;
}

// ----------------------------------------------------------------
// entity array search
// ----------------------------------------------------------------

// IW engine entity structs are typically 0x300-0x600 bytes.
// A valid entity has:
//  - health in [0, 300]
//  - position: 3 floats where none is NaN, all in reasonable world range
//  - team: small int (0-20)
//  - name: printable ASCII string of 3+ chars

struct EntityArrayCandidate {
    uint64_t ptr_rva;        // RVA of the global pointer
    bool     encrypted;      // the raw pointer didn't look like a valid address
    uint64_t raw_value;      // the raw value at the pointer
    int      confidence;
};

static std::vector<EntityArrayCandidate> find_entity_array(
    const std::vector<PatternHit>& hits)
{
    std::vector<EntityArrayCandidate> candidates;

    for (auto& h : hits) {
        auto raw = rpm_val<uint64_t>(h.resolved_va);
        if (!raw || *raw == 0) continue;

        bool encrypted = !is_user_ptr(*raw);

        // if it looks like a valid pointer, try to read entity data
        if (!encrypted) {
            // check if it points to an array of structs
            uint8_t sample[256];
            if (!rpm(*raw, sample, sizeof(sample))) continue;

            // look for entity-like data in the first few entries
            // (this is heuristic — we're checking if the memory
            //  contains plausible game entity data)
            bool has_health = false;
            bool has_position = false;
            for (uint32_t off = 0; off + 12 <= sizeof(sample); off += 4) {
                int32_t ival = *(int32_t*)(sample + off);
                if (ival > 0 && ival <= 300) {
                    // could be health, check for nearby position
                    for (int poff = -64; poff <= 64; poff += 4) {
                        int check = (int)off + poff;
                        if (check < 0 || check + 12 > (int)sizeof(sample)) continue;
                        float* pos = (float*)(sample + check);
                        if (!std::isnan(pos[0]) && !std::isnan(pos[1]) && !std::isnan(pos[2])
                            && std::fabs(pos[0]) < 50000.0f
                            && std::fabs(pos[1]) < 50000.0f
                            && std::fabs(pos[2]) < 50000.0f
                            && (std::fabs(pos[0]) > 1.0f || std::fabs(pos[2]) > 1.0f))
                        {
                            has_health = true;
                            has_position = true;
                            break;
                        }
                    }
                }
            }
            if (has_health && has_position) {
                candidates.push_back({ h.resolved_rva, false, *raw, 70 });
            }
        } else {
            // encrypted pointer — could be entity array
            // IW typically stores encrypted pointers that have certain
            // characteristics: non-zero, usually looks like a mangled address
            if (*raw > 0x1000) {
                candidates.push_back({ h.resolved_rva, true, *raw, 30 });
            }
        }
    }

    std::sort(candidates.begin(), candidates.end(),
        [](auto& a, auto& b) { return a.confidence > b.confidence; });

    return candidates;
}

// ----------------------------------------------------------------
// entity struct field profiling
// ----------------------------------------------------------------

static std::vector<FoundField> profile_entity_struct(
    uint64_t entity_array_base, uint32_t max_entities, uint32_t stride)
{
    std::vector<FoundField> fields;
    if (stride < 64 || stride > 0x1000) return fields;

    // read several entities and look for consistent fields
    struct FieldStats {
        int health_count = 0;      // values in [1, 300]
        int position_count = 0;    // 3 sequential reasonable floats
        int team_count = 0;        // small int [0, 20]
        int alive_count = 0;       // exactly 1
        int name_count = 0;        // printable ASCII string
    };

    // per-offset stats across entities
    std::vector<FieldStats> stats(stride / 4);

    int entities_checked = 0;
    for (uint32_t eidx = 0; eidx < max_entities && eidx < 155; eidx++) {
        std::vector<uint8_t> ent(stride);
        uint64_t ent_va = entity_array_base + (uint64_t)eidx * stride;
        if (!rpm(ent_va, ent.data(), stride)) continue;

        // skip empty entities (all zeros in the first 64 bytes)
        bool all_zero = true;
        for (int i = 0; i < 64 && i < (int)stride; i++) {
            if (ent[i] != 0) { all_zero = false; break; }
        }
        if (all_zero) continue;

        entities_checked++;

        for (uint32_t off = 0; off + 4 <= stride; off += 4) {
            uint32_t idx = off / 4;
            int32_t ival = *(int32_t*)(ent.data() + off);
            float fval = *(float*)(ent.data() + off);

            // health check
            if (ival > 0 && ival <= 300)
                stats[idx].health_count++;

            // alive check
            if (ival == 1)
                stats[idx].alive_count++;

            // team check
            if (ival >= 0 && ival <= 20 && ival != 1 && ival != 0)
                stats[idx].team_count++;

            // position check (3 consecutive floats)
            if (off + 12 <= stride) {
                float* p = (float*)(ent.data() + off);
                if (!std::isnan(p[0]) && !std::isnan(p[1]) && !std::isnan(p[2])
                    && std::fabs(p[0]) < 50000.0f
                    && std::fabs(p[1]) < 10000.0f  // height usually smaller
                    && std::fabs(p[2]) < 50000.0f
                    && (std::fabs(p[0]) > 10.0f || std::fabs(p[2]) > 10.0f))
                {
                    stats[idx].position_count++;
                }
            }

            // name check (ASCII string)
            if (off + 16 <= stride) {
                char* s = (char*)(ent.data() + off);
                int printable = 0;
                for (int ci = 0; ci < 16 && s[ci]; ci++) {
                    if (s[ci] >= 32 && s[ci] < 127) printable++;
                    else break;
                }
                if (printable >= 3)
                    stats[idx].name_count++;
            }
        }
    }

    if (entities_checked < 2) return fields;

    int threshold = entities_checked / 3; // at least 1/3 of entities must match

    // find best health offset
    int best_health_off = -1, best_health_score = 0;
    for (uint32_t i = 0; i < stats.size(); i++) {
        if (stats[i].health_count > best_health_score && stats[i].health_count >= threshold) {
            best_health_score = stats[i].health_count;
            best_health_off = i * 4;
        }
    }
    if (best_health_off >= 0) {
        int conf = std::min(95, 40 + best_health_score * 50 / entities_checked);
        fields.push_back({ "entity_health", (uint32_t)best_health_off, conf,
            "int32 in [1,300] consistent across entities" });
    }

    // find best position offset
    int best_pos_off = -1, best_pos_score = 0;
    for (uint32_t i = 0; i < stats.size(); i++) {
        if (stats[i].position_count > best_pos_score && stats[i].position_count >= threshold) {
            best_pos_score = stats[i].position_count;
            best_pos_off = i * 4;
        }
    }
    if (best_pos_off >= 0) {
        int conf = std::min(95, 40 + best_pos_score * 50 / entities_checked);
        fields.push_back({ "entity_position", (uint32_t)best_pos_off, conf,
            "3x float, world-range, consistent" });
    }

    // find best team offset (excluding health & position)
    int best_team_off = -1, best_team_score = 0;
    for (uint32_t i = 0; i < stats.size(); i++) {
        int off = i * 4;
        if (off == best_health_off || off == best_pos_off) continue;
        if (stats[i].team_count > best_team_score && stats[i].team_count >= threshold) {
            best_team_score = stats[i].team_count;
            best_team_off = off;
        }
    }
    if (best_team_off >= 0) {
        int conf = std::min(80, 30 + best_team_score * 40 / entities_checked);
        fields.push_back({ "entity_team", (uint32_t)best_team_off, conf,
            "int32 in [0,20], consistent" });
    }

    // find best name offset
    int best_name_off = -1, best_name_score = 0;
    for (uint32_t i = 0; i < stats.size(); i++) {
        int off = i * 4;
        if (off == best_health_off || off == best_pos_off || off == best_team_off) continue;
        if (stats[i].name_count > best_name_score && stats[i].name_count >= threshold) {
            best_name_score = stats[i].name_count;
            best_name_off = off;
        }
    }
    if (best_name_off >= 0) {
        int conf = std::min(80, 30 + best_name_score * 40 / entities_checked);
        fields.push_back({ "entity_name", (uint32_t)best_name_off, conf,
            "printable ASCII string" });
    }

    return fields;
}

// ----------------------------------------------------------------
// entity stride guessing
// ----------------------------------------------------------------

// If we know the entity array base, we can try to guess the stride
// by looking at gaps between "valid" entity starts.
static uint32_t guess_entity_stride(uint64_t array_base) {
    // common IW strides: 0x310, 0x388, 0x3C8, 0x400, 0x560
    static const uint32_t common_strides[] = {
        0x2C0, 0x300, 0x310, 0x320, 0x380, 0x388,
        0x3C0, 0x3C8, 0x400, 0x480, 0x500, 0x560, 0x600
    };

    for (uint32_t stride : common_strides) {
        int valid = 0;
        int total = 0;
        for (int i = 0; i < 20; i++) {
            uint64_t ent_va = array_base + (uint64_t)i * stride;
            uint8_t header[64];
            if (!rpm(ent_va, header, sizeof(header))) continue;
            total++;

            // a valid entity has at least some nonzero data
            bool has_data = false;
            for (int b = 0; b < 64; b++) {
                if (header[b] != 0) { has_data = true; break; }
            }
            if (has_data) valid++;
        }
        if (total >= 10 && valid >= 3) return stride;
    }
    return 0x400; // fallback
}

// ----------------------------------------------------------------
// decrypt heuristic extraction
// ----------------------------------------------------------------

// Look at the instructions immediately after a RIP-relative MOV
// that loaded the entity array pointer. If we see XOR/ROR/ROL
// patterns, extract the constants.

struct DecryptStep {
    enum Op { XOR_REG, XOR_IMM, ROR_IMM, ROL_IMM, SHR_IMM, SHL_IMM, SUB_IMM, ADD_IMM, NOT_REG } op;
    uint64_t imm;
};

static std::string decrypt_steps_to_cpp(const std::vector<DecryptStep>& steps) {
    if (steps.empty()) return "";

    std::ostringstream ss;
    ss << "std::uintptr_t decrypt_entity_array_ptr(const Reader&, std::uintptr_t encrypted) {\n";
    ss << "    uint64_t v = encrypted;\n";

    for (auto& s : steps) {
        switch (s.op) {
        case DecryptStep::XOR_IMM:
            ss << "    v ^= 0x" << std::hex << s.imm << "ULL;\n"; break;
        case DecryptStep::ROR_IMM:
            ss << "    v = _rotr64(v, " << std::dec << s.imm << ");\n"; break;
        case DecryptStep::ROL_IMM:
            ss << "    v = _rotl64(v, " << std::dec << s.imm << ");\n"; break;
        case DecryptStep::SHR_IMM:
            ss << "    v >>= " << std::dec << s.imm << ";\n"; break;
        case DecryptStep::SHL_IMM:
            ss << "    v <<= " << std::dec << s.imm << ";\n"; break;
        case DecryptStep::NOT_REG:
            ss << "    v = ~v;\n"; break;
        case DecryptStep::SUB_IMM:
            ss << "    v -= 0x" << std::hex << s.imm << "ULL;\n"; break;
        case DecryptStep::ADD_IMM:
            ss << "    v += 0x" << std::hex << s.imm << "ULL;\n"; break;
        default: break;
        }
    }

    ss << "    return v;\n}\n";
    return ss.str();
}

// Mini x86_64 decoder for XOR/ROT/SHIFT patterns
static std::vector<DecryptStep> try_extract_decrypt(uint64_t mov_instr_va) {
    std::vector<DecryptStep> steps;

    // read 128 bytes after the MOV instruction
    uint8_t code[128];
    if (!rpm(mov_instr_va + 7, code, sizeof(code))) return steps;

    size_t pos = 0;
    int ops_found = 0;

    while (pos + 2 < sizeof(code) && ops_found < 20) {
        uint8_t b0 = code[pos];

        // skip REX prefixes
        bool rex_w = false;
        bool rex_b = false;
        if ((b0 & 0xF0) == 0x40) {
            rex_w = (b0 & 0x08) != 0;
            rex_b = (b0 & 0x01) != 0;
            pos++;
            b0 = code[pos];
        }

        // XOR r64, imm32:  REX.W 81 /6 id  or  REX.W 35 id (xor rax, imm32)
        if (rex_w && b0 == 0x35 && pos + 5 <= sizeof(code)) {
            int32_t imm = *(int32_t*)(code + pos + 1);
            steps.push_back({ DecryptStep::XOR_IMM, (uint64_t)(int64_t)imm });
            pos += 5;
            ops_found++;
            continue;
        }
        if (rex_w && b0 == 0x81 && pos + 5 <= sizeof(code)) {
            uint8_t modrm = code[pos + 1];
            uint8_t reg_op = (modrm >> 3) & 7;
            if (reg_op == 6) { // /6 = XOR
                int32_t imm = *(int32_t*)(code + pos + 2);
                steps.push_back({ DecryptStep::XOR_IMM, (uint64_t)(int64_t)imm });
                pos += 6;
                ops_found++;
                continue;
            }
            if (reg_op == 5) { // /5 = SUB
                int32_t imm = *(int32_t*)(code + pos + 2);
                steps.push_back({ DecryptStep::SUB_IMM, (uint64_t)(int64_t)imm });
                pos += 6;
                ops_found++;
                continue;
            }
            if (reg_op == 0) { // /0 = ADD
                int32_t imm = *(int32_t*)(code + pos + 2);
                steps.push_back({ DecryptStep::ADD_IMM, (uint64_t)(int64_t)imm });
                pos += 6;
                ops_found++;
                continue;
            }
        }

        // XOR r64, r64:  REX.W 33 /r  or  REX.W 31 /r
        if (rex_w && (b0 == 0x33 || b0 == 0x31) && pos + 2 <= sizeof(code)) {
            steps.push_back({ DecryptStep::XOR_REG, 0 });
            pos += 2;
            ops_found++;
            continue;
        }

        // ROR/ROL r64, imm8:  REX.W C1 /1 ib (ROR) or /0 (ROL)
        if (rex_w && b0 == 0xC1 && pos + 3 <= sizeof(code)) {
            uint8_t modrm = code[pos + 1];
            uint8_t reg_op = (modrm >> 3) & 7;
            uint8_t imm8 = code[pos + 2];
            if (reg_op == 1) {
                steps.push_back({ DecryptStep::ROR_IMM, imm8 });
                pos += 3; ops_found++;
                continue;
            }
            if (reg_op == 0) {
                steps.push_back({ DecryptStep::ROL_IMM, imm8 });
                pos += 3; ops_found++;
                continue;
            }
            if (reg_op == 5) { // SHR
                steps.push_back({ DecryptStep::SHR_IMM, imm8 });
                pos += 3; ops_found++;
                continue;
            }
            if (reg_op == 4) { // SHL
                steps.push_back({ DecryptStep::SHL_IMM, imm8 });
                pos += 3; ops_found++;
                continue;
            }
        }

        // NOT r64:  REX.W F7 /2
        if (rex_w && b0 == 0xF7 && pos + 2 <= sizeof(code)) {
            uint8_t modrm = code[pos + 1];
            if (((modrm >> 3) & 7) == 2) {
                steps.push_back({ DecryptStep::NOT_REG, 0 });
                pos += 2; ops_found++;
                continue;
            }
        }

        // stop at RET, JMP, CALL, or any branch
        if (b0 == 0xC3 || b0 == 0xC2 || b0 == 0xE8 || b0 == 0xE9 ||
            b0 == 0xFF || (b0 >= 0x70 && b0 <= 0x7F) ||
            (b0 == 0x0F && pos + 1 < sizeof(code) && code[pos+1] >= 0x80 && code[pos+1] <= 0x8F))
        {
            break;
        }

        // skip unknown instruction (advance 1 byte)
        pos++;
    }

    // filter out XOR_REG (we can't track register values) and
    // keep only XOR_IMM/ROR/ROL/SHR/SHL/NOT/SUB/ADD
    std::vector<DecryptStep> clean;
    for (auto& s : steps) {
        if (s.op != DecryptStep::XOR_REG) clean.push_back(s);
    }
    return clean;
}

// ----------------------------------------------------------------
// client_info / local player search
// ----------------------------------------------------------------

struct ClientInfoCandidate {
    uint64_t ptr_rva;
    int      confidence;
};

static std::vector<ClientInfoCandidate> find_client_info(
    const std::vector<PatternHit>& hits)
{
    std::vector<ClientInfoCandidate> candidates;

    for (auto& h : hits) {
        auto ptr = rpm_val<uint64_t>(h.resolved_va);
        if (!ptr || !is_user_ptr(*ptr)) continue;

        // client_info struct typically has:
        // - camera position (3 floats, reasonable world coords)
        // - camera angles (2-3 floats in [-180, 360])
        // read a chunk and check
        uint8_t buf[1024];
        if (!rpm(*ptr, buf, sizeof(buf))) continue;

        int camera_hits = 0;
        for (uint32_t off = 0; off + 12 <= sizeof(buf); off += 4) {
            float* f = (float*)(buf + off);
            // check for camera-like position
            if (!std::isnan(f[0]) && !std::isnan(f[1]) && !std::isnan(f[2])
                && std::fabs(f[0]) < 50000.0f
                && std::fabs(f[1]) < 10000.0f
                && std::fabs(f[2]) < 50000.0f
                && std::fabs(f[0]) > 1.0f)
            {
                camera_hits++;
            }
        }
        if (camera_hits >= 1 && camera_hits <= 10) {
            candidates.push_back({ h.resolved_rva, 40 + camera_hits * 5 });
        }
    }

    std::sort(candidates.begin(), candidates.end(),
        [](auto& a, auto& b) { return a.confidence > b.confidence; });
    return candidates;
}

// ----------------------------------------------------------------
// main orchestrator
// ----------------------------------------------------------------

DumpResult run_autodump(uint32_t pid) {
    DumpResult result{};
    result.success = false;
    g_target_pid = pid;

    // init Intel NAL driver
    g_dc = std::make_unique<drv::IntelNalPrimitive>();
    if (!g_dc->init()) {
        result.warnings = "ERRO: Nao consegui inicializar o driver Intel NAL. O driver esta carregado?\n";
        return result;
    }

    // find module
    auto mod = find_module(pid);
    if (!mod) {
        result.warnings = "ERRO: Nao consegui encontrar o modulo cod.exe. O jogo esta aberto?\n";
        return result;
    }
    g_mod_base = mod->base;
    g_mod_size = mod->size;
    result.module_base = mod->base;
    result.module_size = mod->size;

    printf("[autodump] cod.exe base=0x%llX size=0x%X\n",
        (unsigned long long)g_mod_base, g_mod_size);

    // read sections
    auto sections = read_sections(g_mod_base);
    if (sections.empty()) {
        result.warnings = "ERRO: Nao consegui ler o PE header do cod.exe.\n";
        return result;
    }

    // find .text section(s)
    printf("[autodump] Escaneando secoes executaveis...\n");

    std::vector<PatternHit> all_hits;

    for (auto& sec : sections) {
        if (!(sec.characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;

        uint64_t sec_va = g_mod_base + sec.rva;
        uint32_t sec_size = sec.vsize;

        printf("[autodump] Secao '%s' RVA=0x%X tamanho=0x%X\n",
            sec.name, sec.rva, sec_size);

        // read section in chunks (up to 2MB at a time via DriversCloud)
        const uint32_t CHUNK = 0x200000; // 2MB
        for (uint32_t off = 0; off < sec_size; off += CHUNK) {
            uint32_t chunk_sz = std::min(CHUNK, sec_size - off);
            std::vector<uint8_t> chunk(chunk_sz);
            if (!rpm(sec_va + off, chunk.data(), chunk_sz)) continue;

            auto hits = scan_rip_mov(chunk.data(), chunk_sz, sec_va + off);
            all_hits.insert(all_hits.end(), hits.begin(), hits.end());
        }
    }

    printf("[autodump] Encontrados %zu candidatos RIP-relative MOV.\n", all_hits.size());

    // --- find refdef ---
    printf("[autodump] Procurando refdef (view-projection matrix)...\n");
    auto refdef_cands = find_refdef(all_hits);
    if (!refdef_cands.empty()) {
        auto& best = refdef_cands[0];
        FoundOffset fo;
        fo.name = "refdef";
        fo.value = best.ptr_rva;
        fo.confidence = best.confidence;
        fo.note = "RIP-relative MOV -> struct with 4x4 float matrix";
        fo.disp_offset = 3;
        fo.isize = 7;
        result.globals.push_back(fo);

        // also store viewproj offset
        FoundField vp;
        vp.name = "view_proj";
        vp.offset = best.viewproj_off;
        vp.confidence = best.confidence;
        vp.note = "4x4 float matrix within refdef";
        result.entity_fields.push_back(vp);

        printf("[autodump] refdef: RVA=0x%llX viewproj_off=0x%X conf=%d%%\n",
            (unsigned long long)best.ptr_rva, best.viewproj_off, best.confidence);
    } else {
        printf("[autodump] refdef: NAO ENCONTRADO\n");
        result.warnings += "AVISO: refdef nao encontrado automaticamente.\n";
    }

    // --- find entity array ---
    printf("[autodump] Procurando entity array...\n");
    auto ent_cands = find_entity_array(all_hits);
    if (!ent_cands.empty()) {
        auto& best = ent_cands[0];
        FoundOffset fo;
        fo.name = "entity_array";
        fo.value = best.ptr_rva;
        fo.confidence = best.confidence;
        fo.note = best.encrypted ?
            "encrypted pointer (decrypt needed)" :
            "direct pointer to entity array";
        fo.disp_offset = 3;
        fo.isize = 7;
        result.globals.push_back(fo);

        printf("[autodump] entity_array: RVA=0x%llX encrypted=%s conf=%d%%\n",
            (unsigned long long)best.ptr_rva,
            best.encrypted ? "sim" : "nao",
            best.confidence);

        // try decrypt extraction if encrypted
        if (best.encrypted) {
            // find the instruction that loaded this pointer
            for (auto& h : all_hits) {
                if (h.resolved_rva == best.ptr_rva) {
                    auto decrypt_steps = try_extract_decrypt(h.address);
                    if (!decrypt_steps.empty()) {
                        result.decrypt_code = decrypt_steps_to_cpp(decrypt_steps);
                        result.decrypt_hint = "Decrypt auto-extraido (VERIFICAR!): "
                            + std::to_string(decrypt_steps.size()) + " operacoes encontradas";
                        printf("[autodump] Decrypt extraido: %zu operacoes\n",
                            decrypt_steps.size());
                    } else {
                        result.decrypt_hint = "Decrypt NAO extraido automaticamente. "
                            "O ponteiro esta encriptado e precisa de reversao manual.";
                    }
                    break;
                }
            }
        }

        // profile entity struct if we have a readable array
        if (!best.encrypted) {
            uint32_t stride = guess_entity_stride(best.raw_value);
            result.entity_stride = stride;
            printf("[autodump] Entity stride estimado: 0x%X\n", stride);

            auto fields = profile_entity_struct(best.raw_value, 155, stride);
            for (auto& f : fields) {
                result.entity_fields.push_back(f);
                printf("[autodump] Campo '%s': offset=0x%X conf=%d%% (%s)\n",
                    f.name.c_str(), f.offset, f.confidence, f.note.c_str());
            }
        }
    } else {
        printf("[autodump] entity_array: NAO ENCONTRADO\n");
        result.warnings += "AVISO: entity array nao encontrado automaticamente.\n";
    }

    // --- find client info ---
    printf("[autodump] Procurando client_info...\n");
    auto ci_cands = find_client_info(all_hits);
    if (!ci_cands.empty()) {
        auto& best = ci_cands[0];
        FoundOffset fo;
        fo.name = "client_info";
        fo.value = best.ptr_rva;
        fo.confidence = best.confidence;
        fo.note = "struct with camera-like position data";
        fo.disp_offset = 3;
        fo.isize = 7;
        result.globals.push_back(fo);
        printf("[autodump] client_info: RVA=0x%llX conf=%d%%\n",
            (unsigned long long)best.ptr_rva, best.confidence);
    }

    // --- results ---
    if (!result.globals.empty()) {
        result.success = true;
    }

    return result;
}

// ----------------------------------------------------------------
// write offsets.ini
// ----------------------------------------------------------------

bool write_offsets_ini(const DumpResult& r, const std::string& path) {
    std::ofstream f(path);
    if (!f) return false;

    f << "; offsets.ini — gerado automaticamente pelo autodump\n";
    f << "; Data: " << __DATE__ << " " << __TIME__ << "\n";
    f << "; ATENCAO: valores com confidence < 70 podem estar ERRADOS.\n";
    f << "; Teste no jogo e ajuste conforme necessario.\n\n";

    f << "[build]\n";
    f << "module_name = cod.exe\n";
    f << std::hex;
    f << "expected_module_size = 0x" << r.module_size << "\n\n";

    f << "[globals]\n";
    f << "entity_max_count = 155\n";

    for (auto& g : r.globals) {
        f << "; confidence: " << std::dec << g.confidence << "% — " << g.note << "\n";
        f << g.name << " = 0x" << std::hex << g.value << "\n";
    }

    // local_client_index — not auto-found, placeholder
    f << "; local_client_index nao encontrado automaticamente\n";
    f << "local_client_index = -1\n";
    f << "\n";

    f << "[entity]\n";
    f << "; entity_stride = 0x" << std::hex << r.entity_stride << "\n";
    for (auto& ef : r.entity_fields) {
        if (ef.name.find("view_") == 0) continue; // view fields go in [refdef]
        f << "; confidence: " << std::dec << ef.confidence << "% — " << ef.note << "\n";
        f << ef.name << " = 0x" << std::hex << ef.offset << "\n";
    }

    // fields not found — placeholder
    auto has = [&](const std::string& n) -> bool {
        for (auto& ef : r.entity_fields) if (ef.name == n) return true;
        return false;
    };
    if (!has("entity_valid"))      f << "entity_valid = -1\n";
    if (!has("entity_alive"))      f << "entity_alive = -1\n";
    if (!has("entity_max_health")) f << "entity_max_health = -1\n";
    if (!has("entity_stance"))     f << "entity_stance = -1\n";
    f << "\n";

    f << "[refdef]\n";
    for (auto& ef : r.entity_fields) {
        if (ef.name.find("view_") != 0) continue;
        f << "; confidence: " << std::dec << ef.confidence << "% — " << ef.note << "\n";
        f << ef.name << " = 0x" << std::hex << ef.offset << "\n";
    }
    f << "; fov, width, height nao encontrados automaticamente\n";
    f << "fov = -1\n";
    f << "width = -1\n";
    f << "height = -1\n";

    f << "\n; ===== NOTAS =====\n";
    if (!r.warnings.empty()) f << "; " << r.warnings << "\n";
    if (!r.decrypt_hint.empty()) f << "; DECRYPT: " << r.decrypt_hint << "\n";
    if (!r.decrypt_code.empty()) {
        f << ";\n; Codigo sugerido para decrypt_entity_array_ptr():\n";
        f << "; (COLE em src/game/game.cpp na funcao decrypt_entity_array_ptr)\n;\n";
        std::istringstream ss(r.decrypt_code);
        std::string line;
        while (std::getline(ss, line)) {
            f << "; " << line << "\n";
        }
    }

    return true;
}

#else // !_WIN32 — stub for compile-checking on Linux

#include "autodump.h"
DumpResult run_autodump(uint32_t) { return {}; }
bool write_offsets_ini(const DumpResult&, const std::string&) { return false; }

#endif
