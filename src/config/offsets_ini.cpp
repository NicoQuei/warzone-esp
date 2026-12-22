#include "config/offsets.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <unordered_map>

#include <windows.h>

namespace cfg {
namespace {

std::string trim(std::string_view s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back())))  s.remove_suffix(1);
    return std::string(s);
}

bool parse_u64(std::string_view v, std::uint64_t& out) {
    std::string s = trim(v);
    if (s.empty()) return false;
    int base = 10;
    std::size_t i = 0;
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
        i = 2;
    }
    std::uint64_t acc = 0;
    for (; i < s.size(); ++i) {
        char c = s[i];
        int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (base == 16 && c >= 'a' && c <= 'f') d = 10 + (c - 'a');
        else if (base == 16 && c >= 'A' && c <= 'F') d = 10 + (c - 'A');
        else return false;
        if (d >= base) return false;
        acc = acc * base + d;
    }
    out = acc;
    return true;
}

bool parse_i64(std::string_view v, std::int64_t& out) {
    std::string s = trim(v);
    bool neg = false;
    if (!s.empty() && s[0] == '-') { neg = true; s.erase(0, 1); }
    std::uint64_t u = 0;
    if (!parse_u64(s, u)) return false;
    out = neg ? -static_cast<std::int64_t>(u) : static_cast<std::int64_t>(u);
    return true;
}

bool parse_bool(std::string_view v, bool& out) {
    std::string s = trim(v);
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c){ return static_cast<char>(std::tolower(c)); });
    if (s == "1" || s == "true" || s == "yes" || s == "on")  { out = true;  return true; }
    if (s == "0" || s == "false" || s == "no"  || s == "off") { out = false; return true; }
    return false;
}

using Writer = void(*)(Offsets&, std::string_view);

#define U64(field) \
    [](Offsets& o, std::string_view v){ std::uint64_t x=0; if(parse_u64(v,x)) o.field = static_cast<std::uintptr_t>(x); }

#define I64(field) \
    [](Offsets& o, std::string_view v){ std::int64_t x=0; if(parse_i64(v,x)) o.field = static_cast<int>(x); }

#define SZ(field) \
    [](Offsets& o, std::string_view v){ std::uint64_t x=0; if(parse_u64(v,x)) o.field = static_cast<std::size_t>(x); }

#define BOOL(field) \
    [](Offsets& o, std::string_view v){ bool x=false; if(parse_bool(v,x)) o.field = x; }

const std::unordered_map<std::string, Writer>& writers() {
    static const std::unordered_map<std::string, Writer> m = {
        {"expected_module_size", SZ(build.expected_module_size)},

        {"refdef",                 U64(refdef)},
        {"refdef_view_matrix",     U64(refdef_view_matrix)},
        {"refdef_fov",             U64(refdef_fov)},
        {"refdef_width",           U64(refdef_width)},
        {"refdef_height",          U64(refdef_height)},

        {"local_client_index",     U64(local_client_index)},

        {"client_info_array",      U64(client_info_array)},
        {"client_info_stride",     U64(client_info_stride)},
        {"client_info_name",       U64(client_info_name)},
        {"client_info_team",       U64(client_info_team)},
        {"client_info_valid",      U64(client_info_valid)},
        {"client_info_name_size",  SZ(client_info_name_size)},

        {"entity_array",           U64(entity_array)},
        {"entity_array_encrypted", BOOL(entity_array_encrypted)},
        {"entity_stride",          U64(entity_stride)},
        {"entity_max_count",       U64(entity_max_count)},

        {"entity_pos",             U64(entity_pos)},
        {"entity_team",            U64(entity_team)},
        {"entity_health",          U64(entity_health)},
        {"entity_max_health",      U64(entity_max_health)},
        {"entity_valid",           U64(entity_valid)},
        {"entity_dead",            U64(entity_dead)},
        {"entity_client_num",      U64(entity_client_num)},

        {"entity_bone_base",       U64(entity_bone_base)},
        {"bone_stride",            U64(bone_stride)},
        {"bone_count",             U64(bone_count)},
        {"bone_pos_in_matrix",     U64(bone_pos_in_matrix)},
        {"bone_head",              I64(bone_head)},
        {"bone_neck",              I64(bone_neck)},
        {"bone_chest",             I64(bone_chest)},
        {"bone_pelvis",            I64(bone_pelvis)},
        {"bone_shoulder_l",        I64(bone_shoulder_l)},
        {"bone_shoulder_r",        I64(bone_shoulder_r)},
        {"bone_elbow_l",           I64(bone_elbow_l)},
        {"bone_elbow_r",           I64(bone_elbow_r)},
        {"bone_hand_l",            I64(bone_hand_l)},
        {"bone_hand_r",            I64(bone_hand_r)},
        {"bone_knee_l",            I64(bone_knee_l)},
        {"bone_knee_r",            I64(bone_knee_r)},
        {"bone_foot_l",            I64(bone_foot_l)},
        {"bone_foot_r",            I64(bone_foot_r)},

        // Pattern strings. Each is a raw string, not parsed here.
        {"pat_refdef",             [](Offsets& o, std::string_view v){ o.pat_refdef.pattern.assign(v); }},
        {"pat_refdef_disp",        [](Offsets& o, std::string_view v){ std::int64_t x=0; if(parse_i64(v,x)) o.pat_refdef.dsp_offset = static_cast<int>(x); }},
        {"pat_refdef_isize",       [](Offsets& o, std::string_view v){ std::int64_t x=0; if(parse_i64(v,x)) o.pat_refdef.instr_size = static_cast<int>(x); }},

        {"pat_entity_array",       [](Offsets& o, std::string_view v){ o.pat_entity_array.pattern.assign(v); }},
        {"pat_entity_array_disp",  [](Offsets& o, std::string_view v){ std::int64_t x=0; if(parse_i64(v,x)) o.pat_entity_array.dsp_offset = static_cast<int>(x); }},
        {"pat_entity_array_isize", [](Offsets& o, std::string_view v){ std::int64_t x=0; if(parse_i64(v,x)) o.pat_entity_array.instr_size = static_cast<int>(x); }},

        {"pat_local_client_index",       [](Offsets& o, std::string_view v){ o.pat_local_client_index.pattern.assign(v); }},
        {"pat_local_client_index_disp",  [](Offsets& o, std::string_view v){ std::int64_t x=0; if(parse_i64(v,x)) o.pat_local_client_index.dsp_offset = static_cast<int>(x); }},
        {"pat_local_client_index_isize", [](Offsets& o, std::string_view v){ std::int64_t x=0; if(parse_i64(v,x)) o.pat_local_client_index.instr_size = static_cast<int>(x); }},

        {"pat_client_info_array",        [](Offsets& o, std::string_view v){ o.pat_client_info_array.pattern.assign(v); }},
        {"pat_client_info_array_disp",   [](Offsets& o, std::string_view v){ std::int64_t x=0; if(parse_i64(v,x)) o.pat_client_info_array.dsp_offset = static_cast<int>(x); }},
        {"pat_client_info_array_isize",  [](Offsets& o, std::string_view v){ std::int64_t x=0; if(parse_i64(v,x)) o.pat_client_info_array.instr_size = static_cast<int>(x); }},
    };
    return m;
}

} // namespace

std::size_t load_offsets_ini(const wchar_t* ini_path) {
    FILE* f = nullptr;
    if (_wfopen_s(&f, ini_path, L"rb") != 0 || !f) return 0;

    std::size_t written = 0;
    char line[1024];
    const auto& w = writers();

    while (std::fgets(line, sizeof(line), f)) {
        std::string_view ln(line);
        // Strip comments and section headers.
        if (auto h = ln.find('#'); h != std::string_view::npos) ln.remove_suffix(ln.size() - h);
        std::string trimmed = trim(ln);
        if (trimmed.empty() || trimmed.front() == '[') continue;

        auto eq = trimmed.find('=');
        if (eq == std::string::npos) continue;
        std::string key = trim(std::string_view(trimmed).substr(0, eq));
        std::string val = trim(std::string_view(trimmed).substr(eq + 1));
        std::transform(key.begin(), key.end(), key.begin(),
                       [](unsigned char c){ return static_cast<char>(std::tolower(c)); });

        auto it = w.find(key);
        if (it == w.end()) continue;
        it->second(offsets(), val);
        ++written;
    }
    std::fclose(f);
    return written;
}

} // namespace cfg
