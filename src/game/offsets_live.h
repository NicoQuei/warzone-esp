#pragma once
// offsets_live.h — hardcoded offsets for Warzone Battle.net build 0x6B029255
#include <cstdint>

namespace off {

struct globals {
    inline static constexpr uintptr_t timestamp             = 0x6B029255;
    inline static constexpr uintptr_t ref_def               = 0xEBC55D8;
    inline static constexpr uintptr_t name_array            = 0xEC7DE68;
    inline static constexpr uintptr_t camera_base           = 0xE6FC4B0;
    inline static constexpr uintptr_t game_mode             = 0xDB0DA60;
    inline static constexpr uintptr_t weapon_definitions    = 0xD763911;
    inline static constexpr uintptr_t loot_ptr              = 0xFB4B488;
    inline static constexpr uintptr_t distribute            = 0;
    inline static constexpr uintptr_t lobby_data            = 0;
};

struct decrypt_rva {
    inline static constexpr uintptr_t client_info_enc  = 0xEB588E0;
    inline static constexpr uintptr_t client_info_key  = 0xD6C5F2C;
    inline static constexpr uintptr_t client_base_enc  = 0x27f398;   // offset within client_info
    inline static constexpr uintptr_t client_base_key  = 0xD6C5F48;
    inline static constexpr uintptr_t bone_enc         = 0x132EB878;
    inline static constexpr uintptr_t bone_key         = 0xD6C604C;
    inline static constexpr uintptr_t stub_client_info = 0;
    inline static constexpr uintptr_t stub_client_base = 0;
    inline static constexpr uintptr_t stub_bone_base   = 0;
};

struct camera {
    inline static constexpr uintptr_t base     = 0xE6FC4B0;
    inline static constexpr uintptr_t pos      =     0x20C;
    inline static constexpr uintptr_t pos_enc  =     0x160;
    inline static constexpr uintptr_t pos_key  =     0x16C;
    inline static constexpr uintptr_t angles_a =     0x1E8;
    inline static constexpr uintptr_t angles_b =     0x200;
    inline static constexpr uintptr_t angles_c =     0x208;
};

struct local {
    inline static constexpr uintptr_t index               = 0xFE1D0;
    inline static constexpr uintptr_t index_pos           = 0x221B0;
    inline static constexpr uintptr_t visible_client_bits = 0x202800;
    inline static constexpr uintptr_t recoil              = 0x32A78;
    inline static constexpr uintptr_t scoreboard          = 0x210360;
    inline static constexpr uintptr_t scoreboard_size     =     0x80;
};

struct player {
    inline static constexpr uintptr_t size         = 0x30A8;
    inline static constexpr uintptr_t valid        = 0x169D;
    inline static constexpr uintptr_t pos          = 0x1780;
    inline static constexpr uintptr_t pos_data     =   0xF8;
    inline static constexpr uintptr_t team         =  0x228;
    inline static constexpr uintptr_t stance       =    0x0;
    inline static constexpr uintptr_t weapon_index =    0x0;
    inline static constexpr uintptr_t health       =    0x0;  // UNKNOWN for Bnet — not in dump
};

struct bone {
    inline static constexpr uintptr_t base_pos = 0x23A658;
    inline static constexpr uintptr_t size     =    0x1D8;
    inline static constexpr uintptr_t offset   =     0xE0;
    inline static constexpr uintptr_t head     =      0x7;
    inline static constexpr uintptr_t neck     =      0x6;
    inline static constexpr uintptr_t chest    =      0x5;
    inline static constexpr uintptr_t pelvis   =      0x0;
};

struct entity {
    inline static constexpr uintptr_t predictedPlayerEntity = 0x243240;
    inline static constexpr uintptr_t size                  =   0x7A0;
    inline static constexpr uintptr_t nextState_number      =   0x5D4;
    inline static constexpr uintptr_t nextState_eType       =   0x5DC;
    inline static constexpr uintptr_t local_pos             =   0x5F8;
    inline static constexpr uintptr_t local_valid           =   0x444;
    inline static constexpr uintptr_t local_size            =   0x7A0;
};

struct name_array {
    inline static constexpr uintptr_t ptr          = 0xEC7DE68;
    inline static constexpr uintptr_t pos          =    0x3038;
    inline static constexpr uintptr_t size         =      0xD0;
    inline static constexpr uintptr_t entry_name   =      0x10;
    inline static constexpr uintptr_t entry_health =      0x90;
    inline static constexpr uintptr_t entry_alive  =      0x78;
};

} // namespace off
