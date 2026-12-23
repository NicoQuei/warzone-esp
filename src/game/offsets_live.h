#pragma once
// offsets_live.h — hardcoded offsets for Warzone Steam build 0x6A6D4AEF
#include <cstdint>

namespace off {

struct globals {
    inline static constexpr uintptr_t timestamp             = 0x6AFCCA2C;
    inline static constexpr uintptr_t ref_def               =  0xE5429B0;
    inline static constexpr uintptr_t name_array            =  0xE5F5758;
    inline static constexpr uintptr_t camera_base           =  0xE05A8E0;
    inline static constexpr uintptr_t game_mode             =  0xD47AFC0;
    inline static constexpr uintptr_t weapon_definitions    =  0xE269D70;
    inline static constexpr uintptr_t loot_ptr              =  0xF491CC8;
    inline static constexpr uintptr_t distribute            =  0x116001D0;
    inline static constexpr uintptr_t lobby_data            =  0xE0D8CE8;
};

struct decrypt_rva {
    inline static constexpr uintptr_t client_info_enc  =  0xEB72B98;
    inline static constexpr uintptr_t client_info_key  =  0xD92F779;
    inline static constexpr uintptr_t client_base_enc  =   0x23CDA8;
    inline static constexpr uintptr_t client_base_key  =  0xD92F7AA;
    inline static constexpr uintptr_t bone_enc         = 0x12EC3488;
    inline static constexpr uintptr_t bone_key         =  0xD92F89D;
    inline static constexpr uintptr_t stub_client_info =  0x3DBE51D;
    inline static constexpr uintptr_t stub_client_base =  0x3BF9F27;
    inline static constexpr uintptr_t stub_bone_base   =  0x75A19DE;
};

struct camera {
    inline static constexpr uintptr_t base     = 0xE05A8E0;
    inline static constexpr uintptr_t pos      =     0x20C;
    inline static constexpr uintptr_t pos_enc  =     0x160;
    inline static constexpr uintptr_t pos_key  =     0x16C;
    inline static constexpr uintptr_t angles_a =     0x1E8;
    inline static constexpr uintptr_t angles_b =     0x200;
    inline static constexpr uintptr_t angles_c =     0x208;
};

struct local {
    inline static constexpr uintptr_t index               =  0x213E08;
    inline static constexpr uintptr_t index_pos           =    0x470;
    inline static constexpr uintptr_t visible_client_bits = 0x225FC4;
    inline static constexpr uintptr_t recoil              =  0x1AC630;
    inline static constexpr uintptr_t scoreboard          =  0x1F6710;
    inline static constexpr uintptr_t scoreboard_size     =     0x80;
};

struct player {
    inline static constexpr uintptr_t size         = 0x3058;
    inline static constexpr uintptr_t valid        = 0x2350;
    inline static constexpr uintptr_t pos          =  0x2068;
    inline static constexpr uintptr_t pos_data     =   0xF8;
    inline static constexpr uintptr_t team         =  0x2000;
    inline static constexpr uintptr_t stance       =  0x7C1;
    inline static constexpr uintptr_t weapon_index =  0x1D34;
    inline static constexpr uintptr_t health       =  0x600;
};

struct bone {
    inline static constexpr uintptr_t base_pos = 0x1EDBE0;
    inline static constexpr uintptr_t size     =    0x1D8;
    inline static constexpr uintptr_t offset   =     0xE0;
    inline static constexpr uintptr_t head     =      0x7;
    inline static constexpr uintptr_t neck     =      0x6;
    inline static constexpr uintptr_t chest    =      0x5;
    inline static constexpr uintptr_t pelvis   =      0x0;
};

struct entity {
    inline static constexpr uintptr_t predictedPlayerEntity = 0x1C2858;
    inline static constexpr uintptr_t size                  =   0x720;
    inline static constexpr uintptr_t nextState_number      =   0x1D8;
    inline static constexpr uintptr_t nextState_eType       =   0x1E0;
    inline static constexpr uintptr_t local_pos             =   0x1FC;
    inline static constexpr uintptr_t local_valid           =   0x1F0;
    inline static constexpr uintptr_t local_size            =   0x648;
};

struct name_array {
    inline static constexpr uintptr_t ptr          = 0xE5F5758;
    inline static constexpr uintptr_t pos          =    0x3038;
    inline static constexpr uintptr_t size         =      0xD0;
    inline static constexpr uintptr_t entry_name   =      0x10;
    inline static constexpr uintptr_t entry_health =      0x90;
    inline static constexpr uintptr_t entry_alive  =      0x78;
};

} // namespace off
