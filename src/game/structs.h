#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include "math/vec.h"

namespace game {

struct Refdef {
    math::Matrix4x4 view_proj{};
    float fov{90.0f};
    int   width{1920};
    int   height{1080};
    bool  valid{false};
};

struct Player {
    int           client_num{-1};
    int           team{-1};
    int           health{0};
    int           max_health{100};
    std::string   name;
    math::Vec3    position{};
    std::vector<math::Vec3> bones; // empty if skeleton disabled or unknown
    bool          alive{false};
};

struct Snapshot {
    Refdef              refdef;
    int                 local_client_num{-1};
    int                 local_team{-1};
    std::vector<Player> players;
    std::uint64_t       frame_id{0};
};

} // namespace game
