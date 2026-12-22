#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include "math/vec.h"

namespace game {

struct Refdef {
    math::Vec3    camera_pos{};
    math::Vec3    axis_right{};
    math::Vec3    axis_up{};
    math::Vec3    axis_forward{};
    float         fov_x{0.0f};
    float         fov_y{0.0f};
    int           width{1920};
    int           height{1080};
    bool          valid{false};

    // IW-engine world-to-screen using refdef axes + camera position
    bool world_to_screen(math::Vec3 world, math::Vec2& out, float& out_depth) const {
        if (!valid) return false;
        const float dx = world.x - camera_pos.x;
        const float dy = world.y - camera_pos.y;
        const float dz = world.z - camera_pos.z;

        const float dot_fwd = dx * axis_forward.x + dy * axis_forward.y + dz * axis_forward.z;
        if (dot_fwd < 0.1f) return false;

        const float dot_right = dx * axis_right.x + dy * axis_right.y + dz * axis_right.z;
        const float dot_up    = dx * axis_up.x    + dy * axis_up.y    + dz * axis_up.z;

        const float cx = static_cast<float>(width)  * 0.5f;
        const float cy = static_cast<float>(height) * 0.5f;

        out.x = cx + dot_right / (fov_x * dot_fwd) * cx;
        out.y = cy - dot_up    / (fov_y * dot_fwd) * cy;
        out_depth = dot_fwd;
        return true;
    }

    // Legacy compatibility: view_proj is unused now, but kept for compile compat
    math::Matrix4x4 view_proj{};
    float fov{90.0f};
};

struct Player {
    int           client_num{-1};
    int           team{-1};
    int           health{0};
    int           max_health{100};
    std::string   name;
    math::Vec3    position{};
    std::vector<math::Vec3> bones;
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
