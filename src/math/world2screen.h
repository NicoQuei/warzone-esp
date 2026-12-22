#pragma once

#include "math/vec.h"

namespace math {

// Projects a world-space point through a view-projection matrix onto a
// screen-space pixel coordinate. Returns false when the point lies behind the
// camera or when the projection would divide by a non-positive w — both cases
// must be culled by the caller, never clamped.
//
// Conventions:
//   - vp is row-major, applied as screen = world * vp (row-vector convention).
//   - Clip-space w is written to view_w so the caller can order draws by depth.
//   - screen_w / screen_h are the client-area size in pixels (DPI-scaled by
//     the caller before calling this function).
inline bool world_to_screen(const Matrix4x4& vp,
                            Vec3 world,
                            float screen_w,
                            float screen_h,
                            Vec2& out_screen,
                            float& out_view_w) noexcept {
    const float cx = world.x * vp.m[0][0] + world.y * vp.m[1][0]
                   + world.z * vp.m[2][0] + vp.m[3][0];
    const float cy = world.x * vp.m[0][1] + world.y * vp.m[1][1]
                   + world.z * vp.m[2][1] + vp.m[3][1];
    const float cw = world.x * vp.m[0][3] + world.y * vp.m[1][3]
                   + world.z * vp.m[2][3] + vp.m[3][3];

    out_view_w = cw;

    if (cw < 0.05f) {
        // Behind camera, or on the near plane. Culled.
        return false;
    }

    const float inv_w = 1.0f / cw;
    const float ndc_x = cx * inv_w;
    const float ndc_y = cy * inv_w;

    out_screen.x = (screen_w * 0.5f) + (ndc_x * screen_w * 0.5f);
    out_screen.y = (screen_h * 0.5f) - (ndc_y * screen_h * 0.5f);
    return true;
}

} // namespace math
