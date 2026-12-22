#include "features/radar.h"

#include <cmath>

#include "config/settings.h"
#include "render/drawing.h"

namespace features {

void draw_radar(const render::FrameContext& fc,
                const game::Snapshot& snap,
                float size_px,
                float range_m) {
    if (!snap.refdef.valid) return;

    const auto& s = cfg::kSettings;
    render::Draw d(fc);

    const float pad = 20.0f;
    const float x0 = fc.width - size_px - pad;
    const float y0 = pad;
    const float cx = x0 + size_px * 0.5f;
    const float cy = y0 + size_px * 0.5f;
    const float r  = size_px * 0.5f - 4.0f;

    d.filled_rect(x0, y0, size_px, size_px, {0.0f, 0.0f, 0.0f, 0.55f});
    d.rect(x0, y0, size_px, size_px, {1.0f, 1.0f, 1.0f, 0.6f}, 1.0f);
    d.line(cx - r, cy, cx + r, cy, {1.0f, 1.0f, 1.0f, 0.15f}, 1.0f);
    d.line(cx, cy - r, cx, cy + r, {1.0f, 1.0f, 1.0f, 0.15f}, 1.0f);
    d.filled_rect(cx - 2.0f, cy - 2.0f, 4.0f, 4.0f, {0.3f, 0.9f, 0.3f, 1.0f});

    // With real camera data: use axes to compute proper relative positions
    const auto& cam = snap.refdef.camera_pos;
    const auto& fwd = snap.refdef.axis_forward;
    const auto& right = snap.refdef.axis_right;

    for (const auto& p : snap.players) {
        if (!p.alive) continue;
        if (s.esp_only_enemies && snap.local_team != -1 && p.team == snap.local_team) continue;

        const float dx = p.position.x - cam.x;
        const float dy = p.position.y - cam.y;
        const float dz = p.position.z - cam.z;

        // Project delta onto forward and right axes (2D radar plane)
        const float dot_fwd   = dx * fwd.x   + dy * fwd.y   + dz * fwd.z;
        const float dot_right = dx * right.x  + dy * right.y + dz * right.z;

        const float dist = std::sqrt(dot_fwd * dot_fwd + dot_right * dot_right);
        if (dist > range_m) continue;

        const float ratio = dist / range_m;
        float angle = std::atan2(dot_right, dot_fwd);

        const float px = cx + std::sin(angle) * ratio * r;
        const float py = cy - std::cos(angle) * ratio * r;

        if (std::fabs(px - cx) <= r && std::fabs(py - cy) <= r) {
            d.filled_rect(px - 2.5f, py - 2.5f, 5.0f, 5.0f,
                          s.color_enemy_visible);
        }
    }
}

} // namespace features
