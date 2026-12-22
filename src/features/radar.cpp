#include "features/radar.h"

#include <cmath>

#include "config/settings.h"
#include "render/drawing.h"

namespace features {
namespace {

// Extract the camera's world position from a view-projection matrix is
// non-trivial (requires inverting the view portion), but we do have the
// local player's world position in snap.players if we saved it. Since the
// local player is skipped during sampling, we approximate the camera as
// (0,0,0) in world — this works only when the game's world origin is near
// the player, which it is not. The resolver is expected to also publish
// local player world position in a future version; until then the radar is
// best-effort and uses relative positions against the enemy list centroid.
//
// Practical path (used here): we operate in *delta* space using one enemy's
// matrix-depth and screen-x as proxies for angle + distance. This gives a
// "near / far / left / right" radar that is informative without needing the
// camera origin explicitly.
//
// A more accurate radar needs:
//   - local_player.position (expose from GameState)
//   - view yaw angle (extract from view matrix row 2)
// Both are easy once offsets are known; see RADAR_TODO below.

} // namespace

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

    // Background and frame.
    d.filled_rect(x0, y0, size_px, size_px, {0.0f, 0.0f, 0.0f, 0.55f});
    d.rect(x0, y0, size_px, size_px, {1.0f, 1.0f, 1.0f, 0.6f}, 1.0f);

    // Cross-hair and local marker.
    d.line(cx - r, cy, cx + r, cy, {1.0f, 1.0f, 1.0f, 0.15f}, 1.0f);
    d.line(cx, cy - r, cx, cy + r, {1.0f, 1.0f, 1.0f, 0.15f}, 1.0f);
    d.filled_rect(cx - 2.0f, cy - 2.0f, 4.0f, 4.0f, {0.3f, 0.9f, 0.3f, 1.0f});

    // RADAR_TODO: once GameState exposes local_player world position and
    // view yaw, the loop below becomes a proper polar plot. Until then we
    // place each enemy using screen-x offset from centre as horizontal and
    // projection depth (w) as radius. This is approximate but useful.
    for (const auto& p : snap.players) {
        if (!p.alive) continue;
        if (s.esp_only_enemies && snap.local_team != -1 && p.team == snap.local_team) continue;

        // Project to screen-NDC to get a signed horizontal offset in [-1,1]
        // and depth from the view-proj matrix's w component.
        const auto& m = snap.refdef.view_proj;
        const float cx_clip = p.position.x * m.m[0][0] + p.position.y * m.m[1][0]
                            + p.position.z * m.m[2][0] + m.m[3][0];
        const float cw      = p.position.x * m.m[0][3] + p.position.y * m.m[1][3]
                            + p.position.z * m.m[2][3] + m.m[3][3];
        if (cw <= 0.05f) continue;

        const float ndc_x = cx_clip / cw;               // [-1..1] horizontal
        const float depth = std::min(cw, range_m);      // forward distance
        const float ratio = depth / range_m;

        // Map onto radar: forward = up, left/right from ndc_x.
        const float px = cx + ndc_x * r;
        const float py = cy - ratio * r;

        if (std::fabs(px - cx) <= r && std::fabs(py - cy) <= r) {
            d.filled_rect(px - 2.5f, py - 2.5f, 5.0f, 5.0f,
                          s.color_enemy_visible);
        }
    }
}

} // namespace features
