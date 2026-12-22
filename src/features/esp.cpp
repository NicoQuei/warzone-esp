#include "features/esp.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <string>
#include <vector>

#include "config/offsets.h"
#include "config/settings.h"
#include "math/world2screen.h"

namespace features {
namespace {

std::string format_distance(float m) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%.0fm", m);
    return buf;
}

// A simple box height from distance (meters -> pixels) when bones are not
// available. Tuned assumption: a ~1.8m-tall player at 10m shows ~200px tall
// at FOV 90 on 1080p; scales inversely with distance.
void approx_box_from_point(math::Vec2 screen, float dist_m,
                           float screen_w, float screen_h,
                           float& out_x, float& out_y,
                           float& out_w, float& out_h) {
    (void)screen_w;
    const float px_at_10m = screen_h * 0.185f;
    const float h = std::clamp(px_at_10m * (10.0f / std::max(dist_m, 1.0f)), 12.0f, 1000.0f);
    const float w = h * 0.45f;
    out_x = screen.x - w * 0.5f;
    out_y = screen.y - h; // feet at `screen`, head above
    out_w = w;
    out_h = h;
}

} // namespace

void draw_esp(const render::FrameContext& fc, const game::Snapshot& snap) {
    const auto& s = cfg::kSettings;
    if (!snap.refdef.valid) return;

    render::Draw draw(fc);

    const float screen_w = fc.width;
    const float screen_h = fc.height;

    // Build an index sorted by distance (far-first) so near boxes draw on
    // top of far boxes and overlap looks right.
    struct Entry { std::size_t idx; float w; };
    std::vector<Entry> order;
    order.reserve(snap.players.size());
    for (std::size_t i = 0; i < snap.players.size(); ++i) {
        const auto& p = snap.players[i];
        if (!p.alive) continue;
        if (s.esp_only_enemies && snap.local_team != -1 && p.team == snap.local_team) continue;
        const auto& m = snap.refdef.view_proj;
        const float cw = p.position.x * m.m[0][3] + p.position.y * m.m[1][3]
                       + p.position.z * m.m[2][3] + m.m[3][3];
        if (cw <= 0.05f || cw > s.max_distance_m * 2.0f) continue;
        order.push_back({i, cw});
    }
    std::sort(order.begin(), order.end(),
              [](const Entry& a, const Entry& b){ return a.w > b.w; });

    for (const auto& e : order) {
        const auto& p = snap.players[e.idx];

        math::Vec2 feet{};
        float depth_w = e.w;
        if (!math::world_to_screen(snap.refdef.view_proj, p.position,
                                   screen_w, screen_h, feet, depth_w)) {
            continue;
        }

        float bx, by, bw, bh;

        // If we have a head bone, derive the box from head→feet directly.
        bool used_bones = false;
        if (s.esp_skeleton && !p.bones.empty()
            && cfg::kOffsets.bone_head >= 0
            && static_cast<std::size_t>(cfg::kOffsets.bone_head) < p.bones.size()) {
            math::Vec2 head_s{};
            float head_w = 0.0f;
            const auto& head = p.bones[cfg::kOffsets.bone_head];
            if (head.plausible()
                && math::world_to_screen(snap.refdef.view_proj, head,
                                         screen_w, screen_h, head_s, head_w)) {
                const float h = std::max(10.0f, feet.y - head_s.y);
                const float w = h * 0.45f;
                bx = feet.x - w * 0.5f;
                by = head_s.y;
                bw = w;
                bh = h;
                used_bones = true;
            }
        }

        if (!used_bones) {
            approx_box_from_point(feet, depth_w, screen_w, screen_h, bx, by, bw, bh);
        }

        // Cull anything off-screen with a one-box margin.
        if (bx + bw < -bw || bx > screen_w + bw) continue;
        if (by + bh < -bh || by > screen_h + bh) continue;

        if (s.esp_box) {
            draw.box_outlined(bx, by, bw, bh,
                              s.color_enemy_visible,
                              s.color_enemy_box_fill);
        }

        if (s.esp_healthbar) {
            draw.health_bar(bx - 6.0f, by, 3.0f, bh,
                            p.health, p.max_health,
                            s.color_health_full, s.color_health_empty);
        }

        if (s.esp_name && !p.name.empty()) {
            draw.text(bx, by - 16.0f, p.name, s.color_text, 12.0f, true);
        }

        if (s.esp_distance) {
            const auto label = format_distance(depth_w);
            draw.text(bx, by + bh + 2.0f, label, s.color_text, 11.0f, true);
        }

        if (s.esp_skeleton && !p.bones.empty()) {
            const int idx[][2] = {
                {cfg::kOffsets.bone_head,       cfg::kOffsets.bone_neck},
                {cfg::kOffsets.bone_neck,       cfg::kOffsets.bone_chest},
                {cfg::kOffsets.bone_chest,      cfg::kOffsets.bone_pelvis},
                {cfg::kOffsets.bone_neck,       cfg::kOffsets.bone_shoulder_l},
                {cfg::kOffsets.bone_neck,       cfg::kOffsets.bone_shoulder_r},
                {cfg::kOffsets.bone_shoulder_l, cfg::kOffsets.bone_elbow_l},
                {cfg::kOffsets.bone_shoulder_r, cfg::kOffsets.bone_elbow_r},
                {cfg::kOffsets.bone_elbow_l,    cfg::kOffsets.bone_hand_l},
                {cfg::kOffsets.bone_elbow_r,    cfg::kOffsets.bone_hand_r},
                {cfg::kOffsets.bone_pelvis,     cfg::kOffsets.bone_knee_l},
                {cfg::kOffsets.bone_pelvis,     cfg::kOffsets.bone_knee_r},
                {cfg::kOffsets.bone_knee_l,     cfg::kOffsets.bone_foot_l},
                {cfg::kOffsets.bone_knee_r,     cfg::kOffsets.bone_foot_r},
            };
            for (const auto& pair : idx) {
                if (pair[0] < 0 || pair[1] < 0) continue;
                const auto a = static_cast<std::size_t>(pair[0]);
                const auto b = static_cast<std::size_t>(pair[1]);
                if (a >= p.bones.size() || b >= p.bones.size()) continue;

                math::Vec2 sa{}, sb{};
                float wa = 0.0f, wb = 0.0f;
                if (!math::world_to_screen(snap.refdef.view_proj, p.bones[a],
                                           screen_w, screen_h, sa, wa)) continue;
                if (!math::world_to_screen(snap.refdef.view_proj, p.bones[b],
                                           screen_w, screen_h, sb, wb)) continue;
                draw.line(sa.x, sa.y, sb.x, sb.y, s.color_enemy_visible, 1.0f);
            }
        }
    }
}

} // namespace features
