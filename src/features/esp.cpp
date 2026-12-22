#include "features/esp.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <string>
#include <vector>

#include "config/settings.h"

namespace features {
namespace {

std::string format_distance(float m) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%.0fm", m);
    return buf;
}

void approx_box_from_point(math::Vec2 screen, float dist_m,
                           float screen_w, float screen_h,
                           float& out_x, float& out_y,
                           float& out_w, float& out_h) {
    (void)screen_w;
    const float px_at_10m = screen_h * 0.185f;
    const float h = std::clamp(px_at_10m * (10.0f / std::max(dist_m, 1.0f)), 12.0f, 1000.0f);
    const float w = h * 0.45f;
    out_x = screen.x - w * 0.5f;
    out_y = screen.y - h;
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

    struct Entry { std::size_t idx; float depth; };
    std::vector<Entry> order;
    order.reserve(snap.players.size());

    for (std::size_t i = 0; i < snap.players.size(); ++i) {
        const auto& p = snap.players[i];
        if (!p.alive) continue;
        if (s.esp_only_enemies && snap.local_team != -1 && p.team == snap.local_team) continue;

        math::Vec2 screen_pos{};
        float depth = 0;
        if (!snap.refdef.world_to_screen(p.position, screen_pos, depth)) continue;
        if (depth > s.max_distance_m) continue;

        order.push_back({i, depth});
    }

    // Far-first so near boxes draw on top
    std::sort(order.begin(), order.end(),
              [](const Entry& a, const Entry& b){ return a.depth > b.depth; });

    for (const auto& e : order) {
        const auto& p = snap.players[e.idx];

        math::Vec2 feet{};
        float depth = 0;
        if (!snap.refdef.world_to_screen(p.position, feet, depth)) continue;

        float bx, by, bw, bh;
        approx_box_from_point(feet, depth, screen_w, screen_h, bx, by, bw, bh);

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
            const auto label = format_distance(depth);
            draw.text(bx, by + bh + 2.0f, label, s.color_text, 11.0f, true);
        }
    }
}

} // namespace features
