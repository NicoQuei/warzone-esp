#include "features/crosshair.h"

#include "render/drawing.h"

namespace features {

void draw_crosshair(const render::FrameContext& fc) {
    render::Draw d(fc);
    const float cx = fc.width  * 0.5f;
    const float cy = fc.height * 0.5f;
    const float gap = 3.0f;
    const float len = 7.0f;
    const cfg::Color edge = {0.0f, 0.0f, 0.0f, 0.9f};
    const cfg::Color line = {0.0f, 1.0f, 0.7f, 1.0f};

    // Outline (drawn first, thicker).
    d.line(cx - len - 1, cy, cx - gap + 1, cy, edge, 3.0f);
    d.line(cx + gap - 1, cy, cx + len + 1, cy, edge, 3.0f);
    d.line(cx, cy - len - 1, cx, cy - gap + 1, edge, 3.0f);
    d.line(cx, cy + gap - 1, cx, cy + len + 1, edge, 3.0f);

    // Core.
    d.line(cx - len, cy, cx - gap, cy, line, 1.0f);
    d.line(cx + gap, cy, cx + len, cy, line, 1.0f);
    d.line(cx, cy - len, cx, cy - gap, line, 1.0f);
    d.line(cx, cy + gap, cx, cy + len, line, 1.0f);
}

} // namespace features
