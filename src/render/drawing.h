#pragma once

#include <string>
#include <string_view>

#include "config/settings.h"
#include "render/overlay.h"

namespace render {

// Small set of primitives on top of Direct2D. All colors are RGBA in [0..1].
// Text is rendered with a 1px black outline so it stays legible over any
// background.
class Draw {
public:
    explicit Draw(const FrameContext& fc);

    void line(float x1, float y1, float x2, float y2, cfg::Color c, float thickness = 1.0f) const;
    void rect(float x, float y, float w, float h, cfg::Color c, float thickness = 1.0f) const;
    void filled_rect(float x, float y, float w, float h, cfg::Color c) const;
    void box_outlined(float x, float y, float w, float h, cfg::Color edge, cfg::Color fill) const;

    // Draws a vertical health bar on the left side of (x, y, w, h). Health
    // and max_health are clamped. Color lerps from empty → full by ratio.
    void health_bar(float x, float y, float w, float h, int health, int max_health,
                    cfg::Color full, cfg::Color empty) const;

    void text(float x, float y, std::string_view s, cfg::Color c,
              float size = 12.0f, bool outline = true) const;

private:
    const FrameContext& fc_;
};

} // namespace render
