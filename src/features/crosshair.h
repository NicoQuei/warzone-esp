#pragma once

#include "render/overlay.h"

namespace features {

// Static crosshair at screen centre. Uses a small plus with a 1-pixel gap so
// it stays visible on any background without blocking the pixel the game
// renders at the aimpoint.
void draw_crosshair(const render::FrameContext& fc);

} // namespace features
