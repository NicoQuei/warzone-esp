#pragma once

#include "game/structs.h"
#include "render/overlay.h"

namespace features {

// Draws a 2D radar in a corner of the screen. Local camera is at the centre
// of the radar; enemies are plotted relative to the camera's view direction
// so forward is up on the radar. Range is settable in meters.
void draw_radar(const render::FrameContext& fc,
                const game::Snapshot& snap,
                float size_px = 220.0f,
                float range_m = 150.0f);

} // namespace features
