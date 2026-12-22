#pragma once

#include "game/structs.h"
#include "render/drawing.h"
#include "render/overlay.h"

namespace features {

// Draws ESP for every eligible entity in `snap`. Enemy filtering is applied
// if Settings::esp_only_enemies is on and the local team is known.
void draw_esp(const render::FrameContext& fc, const game::Snapshot& snap);

} // namespace features
