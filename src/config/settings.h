#pragma once

#include <cstdint>

namespace cfg {

struct Color { float r, g, b, a; };

struct Settings {
    // ---- Target process ----
    const wchar_t* process_name = L"cod.exe";
    const wchar_t* module_name  = L"cod.exe";

    // ---- Refresh ----
    int snapshot_hz = 60;  // reads per second from the target

    // ---- ESP toggles ----
    bool esp_box       = true;
    bool esp_name      = true;
    bool esp_distance  = true;
    bool esp_healthbar = true;
    bool esp_skeleton  = false; // only usable once bone offsets are filled
    bool esp_only_enemies = true;

    // ---- Visual ----
    Color color_enemy_visible   = {1.0f, 0.2f, 0.2f, 1.0f};
    Color color_enemy_box_fill  = {0.0f, 0.0f, 0.0f, 0.35f};
    Color color_health_full     = {0.2f, 1.0f, 0.2f, 1.0f};
    Color color_health_empty    = {1.0f, 0.1f, 0.1f, 1.0f};
    Color color_text            = {1.0f, 1.0f, 1.0f, 1.0f};
    Color color_text_shadow     = {0.0f, 0.0f, 0.0f, 1.0f};

    float min_draw_w = 0.01f; // clip-space w below which an entity is culled
    float max_distance_m = 500.0f;

    // ---- Overlay cloaking ----
    bool exclude_from_capture = true;  // WDA_EXCLUDEFROMCAPTURE
    bool noactivate_window    = true;  // WS_EX_NOACTIVATE

    // ---- Hotkeys ----
    int key_toggle_overlay = 0x76; // VK_F7
    int key_exit           = 0x77; // VK_F8
};

inline constexpr Settings kSettings{};

} // namespace cfg
