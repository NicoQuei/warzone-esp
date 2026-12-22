#include <cstdio>
#include <filesystem>

#include <windows.h>

#include "config/offsets.h"
#include "config/settings.h"
#include "features/crosshair.h"
#include "features/esp.h"
#include "features/radar.h"
#include "game/game.h"
#include "render/drawing.h"
#include "render/overlay.h"
#include "stealth/rand_name.h"
#include "stealth/self.h"

namespace {

std::wstring exe_dir() {
    wchar_t buf[MAX_PATH]{};
    GetModuleFileNameW(nullptr, buf, MAX_PATH);
    std::filesystem::path p(buf);
    return p.parent_path().wstring();
}

void draw_status(const render::FrameContext& fc, bool attached) {
    render::Draw d(fc);
    const cfg::Color text{0.9f, 0.9f, 0.9f, 1.0f};
    const char* line = attached
        ? "ESP: running  |  F7 toggle  |  F8 exit"
        : "ESP: waiting for game / offsets — check offsets.ini";
    d.text(16.0f, 16.0f, line, text, 14.0f, true);
}

} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    // Early anti-tamper self-check. A false positive (unusual debug flags)
    // exits cleanly; false negatives are fine — this is best-effort.
    if (stealth::suspicious_debug_state()) {
        return 0;
    }

    // Load offsets.ini sitting next to the exe. Fields not in the INI stay
    // at their header defaults (UNKNOWN), and the resolver refuses to run
    // until they are known — which keeps the UI from painting garbage.
    // With hardcoded offsets (build 0x6A6D4AEF), INI is optional fallback
    const auto ini_path = exe_dir() + L"\\offsets.ini";
    if (std::filesystem::exists(ini_path))
        cfg::load_offsets_ini(ini_path.c_str());

    game::GameState gs;
    const bool attached = gs.start();
    if (!attached) {
        // Show error in a message box for non-technical users
        auto err = gs.latest_error();
        if (!err.empty()) {
            MessageBoxW(nullptr, err.c_str(), L"WZ-ESP", MB_ICONWARNING);
        }
    }

    render::Overlay overlay;
    // Random per-session window-class name — no static string to signature.
    const auto cls = stealth::random_class_name();
    if (!overlay.create(cls.c_str())) {
        MessageBoxW(nullptr, L"Overlay creation failed.", L"", MB_ICONERROR);
        return 1;
    }

    // Wipe our own PE headers once rendering is up and running, so a memory
    // dump of this process does not expose the DOS stub, NT headers, section
    // table or import names at a stable offset. Everything after this point
    // only needs the hashed import resolver.
    stealth::wipe_own_headers();

    overlay.run([&](const render::FrameContext& fc) {
        if (!attached) {
            draw_status(fc, false);
            return;
        }
        const auto snap = gs.copy_latest();
        features::draw_esp(fc, snap);
        features::draw_radar(fc, snap);
        features::draw_crosshair(fc);
        draw_status(fc, true);
    });

    gs.stop();
    return 0;
}
