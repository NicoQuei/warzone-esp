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

int main() {
    SetConsoleTitleW(L"WZ-ESP Debug");

    if (stealth::suspicious_debug_state()) {
        wprintf(L"[FAIL] Anti-tamper check falhou\n");
        system("pause");
        return 0;
    }

    const auto ini_path = exe_dir() + L"\\offsets.ini";
    if (std::filesystem::exists(ini_path))
        cfg::load_offsets_ini(ini_path.c_str());

    game::GameState gs;
    const bool attached = gs.start();
    if (!attached) {
        auto err = gs.latest_error();
        if (!err.empty()) {
            wprintf(L"[FAIL] %ls\n", err.c_str());
        }
        wprintf(L"\nPressione Enter para sair...\n");
        system("pause");
        return 1;
    }

    render::Overlay overlay;
    const auto cls = stealth::random_class_name();
    wprintf(L"[INIT] Criando overlay...\n");
    if (!overlay.create(cls.c_str())) {
        wprintf(L"[FAIL] Overlay creation failed.\n");
        system("pause");
        return 1;
    }
    wprintf(L"[OK]   Overlay criado. Jogo deve mostrar ESP.\n");
    wprintf(L"[INFO] F7 = toggle ESP | F8 = sair\n");

    stealth::wipe_own_headers();

    __try {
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
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        wprintf(L"\n[CRASH] Excecao no overlay loop: 0x%08lX\n",
                GetExceptionCode());
    }

    gs.stop();
    wprintf(L"\n[EXIT] Programa encerrado.\n");
    system("pause");
    return 0;
}
