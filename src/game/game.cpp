#include "game/game.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <random>

#include "config/settings.h"
#include "game/offsets_live.h"
#include "game/decrypt.h"
#include "game/debug_log.h"

namespace game {
namespace {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

// Adapter: bridge mem::Reader to the ReadFn signature used by decrypt functions
struct ReadCtx {
    const mem::Reader* reader;
};

bool reader_fn(void* ctx, std::uint64_t addr, void* dst, std::size_t size) {
    auto* rc = static_cast<ReadCtx*>(ctx);
    return rc->reader->read_bytes(static_cast<std::uintptr_t>(addr), dst, size);
}

} // namespace

GameState::GameState() = default;
GameState::~GameState() { stop(); }

Snapshot GameState::copy_latest() const {
    std::lock_guard<std::mutex> lock(snap_mu_);
    return snap_;
}

bool GameState::start() {
    const auto& s = cfg::kSettings;

    dbg::init("wz_debug.log");
    dbg::sep();
    dbg::log("[INIT] WZ-ESP Debug Log\n");
    dbg::log("[INIT] Build: Battle.net 0x6B029255 offsets\n");
    dbg::sep();

    auto pid = mem::find_process_by_name(s.process_name);
    if (!pid) {
        dbg::log("[FAIL] Processo '%ls' nao encontrado\n", s.process_name);
        error_ = L"cod.exe nao encontrado. Abra o jogo primeiro.";
        return false;
    }
    pid_ = *pid;
    dbg::log("[OK]   PID = %u\n", pid_);

    if (!reader_.attach_dev_handle(pid_)) {
        dbg::log("[FAIL] Driver attach falhou\n");
        error_ = L"Falha ao conectar driver Intel NAL. Verifique se o driver esta carregado (sc start IntelNalSvc).";
        return false;
    }
    dbg::log("[OK]   Driver attached\n");

    // Try toolhelp first, fall back to PEB-based via driver reads
    auto mod = mem::find_module(reader_.raw_handle(), s.module_name);
    if (mod) {
        module_base_ = mod->base;
        module_size_ = mod->size;
    } else {
        dbg::log("[WARN] find_module falhou, tentando via PEB...\n");
        auto read_cb = [](std::uintptr_t addr, void* out, std::size_t n, void* ctx) -> bool {
            return static_cast<mem::Reader*>(ctx)->read_bytes(addr, out, n);
        };
        auto mm = mem::find_main_module(reader_.get_peb_address(), read_cb, &reader_);
        if (!mm) {
            dbg::log("[FAIL] Modulo '%ls' nao encontrado\n", s.module_name);
            error_ = L"Modulo do jogo nao encontrado.";
            return false;
        }
        module_base_ = mm->base;
        module_size_ = mm->size;
    }
    dbg::log("[OK]   Module base = 0x%llX  size = 0x%llX\n",
             (unsigned long long)module_base_, (unsigned long long)module_size_);

    if (!init_decrypt_ctx()) {
        error_ = L"Falha no decrypt. Verifique o debug log.";
        return false;
    }

    running_.store(true, std::memory_order_release);
    worker_ = std::thread([this] { thread_main(); });
    dbg::log("[OK]   Worker thread started\n");
    dbg::sep();
    return true;
}

void GameState::stop() {
    running_.store(false, std::memory_order_release);
    if (worker_.joinable()) worker_.join();
    dbg::shutdown();
}

bool GameState::init_decrypt_ctx() {
    ReadCtx ctx{&reader_};
    const auto base = module_base_;

    dbg::sep();
    dbg::log("[DECRYPT] Iniciando decrypt chain...\n");

    // Step 1: Get PEB
    // We need the PEB address for decrypts. Read from process info.
    // With DriversCloud, we walk EPROCESS. For now try NtQueryInformationProcess
    // via a quick helper, or fall back to reading from TEB.
    // The simplest approach: scan for PEB via known TEB location.
    // Actually, with the reader attached, we can use a workaround:
    // Try all PEB modes and see which one produces a valid client_info.
    dbg::log("[DECRYPT] Probing PEB modes...\n");

    // Try to get PEB from ProcessBasicInformation
    peb_ = 0;
#ifdef _WIN32
    {
        typedef LONG(NTAPI* NtQueryInformationProcessFn)(
            HANDLE, ULONG, PVOID, ULONG, PULONG);
        struct PROCESS_BASIC_INFORMATION {
            PVOID Reserved1;
            PVOID PebBaseAddress;
            PVOID Reserved2[2];
            ULONG_PTR UniqueProcessId;
            PVOID Reserved3;
        };

        auto ntdll = GetModuleHandleA("ntdll.dll");
        if (ntdll) {
            auto fn = (NtQueryInformationProcessFn)GetProcAddress(ntdll, "NtQueryInformationProcess");
            if (fn) {
                // We need a handle to the process for this
                HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid_);
                if (hProc) {
                    PROCESS_BASIC_INFORMATION pbi{};
                    ULONG ret_len = 0;
                    if (fn(hProc, 0, &pbi, sizeof(pbi), &ret_len) == 0) {
                        peb_ = reinterpret_cast<std::uint64_t>(pbi.PebBaseAddress);
                    }
                    CloseHandle(hProc);
                }
            }
        }
    }
#endif

    if (peb_) {
        dbg::log("[OK]   PEB = 0x%llX (via NtQueryInformationProcess)\n", (unsigned long long)peb_);
    } else {
        dbg::log("[WARN] PEB nao obtido via NtQueryInformationProcess\n");
        dbg::log("[WARN] Tentando probe por forca bruta...\n");

        // Brute force: try common PEB addresses for the process
        // On Windows 10/11, PEB is typically at 0x000000XXXXXXX000
        // We'll try with peb=0 first (some decrypts don't need real PEB)
        // The decrypt_client_info has fallback modes
    }

    // Step 2: Decrypt client_info
    dbg::log("[DECRYPT] Reading client_info_enc at base+0x%X...\n", (unsigned)off::decrypt_rva::client_info_enc);
    auto enc_ci = reader_.read<std::uint64_t>(static_cast<std::uintptr_t>(base + off::decrypt_rva::client_info_enc));
    if (!enc_ci || *enc_ci == 0) {
        dbg::log("[FAIL] client_info_enc = NULL (jogo pode nao estar em partida)\n");
        // Not fatal - might not be in a match yet
        return true;
    }
    dbg::log("[OK]   client_info_enc = 0x%llX\n", (unsigned long long)*enc_ci);

    // Decrypt client_info (Bnet — single path, no mode)
    client_info_ = decrypt_client_info(reader_fn, &ctx, base, peb_);
    dbg::ptr("client_info", client_info_);

    if (!is_heap(client_info_)) {
        dbg::log("[FAIL] client_info decrypt falhou. Possivel:\n");
        dbg::log("       - PEB errado\n");
        dbg::log("       - Offsets desatualizados\n");
        dbg::log("       - Jogo nao esta em partida\n");
        return true; // Allow startup, will retry each frame
    }

    // Step 3: Decrypt client_base
    dbg::log("[DECRYPT] Reading client_base_enc at client_info+0x%X...\n",
             (unsigned)off::decrypt_rva::client_base_enc);
    dbg::log("[DECRYPT]   client_info=0x%llX peb=0x%llX base=0x%llX\n",
             (unsigned long long)client_info_, (unsigned long long)peb_,
             (unsigned long long)base);
    dbg::log("[DECRYPT]   peb_mode = (peb >> 0x1E) & 0xF = %llu\n",
             (unsigned long long)((peb_ >> 0x1E) & 0xF));
    // Read the raw encrypted value for diagnosis
    auto raw_enc = reader_.read<std::uint64_t>(
        static_cast<std::uintptr_t>(client_info_ + off::decrypt_rva::client_base_enc));
    if (raw_enc) {
        dbg::log("[DECRYPT]   raw_enc = 0x%llX\n", (unsigned long long)*raw_enc);
    } else {
        dbg::log("[DECRYPT]   raw_enc READ FAILED\n");
    }
    client_base_ = decrypt_client_base(reader_fn, &ctx, base, peb_, client_info_);
    dbg::ptr("client_base", client_base_);

    // Step 4: Decrypt bone_base
    dbg::log("[DECRYPT] Reading bone_enc at base+0x%llX...\n",
             (unsigned long long)off::decrypt_rva::bone_enc);
    bone_base_ = decrypt_bone_base(reader_fn, &ctx, base, peb_);
    dbg::ptr("bone_base", bone_base_);

    // Step 5: Test refdef
    dbg::log("[DECRYPT] Testing refdef...\n");
    std::uint64_t refdef_ptr = get_refdef_ptr(reader_fn, &ctx, base);
    dbg::ptr("refdef_ptr", refdef_ptr);
    if (is_heap(refdef_ptr)) {
        RefDef rd_test{};
        if (reader_.read_bytes(static_cast<std::uintptr_t>(refdef_ptr), &rd_test, sizeof(rd_test))) {
            dbg::log("[OK]   refdef: %dx%d  fov=%.1f,%.1f\n",
                     rd_test.width, rd_test.height, rd_test.fov.x, rd_test.fov.y);
        }
    }

    // Step 6: Test camera
    dbg::log("[DECRYPT] Testing camera...\n");
    auto cam_base_ptr = reader_.read<std::uint64_t>(static_cast<std::uintptr_t>(base + off::camera::base));
    if (cam_base_ptr && is_heap(*cam_base_ptr)) {
        dbg::log("[OK]   camera_base_ptr = 0x%llX\n", (unsigned long long)*cam_base_ptr);
        Vec3 cam_pos = decrypt_camera_origin(reader_fn, &ctx, *cam_base_ptr);
        dbg::log("[OK]   camera pos = (%.1f, %.1f, %.1f)\n", cam_pos.x, cam_pos.y, cam_pos.z);
    } else {
        dbg::log("[WARN] camera_base_ptr invalid\n");
    }

    // Step 7: Test first few players
    if (is_heap(client_base_)) {
        dbg::log("[DECRYPT] Scanning first 10 player slots...\n");
        for (int i = 0; i < 10; ++i) {
            std::uint64_t player_addr = client_base_ + i * off::player::size;
            auto valid = reader_.read<std::uint32_t>(
                static_cast<std::uintptr_t>(player_addr + off::player::valid));
            if (valid && *valid != 0) {
                int hp_v = -1;
                if (off::player::health != 0) {
                    auto hp = reader_.read<std::int32_t>(
                        static_cast<std::uintptr_t>(player_addr + off::player::health));
                    hp_v = hp.value_or(-1);
                }
                auto team = reader_.read<std::int32_t>(
                    static_cast<std::uintptr_t>(player_addr + off::player::team));
                dbg::log("  [%d] valid=%u hp=%d team=%d\n",
                         i, *valid, hp_v, team.value_or(-1));
            }
        }
    }

    dbg::sep();
    dbg::log("[DECRYPT] Init completo.\n");
    dbg::sep();
    return true;
}

bool GameState::read_refdef(Refdef& out) {
    ReadCtx ctx{&reader_};
    const auto base = module_base_;

    std::uint64_t refdef_ptr = get_refdef_ptr(reader_fn, &ctx, base);
    if (!is_heap(refdef_ptr)) return false;

    RefDef raw{};
    if (!reader_.read_bytes(static_cast<std::uintptr_t>(refdef_ptr), &raw, sizeof(raw)))
        return false;

    if (raw.width <= 0 || raw.width > 16384 || raw.height <= 0 || raw.height > 16384)
        return false;

    out.width = raw.width;
    out.height = raw.height;
    out.fov_x = raw.fov.x;
    out.fov_y = raw.fov.y;
    out.fov = raw.fov.x > 0.1f ? raw.fov.x : 1.0f;

    // Store axes for IW-style world-to-screen
    out.axis_right   = {raw.axis[0].x, raw.axis[0].y, raw.axis[0].z};
    out.axis_up      = {raw.axis[1].x, raw.axis[1].y, raw.axis[1].z};
    out.axis_forward = {raw.axis[2].x, raw.axis[2].y, raw.axis[2].z};

    // Read camera position
    auto cam_base_ptr = reader_.read<std::uint64_t>(
        static_cast<std::uintptr_t>(base + off::camera::base));
    if (cam_base_ptr && is_heap(*cam_base_ptr)) {
        // Try encrypted camera position first
        Vec3 cam = decrypt_camera_origin(reader_fn, &ctx, *cam_base_ptr);
        if (std::fabs(cam.x) > 0.1f || std::fabs(cam.y) > 0.1f || std::fabs(cam.z) > 0.1f) {
            out.camera_pos = {cam.x, cam.y, cam.z};
        } else {
            // Fallback: raw camera pos at +0x20C
            auto raw_pos = reader_.read<math::Vec3>(
                static_cast<std::uintptr_t>(*cam_base_ptr + off::camera::pos));
            if (raw_pos && raw_pos->plausible()) {
                out.camera_pos = *raw_pos;
            }
        }
    }

    out.valid = true;
    return true;
}

std::string GameState::read_player_name(int index) {
    const auto base = module_base_;
    auto name_arr_ptr = reader_.read<std::uint64_t>(
        static_cast<std::uintptr_t>(base + off::name_array::ptr));
    if (!name_arr_ptr || !is_heap(*name_arr_ptr)) return {};

    std::uint64_t entry = *name_arr_ptr + off::name_array::pos + index * off::name_array::size;
    char buf[64]{};
    if (!reader_.read_bytes(static_cast<std::uintptr_t>(entry + off::name_array::entry_name),
                            buf, sizeof(buf) - 1))
        return {};
    buf[63] = 0;
    for (char& c : buf) if (static_cast<unsigned char>(c) < 0x20 && c != 0) c = '?';
    return std::string(buf);
}

bool GameState::read_players(Snapshot& snap) {
    ReadCtx ctx{&reader_};
    const auto base = module_base_;

    // Re-decrypt each frame (keys can rotate)
    client_info_ = decrypt_client_info(reader_fn, &ctx, base, peb_);
    if (!is_heap(client_info_)) return false;

    client_base_ = decrypt_client_base(reader_fn, &ctx, base, peb_, client_info_);
    if (!is_heap(client_base_)) return false;

    // Read local player index
    auto local_idx_ptr = reader_.read<std::uint64_t>(
        static_cast<std::uintptr_t>(client_info_ + off::local::index));
    int local_index = -1;
    if (local_idx_ptr) {
        auto li = reader_.read<std::int32_t>(
            static_cast<std::uintptr_t>(*local_idx_ptr + off::local::index_pos));
        if (li && *li >= 0 && *li < 155) {
            local_index = *li;
        }
    }
    snap.local_client_num = local_index;

    // Read local team
    if (local_index >= 0) {
        std::uint64_t local_player = client_base_ + local_index * off::player::size;
        auto lt = reader_.read<std::int32_t>(
            static_cast<std::uintptr_t>(local_player + off::player::team));
        snap.local_team = lt.value_or(-1);
    }

    // Read all players
    constexpr int MAX_PLAYERS = 155;
    snap.players.reserve(MAX_PLAYERS);

    for (int i = 0; i < MAX_PLAYERS; ++i) {
        if (i == local_index) continue;

        std::uint64_t player_addr = client_base_ + i * off::player::size;

        auto valid = reader_.read<std::uint32_t>(
            static_cast<std::uintptr_t>(player_addr + off::player::valid));
        if (!valid || *valid == 0) continue;

        // Health: if offset is known, read it; otherwise assume alive
        std::int32_t hp_val = 100;
        if (off::player::health != 0) {
            auto hp = reader_.read<std::int32_t>(
                static_cast<std::uintptr_t>(player_addr + off::player::health));
            if (!hp || *hp <= 0 || *hp > 1000) continue;
            hp_val = *hp;
        }

        // Position: player has a pointer at pos offset -> then read pos_data
        auto pos_ptr = reader_.read<std::uint64_t>(
            static_cast<std::uintptr_t>(player_addr + off::player::pos));
        math::Vec3 position{};
        if (pos_ptr && is_heap(*pos_ptr)) {
            auto p = reader_.read<math::Vec3>(
                static_cast<std::uintptr_t>(*pos_ptr + off::player::pos_data));
            if (p && p->plausible()) {
                position = *p;
            } else {
                continue;
            }
        } else {
            continue;
        }

        auto team = reader_.read<std::int32_t>(
            static_cast<std::uintptr_t>(player_addr + off::player::team));

        Player pl{};
        pl.client_num = i;
        pl.position = position;
        pl.health = hp_val;
        pl.max_health = 100;
        pl.team = team.value_or(-1);
        pl.alive = true;
        pl.name = read_player_name(i);

        snap.players.push_back(std::move(pl));
    }

    return true;
}

void GameState::thread_main() {
    const int base_ms = std::max(1, 1000 / std::max(1, cfg::kSettings.snapshot_hz));

    std::mt19937 rng(static_cast<std::uint32_t>(
        Clock::now().time_since_epoch().count() & 0xFFFFFFFFu));
    std::uniform_int_distribution<int> jitter(-base_ms / 5, base_ms / 5);

    std::uint64_t frame = 0;
    int consecutive_fails = 0;

    while (running_.load(std::memory_order_acquire)) {
        const auto t0 = Clock::now();

        Snapshot next{};
        next.frame_id = ++frame;

        if (!read_refdef(next.refdef)) {
            next.refdef.valid = false;
        }

        if (!read_players(next)) {
            ++consecutive_fails;
            if (consecutive_fails == 100 && frame > 100) {
                dbg::log("[WARN] 100 frames consecutivos sem players\n");
                dbg::log("[WARN] Verifique se esta em partida\n");
            }
        } else {
            if (consecutive_fails > 50) {
                dbg::log("[OK]   Players encontrados apos %d fails (frame %llu)\n",
                         consecutive_fails, (unsigned long long)frame);
            }
            consecutive_fails = 0;
        }

        // Log first successful frame
        static bool first_frame_logged = false;
        if (!first_frame_logged && !next.players.empty()) {
            first_frame_logged = true;
            dbg::sep();
            dbg::log("[FRAME] Primeiro frame com %zu players!\n", next.players.size());
            dbg::log("[FRAME] Local index=%d team=%d\n",
                     next.local_client_num, next.local_team);
            dbg::log("[FRAME] Refdef: %dx%d valid=%d\n",
                     next.refdef.width, next.refdef.height, next.refdef.valid);
            for (size_t j = 0; j < std::min<size_t>(3, next.players.size()); ++j) {
                auto& p = next.players[j];
                dbg::log("  Player[%d] '%s' hp=%d team=%d pos=(%.0f,%.0f,%.0f)\n",
                         p.client_num, p.name.c_str(), p.health, p.team,
                         p.position.x, p.position.y, p.position.z);
            }
            dbg::sep();
        }

        {
            std::lock_guard<std::mutex> lock(snap_mu_);
            snap_ = std::move(next);
        }

        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            Clock::now() - t0).count();
        int sleep_ms = std::max(0, base_ms - static_cast<int>(elapsed_ms) + jitter(rng));
        if (sleep_ms > 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(sleep_ms));
        }
    }
}

} // namespace game
