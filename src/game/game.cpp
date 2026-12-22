#include "game/game.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <random>

#include "config/offsets.h"
#include "config/settings.h"
#include "stealth/patternscan.h"

namespace game {
namespace {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

constexpr auto kEntityCacheTtl = std::chrono::milliseconds(2000);

bool all_required_offsets_known() {
    using cfg::is_known;
    const auto& o = cfg::offsets();
    return is_known(o.refdef)
        && is_known(o.refdef_view_matrix)
        && is_known(o.refdef_width)
        && is_known(o.refdef_height)
        && is_known(o.local_client_index)
        && is_known(o.client_info_array)
        && is_known(o.client_info_stride)
        && is_known(o.client_info_name)
        && is_known(o.client_info_team)
        && is_known(o.entity_array)
        && is_known(o.entity_stride)
        && is_known(o.entity_pos)
        && is_known(o.entity_team)
        && is_known(o.entity_health)
        && is_known(o.entity_valid)
        && is_known(o.entity_client_num);
}

// See game.h / OFFSETS.md §Pointer decryption for how to transcribe the real
// routine. Leaving this as identity (or returning 0) is the correct
// behaviour for an un-dumped build; the resolver then skips the frame
// instead of inventing an address.
std::uintptr_t decrypt_entity_array_ptr(std::uintptr_t encrypted,
                                        const mem::Reader& reader) {
    (void)reader;
    return encrypted;
}

} // namespace

GameState::GameState() = default;

GameState::~GameState() { stop(); }

std::uintptr_t GameState::rva(std::uintptr_t off) const noexcept {
    return module_.base + off;
}

Snapshot GameState::copy_latest() const {
    std::lock_guard<std::mutex> lock(snap_mu_);
    return snap_;
}

bool GameState::start() {
    const auto& s = cfg::kSettings;

    auto pid = mem::find_process_by_name(s.process_name);
    if (!pid) { error_ = L"Target process not running."; return false; }
    pid_ = *pid;

    if (!reader_.attach_dev_handle(pid_)) {
        error_ = L"Failed to attach reader. In a stealth build this call is "
                 L"replaced by the driver IOCTL.";
        return false;
    }

    auto mod = mem::find_module(reader_.raw_handle(), s.module_name);
    if (!mod) { error_ = L"Target module not found."; return false; }
    module_ = *mod;

    if (cfg::offsets().build.expected_module_size != 0
        && module_.size != cfg::offsets().build.expected_module_size) {
        error_ = L"Module size mismatch — offsets dumped against a different build.";
        return false;
    }

    // Resolve any patterns provided by offsets.ini into numeric offsets.
    // Each resolved pattern overrides the numeric field; a failing pattern
    // falls back to whatever the INI's numeric value was. If both are
    // UNKNOWN the resolver still refuses to run.
    auto resolve = [&](const cfg::PatternRef& pat, std::uintptr_t& dest) {
        if (pat.pattern.empty()) return;
        auto parsed = stealth::parse_pattern(pat.pattern);
        if (!parsed.valid) return;
        auto hit = stealth::scan_module_text(reader_, module_.base, module_.size, parsed);
        if (!hit) return;
        auto abs = stealth::resolve_rip32(reader_, *hit, pat.dsp_offset, pat.instr_size);
        if (!abs) return;
        // Patterns resolve to absolute addresses; the Offsets table is in
        // RVA space, so subtract the module base.
        if (*abs >= module_.base && (*abs - module_.base) < module_.size) {
            dest = *abs - module_.base;
        }
    };
    auto& o = cfg::offsets();
    resolve(o.pat_refdef,             o.refdef);
    resolve(o.pat_entity_array,       o.entity_array);
    resolve(o.pat_local_client_index, o.local_client_index);
    resolve(o.pat_client_info_array,  o.client_info_array);

    // Re-check offsets after pattern resolution — a pattern may have filled
    // in a field the INI left UNKNOWN.
    if (!all_required_offsets_known()) {
        error_ = L"Required offsets still UNKNOWN after pattern resolution.";
        return false;
    }

    running_.store(true, std::memory_order_release);
    worker_ = std::thread([this] { thread_main(); });
    return true;
}

void GameState::stop() {
    running_.store(false, std::memory_order_release);
    if (worker_.joinable()) worker_.join();
}

bool GameState::read_refdef(Refdef& out) const {
    const auto& o = cfg::offsets();
    const auto refdef_addr = rva(o.refdef);

    auto m = reader_.read<math::Matrix4x4>(refdef_addr + o.refdef_view_matrix);
    if (!m) return false;
    out.view_proj = *m;

    if (auto w = reader_.read<int>(refdef_addr + o.refdef_width); w && *w > 0 && *w <= 16384) {
        out.width = *w;
    } else return false;
    if (auto h = reader_.read<int>(refdef_addr + o.refdef_height); h && *h > 0 && *h <= 16384) {
        out.height = *h;
    } else return false;
    if (cfg::is_known(o.refdef_fov)) {
        if (auto f = reader_.read<float>(refdef_addr + o.refdef_fov); f && *f > 1.0f && *f < 179.0f) {
            out.fov = *f;
        }
    }
    out.valid = true;
    return true;
}

bool GameState::read_local(int& client_num, int& team) const {
    const auto& o = cfg::offsets();
    auto ci = reader_.read<int>(rva(o.local_client_index));
    if (!ci || *ci < 0 || *ci >= static_cast<int>(o.entity_max_count)) return false;
    client_num = *ci;
    team = read_client_team(client_num);
    return true;
}

std::uintptr_t GameState::resolve_entity_array() {
    const auto& o = cfg::offsets();

    // Fast path: cached value still within TTL.
    const auto now = Clock::now().time_since_epoch().count();
    const auto expiry = entity_cache_expiry_.load(std::memory_order_acquire);
    if (now < expiry) {
        const auto cached = entity_cache_addr_.load(std::memory_order_acquire);
        if (cached != 0) return cached;
    }

    std::uintptr_t resolved = 0;
    if (!o.entity_array_encrypted) {
        resolved = rva(o.entity_array);
    } else if (auto enc = reader_.read<std::uintptr_t>(rva(o.entity_array))) {
        const auto dec = decrypt_entity_array_ptr(*enc, reader_);
        if (mem::Reader::plausible_ptr(dec)) resolved = dec;
    }

    entity_cache_addr_.store(resolved, std::memory_order_release);
    const auto new_expiry = (Clock::now() + kEntityCacheTtl).time_since_epoch().count();
    entity_cache_expiry_.store(new_expiry, std::memory_order_release);
    return resolved;
}

std::string GameState::read_client_name(int client_num) const {
    const auto& o = cfg::offsets();
    const auto base = rva(o.client_info_array) + o.client_info_stride * client_num;
    std::string buf;
    buf.resize(o.client_info_name_size);
    if (!reader_.read_bytes(base + o.client_info_name, buf.data(), buf.size())) return {};
    buf.resize(std::strlen(buf.c_str()));
    for (char& c : buf) if (static_cast<unsigned char>(c) < 0x20) c = '?';
    return buf;
}

int GameState::read_client_team(int client_num) const {
    const auto& o = cfg::offsets();
    const auto base = rva(o.client_info_array) + o.client_info_stride * client_num;
    return reader_.read<int>(base + o.client_info_team).value_or(-1);
}

bool GameState::read_one_player(std::uintptr_t ent_addr,
                                int client_num,
                                Player& out) const {
    const auto& o = cfg::offsets();

    auto valid = reader_.read<std::uint8_t>(ent_addr + o.entity_valid);
    if (!valid || *valid == 0) return false;

    if (cfg::is_known(o.entity_dead)) {
        if (auto dead = reader_.read<std::uint8_t>(ent_addr + o.entity_dead); dead && *dead) return false;
    }

    auto pos = reader_.read<math::Vec3>(ent_addr + o.entity_pos);
    if (!pos || !pos->plausible()) return false;

    auto hp = reader_.read<int>(ent_addr + o.entity_health);
    if (!hp || *hp <= 0 || *hp > 1000) return false;

    auto team = reader_.read<int>(ent_addr + o.entity_team);

    out.position   = *pos;
    out.health     = *hp;
    out.max_health = reader_.read<int>(ent_addr + o.entity_max_health).value_or(100);
    out.team       = team.value_or(-1);
    out.client_num = client_num;
    out.alive      = true;
    out.name       = read_client_name(client_num);

    if (cfg::kSettings.esp_skeleton
        && cfg::is_known(o.entity_bone_base)
        && cfg::is_known(o.bone_pos_in_matrix)
        && o.bone_count > 0) {
        out.bones.clear();
        out.bones.reserve(o.bone_count);
        const auto bone_base_addr = ent_addr + o.entity_bone_base;
        for (std::uintptr_t i = 0; i < o.bone_count; ++i) {
            auto bp = reader_.read<math::Vec3>(bone_base_addr + i * o.bone_stride + o.bone_pos_in_matrix);
            out.bones.push_back(bp.value_or(math::Vec3{}));
        }
    }
    return true;
}

void GameState::thread_main() {
    const auto& o = cfg::offsets();
    const int base_ms = std::max(1, 1000 / std::max(1, cfg::kSettings.snapshot_hz));

    // Jitter the sampling cadence by +/-20% so the access pattern on the
    // target's address space isn't a perfect metronome.
    std::mt19937 rng(static_cast<std::uint32_t>(
        Clock::now().time_since_epoch().count() & 0xFFFFFFFFu));
    std::uniform_int_distribution<int> jitter(-base_ms / 5, base_ms / 5);

    std::uint64_t frame = 0;
    while (running_.load(std::memory_order_acquire)) {
        const auto t0 = Clock::now();

        Snapshot next{};
        next.frame_id = ++frame;

        if (!read_refdef(next.refdef)) next.refdef.valid = false;
        if (!read_local(next.local_client_num, next.local_team)) {
            next.local_client_num = -1;
            next.local_team = -1;
        }

        const auto ent_base = resolve_entity_array();
        if (ent_base != 0) {
            const std::uintptr_t max_count = std::min<std::uintptr_t>(o.entity_max_count, 1024);
            next.players.reserve(max_count);
            for (std::uintptr_t i = 0; i < max_count; ++i) {
                if (static_cast<int>(i) == next.local_client_num) continue;
                const auto ent_addr = ent_base + i * o.entity_stride;
                Player p{};
                if (read_one_player(ent_addr, static_cast<int>(i), p)) {
                    next.players.push_back(std::move(p));
                }
            }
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
