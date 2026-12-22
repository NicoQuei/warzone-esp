#pragma once

#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#include <thread>

#include "game/structs.h"
#include "memory/process.h"
#include "memory/reader.h"

namespace game {

// GameState runs a background reader thread that samples the target process
// at (1000 / snapshot_hz) ms +/- 20% jitter and publishes a validated
// Snapshot. The UI thread calls copy_latest() to take a consistent copy
// under a short-held mutex; the mutex is uncontended in steady state because
// writer and reader rarely overlap.
class GameState {
public:
    GameState();
    ~GameState();

    GameState(const GameState&) = delete;
    GameState& operator=(const GameState&) = delete;

    bool start();
    void stop();

    // Consistent snapshot copy. Safe to call at any time; blocks only for
    // the duration of a std::swap when the writer happens to be publishing.
    Snapshot copy_latest() const;

    const std::wstring& latest_error() const { return error_; }
    bool is_running() const { return running_.load(std::memory_order_acquire); }
    std::uintptr_t rva(std::uintptr_t off) const noexcept;

private:
    void thread_main();
    bool read_refdef(Refdef& out) const;
    bool read_local(int& client_num, int& team) const;
    std::uintptr_t resolve_entity_array();
    bool read_one_player(std::uintptr_t ent_addr, int client_num, Player& out) const;
    std::string read_client_name(int client_num) const;
    int read_client_team(int client_num) const;

    mem::Reader              reader_;
    mem::ModuleInfo          module_{};
    DWORD                    pid_{0};

    std::thread              worker_;
    std::atomic<bool>        running_{false};

    mutable std::mutex       snap_mu_;
    Snapshot                 snap_{};

    // Cached decrypted entity-array pointer, with a short TTL. The decrypt
    // keys change rarely (once per session), so re-decrypting on every
    // frame is wasted work and leaves an unnecessarily consistent read
    // pattern on the encrypted globals.
    std::atomic<std::uintptr_t>                 entity_cache_addr_{0};
    std::atomic<std::chrono::steady_clock::rep> entity_cache_expiry_{0};

    std::wstring             error_;
};

} // namespace game
