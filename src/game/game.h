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

class GameState {
public:
    GameState();
    ~GameState();

    GameState(const GameState&) = delete;
    GameState& operator=(const GameState&) = delete;

    bool start();
    void stop();

    Snapshot copy_latest() const;

    const std::wstring& latest_error() const { return error_; }
    bool is_running() const { return running_.load(std::memory_order_acquire); }

private:
    void thread_main();
    bool init_decrypt_ctx();
    bool read_refdef(Refdef& out);
    bool read_players(Snapshot& snap);
    std::string read_player_name(int index);

    mem::Reader              reader_;
    DWORD                    pid_{0};
    std::uint64_t            module_base_{0};
    std::uint64_t            module_size_{0};

    // Decrypt state
    std::uint64_t            peb_{0};
    std::uint64_t            client_info_{0};
    std::uint64_t            client_base_{0};
    std::uint64_t            bone_base_{0};
    int                      peb_mode_{-1};

    std::thread              worker_;
    std::atomic<bool>        running_{false};

    mutable std::mutex       snap_mu_;
    Snapshot                 snap_{};

    std::wstring             error_;
};

} // namespace game
