#pragma once
// debug_log.h — console + file debug logging for offset/decrypt troubleshooting
#include <cstdio>
#include <cstdarg>
#include <cstdint>

#ifdef _WIN32
#include <windows.h>
#endif

namespace dbg {

inline FILE* g_log_file = nullptr;
inline bool  g_enabled  = true;

inline void init(const char* path = "wz_debug.log") {
#ifdef _WIN32
    AllocConsole();
    SetConsoleTitleA("WZ-ESP Debug");
    freopen("CONOUT$", "w", stdout);
    freopen("CONOUT$", "w", stderr);
#endif
    g_log_file = fopen(path, "w");
    g_enabled = true;
}

inline void shutdown() {
    if (g_log_file) { fclose(g_log_file); g_log_file = nullptr; }
}

inline void log(const char* fmt, ...) {
    if (!g_enabled) return;
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    if (g_log_file) {
        va_start(ap, fmt);
        vfprintf(g_log_file, fmt, ap);
        va_end(ap);
        fflush(g_log_file);
    }
}

inline void ptr(const char* name, std::uint64_t val) {
    if (is_heap(val))
        log("[OK]  %-25s = 0x%llX\n", name, (unsigned long long)val);
    else if (val == 0)
        log("[FAIL] %-25s = NULL\n", name);
    else
        log("[FAIL] %-25s = 0x%llX (bad ptr)\n", name, (unsigned long long)val);
}

inline bool is_heap(std::uint64_t p) {
    return p >= 0x10000ull && p <= 0x00007FFFFFFFFFFFull;
}

inline void sep() {
    log("========================================\n");
}

} // namespace dbg
