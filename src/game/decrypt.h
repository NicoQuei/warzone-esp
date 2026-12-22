#pragma once
// decrypt.h — Warzone Steam 0x6A6D4AEF decrypt functions
#include <cstdint>
#include <cstring>

struct Vec2 { float x, y; };
struct Vec3 { float x, y, z; };
struct Key3 { std::int32_t ref0, ref1, ref2; };

struct RefDef {
    std::int32_t x, y, width, height;
    Vec2 fov;
    char pad1[8];
    char pad2[4];
    Vec3 axis[3];
};

using ReadFn = bool(*)(void* ctx, std::uint64_t addr, void* dst, std::size_t size);

template <typename T>
inline T rd(ReadFn fn, void* ctx, std::uint64_t a) {
    T v{};
    if (fn && a) fn(ctx, a, &v, sizeof(T));
    return v;
}

inline bool is_heap(std::uint64_t p) {
    return p >= 0x10000ull && p <= 0x00007FFFFFFFFFFFull;
}

std::uint64_t get_refdef_ptr(ReadFn fn, void* ctx, std::uint64_t base);
std::uint64_t decrypt_client_info(ReadFn fn, void* ctx, std::uint64_t base, std::uint64_t peb);
int            probe_client_info_mode(ReadFn fn, void* ctx, std::uint64_t base, std::uint64_t peb);
std::uint64_t decrypt_client_base(ReadFn fn, void* ctx, std::uint64_t base, std::uint64_t peb, std::uint64_t client_info);
std::uint64_t decrypt_bone_base(ReadFn fn, void* ctx, std::uint64_t base, std::uint64_t peb);
std::uint16_t get_bone_index(ReadFn fn, void* ctx, std::uint64_t base, std::uint32_t bone_index);
Vec3          decrypt_camera_origin(ReadFn fn, void* ctx, std::uint64_t camera_base);
