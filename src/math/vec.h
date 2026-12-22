#pragma once

#include <cmath>
#include <cstdint>

namespace math {

struct Vec2 {
    float x{0.0f}, y{0.0f};

    constexpr Vec2 operator+(Vec2 o) const { return {x + o.x, y + o.y}; }
    constexpr Vec2 operator-(Vec2 o) const { return {x - o.x, y - o.y}; }
    constexpr Vec2 operator*(float s) const { return {x * s, y * s}; }
};

struct Vec3 {
    float x{0.0f}, y{0.0f}, z{0.0f};

    constexpr Vec3 operator+(Vec3 o) const { return {x + o.x, y + o.y, z + o.z}; }
    constexpr Vec3 operator-(Vec3 o) const { return {x - o.x, y - o.y, z - o.z}; }
    constexpr Vec3 operator*(float s) const { return {x * s, y * s, z * s}; }

    float length() const { return std::sqrt(x * x + y * y + z * z); }
    float length_sq() const { return x * x + y * y + z * z; }

    bool finite() const {
        return std::isfinite(x) && std::isfinite(y) && std::isfinite(z);
    }

    // Plausibility gate for game-space positions (meters/units, |coord| < 1e6).
    bool plausible() const {
        constexpr float kMax = 1.0e6f;
        return finite()
            && std::fabs(x) < kMax
            && std::fabs(y) < kMax
            && std::fabs(z) < kMax;
    }
};

// Row-major 4x4 matrix stored as m[row][col]. Many IW-family games store the
// view-projection matrix as row-major in float[16]; byte order is settled in
// the resolver at config time, not here.
struct Matrix4x4 {
    float m[4][4]{};
};

} // namespace math
