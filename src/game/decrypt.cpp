// decrypt.cpp — Warzone Steam 0x6A6D4AEF decrypt routines
// Machine-lifted from game binary — every constant must be exact.
#include "game/decrypt.h"
#include "game/offsets_live.h"
#include <cstring>

#ifdef _MSC_VER
#include <intrin.h>
#else
static inline uint64_t _rotl64(uint64_t x, int n) { return (x << n) | (x >> (64 - n)); }
static inline uint64_t _byteswap_uint64(uint64_t x) { return __builtin_bswap64(x); }
static inline uint64_t _umul128(uint64_t a, uint64_t b, uint64_t* hi) {
    __uint128_t r = (__uint128_t)a * b;
    *hi = (uint64_t)(r >> 64);
    return (uint64_t)r;
}
#endif

// ---- RefDef pointer decrypt (Key3 XOR) ----
std::uint64_t get_refdef_ptr(ReadFn fn, void* ctx, std::uint64_t base)
{
    if (!base) return 0;
    const std::uint64_t addr = base + off::globals::ref_def;
    const Key3 enc = rd<Key3>(fn, ctx, addr);
    const std::uint64_t a0 = enc.ref2 ^ addr;
    const std::uint64_t a4 = enc.ref2 ^ (addr + 4);
    const std::uint32_t lower = static_cast<std::uint32_t>(
        static_cast<std::uint32_t>(enc.ref0) ^ static_cast<std::uint32_t>(a0 * (a0 + 2)));
    const std::uint32_t upper = static_cast<std::uint32_t>(
        static_cast<std::uint32_t>(enc.ref1) ^ static_cast<std::uint32_t>(a4 * (a4 + 2)));
    const std::uint64_t p = (static_cast<std::uint64_t>(upper) << 32) | lower;
    return is_heap(p) ? p : 0;
}

// ---- Client info decrypt ----
static std::uint64_t decrypt_client_info_mode(ReadFn fn, void* ctx, std::uint64_t base, std::uint64_t peb, int mode)
{
    if (!base) return 0;
    const std::uint64_t mb = base;
    std::uint64_t rax = mb, rbx = mb, rcx = mb, rdx = mb, r9 = mb;
    rbx = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::client_info_enc);
    if (!rbx)
        return 0;
    r9 = base;
    rax = rbx;
    rax >>= 0x18;
    rcx = 0;
    rax ^= rbx;
    rcx = _rotl64(rcx, 0x10);
    rcx ^= rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::client_info_key);
    rbx = rax;
    rbx >>= 0x30;
    rcx = ~rcx;
    rbx ^= rax;
    rax = 0x233F5F4AE79533B1ull;
    rbx *= rax;
    rax = 0x4FF2ED27F19D575Dull;
    if (mode == 0) rdx = ~peb;
    else if (mode == 1) rdx = peb;
    else if (mode == 2) rdx = base;
    else rdx = 0;
    rbx -= rdx;
    rbx += rax;
    rbx ^= r9;
    const std::uint64_t mul = rd<std::uint64_t>(fn, ctx, rcx + 0x19);
    if (!mul) return 0;
    rbx *= mul;
    return rbx;
}

std::uint64_t decrypt_client_info(ReadFn fn, void* ctx, std::uint64_t base, std::uint64_t peb)
{
    if (!peb) return 0;
    {
        const std::uint64_t p = decrypt_client_info_mode(fn, ctx, base, peb, 0);
        if (is_heap(p)) return p;
    }
    for (int mode = 1; mode < 4; ++mode) {
        const std::uint64_t p = decrypt_client_info_mode(fn, ctx, base, peb, mode);
        if (is_heap(p)) return p;
    }
    return decrypt_client_info_mode(fn, ctx, base, peb, 0);
}

int probe_client_info_mode(ReadFn fn, void* ctx, std::uint64_t base, std::uint64_t peb)
{
    for (int mode = 0; mode < 4; ++mode) {
        if (is_heap(decrypt_client_info_mode(fn, ctx, base, peb, mode)))
            return mode;
    }
    return -1;
}

// ---- Client base decrypt (16-way switch) ----
std::uint64_t decrypt_client_base(ReadFn fn, void* ctx, std::uint64_t base, std::uint64_t peb, std::uint64_t client_info)
{
    const std::uint64_t mb = base;
    std::uint64_t rax = mb, rbx = mb, rcx = mb, rdx = mb, rdi = mb, rsi = mb, r8 = mb, r9 = mb, r10 = mb, r11 = mb, r12 = mb, r13 = mb, r14 = mb, r15 = mb;
    (void)rdi; (void)rsi; (void)r12; (void)r14;
    r8 = rd<std::uint64_t>(fn, ctx, client_info + off::decrypt_rva::client_base_enc);
    if(!r8)
        return r8;
    rbx = peb;
    rax = rbx;
    rax <<= 0x23;
    rax = _byteswap_uint64(rax);
    rax &= 0xF;
    switch(rax) {
    case 0:
    {
        r10 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::client_base_key);
        rax = base;
        r8 -= rax;
        rax = r8;
        rax >>= 0x1E;
        rax ^= r8;
        r8 = rax;
        r8 >>= 0x3C;
        r8 ^= rax;
        rax = base;
        r8 -= rax;
        rax = r8;
        rax >>= 0x28;
        r8 ^= rax;
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r10;
        rax = ~rax;
        r8 *= rd<std::uint64_t>(fn, ctx, rax + 0x9);
        rax = 0x9CC8E0420ADA280D;
        rax *= r8;
        rax += rbx;
        r8 = rax;
        r8 >>= 0x11;
        r8 ^= rax;
        rax = r8;
        rax >>= 0x22;
        r8 ^= rax;
        return r8;
    }
    case 1:
    {
        r10 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::client_base_key);
        r15 = base + 0x755F7BDD;
        rax = r8;
        rax >>= 0x9;
        rax ^= r8;
        r8 = rax;
        r8 >>= 0x12;
        r8 ^= rax;
        rax = r8;
        rax >>= 0x24;
        r8 ^= rax;
        r8 ^= rbx;
        rcx = 0;
        rcx = _rotl64(rcx, 0x10);
        rcx ^= r10;
        rcx = ~rcx;
        r8 *= rd<std::uint64_t>(fn, ctx, rcx + 0x9);
        rcx = base;
        rax = rbx;
        rax -= rcx;
        rax += 0xFFFFFFFF9F0CFAED;
        r8 += rax;
        rax = 0x40ED86BABDEA8F5B;
        r8 *= rax;
        rax = 0xA7798517B7F399EA;
        r8 ^= rax;
        rax = r15;
        rax = ~rax;
        rax ^= rbx;
        r8 += rax;
        rax = 0x459093E765583ADB;
        r8 *= rax;
        return r8;
    }
    case 2:
    {
        r10 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::client_base_key);
        r14 = base + 0xAC81;
        rax = 0xE03443781C6DB26D;
        r8 *= rax;
        rax = 0x26676A6627BAC50C;
        r8 -= rax;
        rax = 0x541ECC7788F37ADE;
        r8 += rax;
        r8 += r14;
        rax = base + 0x142;
        rax = ~rax;
        rcx = rbx;
        rcx = ~rcx;
        rcx -= rbx;
        rcx += rax;
        r8 += rcx;
        rax = r8;
        rax >>= 0x15;
        r8 ^= rax;
        rax = r8;
        rax >>= 0x2A;
        r8 ^= rax;
        rax = base;
        r8 -= rax;
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r10;
        rax = ~rax;
        r8 *= rd<std::uint64_t>(fn, ctx, rax + 0x9);
        return r8;
    }
    case 3:
    {
        r10 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::client_base_key);
        r13 = base + 0xF26D;
        r8 ^= rbx;
        rcx = 0;
        rcx = _rotl64(rcx, 0x10);
        rcx ^= r10;
        rcx = ~rcx;
        r8 *= rd<std::uint64_t>(fn, ctx, rcx + 0x9);
        rax = 0x6C5618A3BE4C414;
        r8 -= rax;
        rax = 0xE98709096AD185CC;
        r8 ^= rax;
        rax = r8;
        rax >>= 0xB;
        rax ^= r8;
        r8 = base + 0x5ED318FB;
        rcx = rax;
        r8 = ~r8;
        r8 *= rbx;
        rcx >>= 0x16;
        rcx ^= rax;
        rax = rcx;
        rax >>= 0x2C;
        r8 ^= rax;
        r8 ^= rcx;
        rax = 0x22A1571E2E749CB;
        r8 *= rax;
        rax = rbx;
        rax *= r13;
        r8 += rax;
        return r8;
    }
    case 4:
    {
        r10 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::client_base_key);
        r15 = base + 0x72D0A311;
        rax = 0x54EE9012A77B3C0E;
        r8 ^= rax;
        rax = base;
        rax += 0x432D;
        rax += rbx;
        r8 += rax;
        rax = 0xBE6A84FFF3304C3D;
        r8 *= rax;
        rax = r8;
        r8 >>= 0x12;
        r8 ^= rax;
        rax = r8;
        rax >>= 0x24;
        rax ^= r8;
        r8 = rax;
        r8 >>= 0x7;
        r8 ^= rax;
        rax = r8;
        rax >>= 0xE;
        r8 ^= rax;
        rax = r8;
        rax >>= 0x1C;
        rax ^= r8;
        r8 = rax;
        r8 >>= 0x38;
        r8 ^= rax;
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r10;
        rax = ~rax;
        r8 *= rd<std::uint64_t>(fn, ctx, rax + 0x9);
        rax = rbx;
        rax *= r15;
        r8 -= rax;
        rax = 0x598660DAA37ACC99;
        r8 ^= rax;
        return r8;
    }
    case 5:
    {
        r10 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::client_base_key);
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r10;
        rax = ~rax;
        r8 *= rd<std::uint64_t>(fn, ctx, rax + 0x9);
        rax = 0xC088FB236BE68165;
        r8 *= rax;
        rax = r8;
        r8 >>= 0x5;
        r8 ^= rax;
        rax = r8;
        rax >>= 0xA;
        rax ^= r8;
        r8 = rax;
        r8 >>= 0x14;
        r8 ^= rax;
        rax = r8;
        rax >>= 0x28;
        r8 ^= rax;
        rax = r8;
        rax >>= 0xB;
        r8 ^= rax;
        rax = r8;
        rax >>= 0x16;
        r8 ^= rax;
        rax = r8;
        rax >>= 0x2C;
        r8 ^= rax;
        rax = 0xF87FD44152069748;
        r8 ^= rax;
        rax = base;
        rax += 0x1079;
        rax += rbx;
        r8 ^= rax;
        rcx = base;
        rax = rbx;
        rax = ~rax;
        rax -= rcx;
        rax += 0xFFFFFFFF968271AB;
        r8 += rax;
        return r8;
    }
    case 6:
    {
        r10 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::client_base_key);
        r15 = base + 0x1EE2;
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r10;
        rax = ~rax;
        r8 *= rd<std::uint64_t>(fn, ctx, rax + 0x9);
        rcx = 0x30DABF93D6E4FB5;
        r8 ^= rcx;
        rax = rbx;
        rax ^= r15;
        r8 -= rax;
        rax = 0xDB8B0AAFA542904;
        r8 -= rbx;
        r8 -= rax;
        rax = r8;
        rax >>= 0x22;
        r8 ^= rax;
        rax = 0xDF170407BBE28DB5;
        r8 *= rax;
        rax = r8;
        r8 >>= 0x8;
        r8 ^= rax;
        rax = r8;
        rax >>= 0x10;
        r8 ^= rax;
        rax = r8;
        rax >>= 0x20;
        r8 ^= rax;
        return r8;
    }
    case 7:
    {
        r10 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::client_base_key);
        r15 = base + 0xC177;
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r10;
        rax = ~rax;
        r8 *= rd<std::uint64_t>(fn, ctx, rax + 0x9);
        rax = 0x1C4A7DE2E2F8F68F;
        rcx = 0x378CE09B287B2D41;
        rcx ^= r8;
        rcx += rax;
        r8 = rcx;
        r8 >>= 0x23;
        r8 ^= rcx;
        rax = rbx + 0x1;
        rax *= r15;
        rax += rbx;
        r8 += rax;
        rax = 0xEBEA9B8B5714671D;
        r8 *= rax;
        rax = r8;
        rax >>= 0xE;
        rax ^= r8;
        r8 = rax;
        r8 >>= 0x1C;
        r8 ^= rax;
        rax = r8;
        rax >>= 0x38;
        r8 ^= rax;
        return r8;
    }
    case 8:
    {
        r10 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::client_base_key);
        r13 = base + 0x553;
        r15 = base + 0x88B9;
        rax = base;
        r8 ^= rax;
        rax = 0x3169FBDB3B875224;
        r8 += rax;
        rax = r15;
        rax = ~rax;
        rax *= rbx;
        r8 ^= rax;
        r8 ^= rbx;
        r8 ^= r13;
        rax = r8;
        rax >>= 0x13;
        r8 ^= rax;
        rax = r8;
        rax >>= 0x26;
        r8 ^= rax;
        rcx = 0;
        rcx = _rotl64(rcx, 0x10);
        rax = 0x49665D7F2AFA3F6B;
        r8 *= rax;
        rcx ^= r10;
        rax = base + 0x11D125F7;
        rax = ~rax;
        rcx = ~rcx;
        rax *= rbx;
        r8 += rax;
        r8 *= rd<std::uint64_t>(fn, ctx, rcx + 0x9);
        return r8;
    }
    case 9:
    {
        r9 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::client_base_key);
        r11 = base + 0x7C81;
        rax = rbx;
        rax *= r11;
        r8 -= rax;
        rax = base;
        r8 -= rax;
        rax = rbx;
        rax -= base;
        rax += 0xFFFFFFFFFFFF4D38;
        r8 += rax;
        rax = 0xB294869EA09D48AA;
        r8 ^= rax;
        rax = 0xDA6A9700AB4D27FD;
        r8 *= rax;
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r9;
        rax = ~rax;
        r8 *= rd<std::uint64_t>(fn, ctx, rax + 0x9);
        rax = 0x38632CDC13FD78A5;
        r8 += rax;
        rax = r8;
        rax >>= 0x1D;
        rax ^= r8;
        r8 = rax;
        r8 >>= 0x3A;
        r8 ^= rax;
        return r8;
    }
    case 10:
    {
        r10 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::client_base_key);
        r8 += rbx;
        rax = 0x36164EFD786890C1;
        r8 *= rax;
        rax = 0x6F993F33D7A49418;
        rax += r8;
        r8 = rax;
        r8 >>= 0x8;
        r8 ^= rax;
        rcx = r8;
        rcx >>= 0x10;
        rcx ^= r8;
        rax = 0;
        rax = _rotl64(rax, 0x10);
        r8 = rcx;
        rax ^= r10;
        r8 >>= 0x20;
        r8 ^= rcx;
        rax = ~rax;
        r8 *= rd<std::uint64_t>(fn, ctx, rax + 0x9);
        rax = 0xE88B55E25B8B057C;
        r8 ^= rax;
        rax = r8;
        rax >>= 0x1A;
        rax ^= r8;
        rcx = rax;
        rcx >>= 0x34;
        rcx ^= rax;
        rax = rcx;
        rax >>= 0x4;
        rax ^= rcx;
        rcx = rax;
        rcx >>= 0x8;
        rcx ^= rax;
        r8 = rcx;
        r8 >>= 0x10;
        r8 ^= rcx;
        rax = r8;
        rax >>= 0x20;
        r8 ^= rax;
        return r8;
    }
    case 11:
    {
        r10 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::client_base_key);
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r10;
        rax = ~rax;
        r8 *= rd<std::uint64_t>(fn, ctx, rax + 0x9);
        rax = rbx;
        std::uint64_t RBP_0xFFFFFFFFFFFFFFB8;
        RBP_0xFFFFFFFFFFFFFFB8 = base + 0xA1FD;
        rax *= RBP_0xFFFFFFFFFFFFFFB8;
        r8 += rax;
        rax = r8;
        rax >>= 0x26;
        r8 ^= rax;
        rax = r8;
        rax >>= 0xA;
        r8 ^= rax;
        rax = r8;
        rax >>= 0x14;
        rax ^= r8;
        r8 = rax;
        r8 >>= 0x28;
        r8 ^= rax;
        rax = 0xC6A8E21F37CF3675;
        r8 *= rax;
        rax = base;
        rax += rbx;
        r8 -= rax;
        rax = base;
        r8 ^= rax;
        return r8;
    }
    case 12:
    {
        r9 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::client_base_key);
        rax = 0x5D2901AC55739352;
        r8 -= rax;
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r9;
        rax = ~rax;
        r8 *= rd<std::uint64_t>(fn, ctx, rax + 0x9);
        rax = base;
        r8 += rax;
        rax = 0x156D71AB28FBFAFF;
        r8 *= rax;
        rax = r8;
        r8 >>= 0x27;
        r8 ^= rax;
        r8 -= rbx;
        rax = r8;
        rax >>= 0x17;
        r8 ^= rax;
        rax = r8;
        rax >>= 0x2E;
        r8 ^= rax;
        rax = base;
        r8 ^= rax;
        return r8;
    }
    case 13:
    {
        r11 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::client_base_key);
        rax = r8;
        rax >>= 0x1F;
        r8 ^= rax;
        rcx = r8;
        rax = base;
        rcx >>= 0x3E;
        rcx ^= r8;
        rdx = 0;
        rdx = _rotl64(rdx, 0x10);
        r8 = rbx;
        r8 = ~r8;
        rdx ^= r11;
        r8 += rcx;
        rdx = ~rdx;
        r8 -= rax;
        r8 -= 0x6929AFAC;
        r8 *= rd<std::uint64_t>(fn, ctx, rdx + 0x9);
        rax = r8;
        rax >>= 0x18;
        r8 ^= rax;
        rax = r8;
        rax >>= 0x30;
        r8 ^= rax;
        rax = 0x69651B1AF033619B;
        r8 += rbx;
        r8 *= rax;
        rax = 0x29BBD1B30DFD9417;
        r8 *= rax;
        rax = 0xA7B8F15C4FABBB6C;
        r8 ^= rax;
        return r8;
    }
    case 14:
    {
        r10 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::client_base_key);
        r8 += rbx;
        rax = base + 0x8D0;
        rax -= rbx;
        r8 += rax;
        rax = 0xBC0AAA7E98B1663A;
        r8 ^= rax;
        rax = 0x54D1F9305B205B45;
        r8 *= rax;
        rcx = r8;
        rcx >>= 0xA;
        rcx ^= r8;
        rax = rcx;
        rax >>= 0x14;
        rax ^= rcx;
        r8 = rax;
        r8 >>= 0x28;
        r8 ^= rax;
        rax = r8;
        rax >>= 0x12;
        rax ^= r8;
        r8 = rax;
        r8 >>= 0x24;
        r8 ^= rax;
        rax = 0xFFFFFFFFDE23E20A;
        rax -= rbx;
        rax -= base;
        r8 += rax;
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r10;
        rax = ~rax;
        r8 *= rd<std::uint64_t>(fn, ctx, rax + 0x9);
        return r8;
    }
    case 15:
    {
        r10 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::client_base_key);
        r15 = base + 0x76BB;
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r10;
        rax = ~rax;
        rax = rd<std::uint64_t>(fn, ctx, rax + 0x9);
        std::uint64_t RBP_0xFFFFFFFFFFFFFFB0;
        RBP_0xFFFFFFFFFFFFFFB0 = 0x3A27415DA31CA989;
        rax *= RBP_0xFFFFFFFFFFFFFFB0;
        r8 *= rax;
        rax = 0x6F6A3BE0CADE4A54;
        r8 -= rax;
        r8 -= rbx;
        rcx = r8;
        rcx >>= 0x13;
        rcx ^= r8;
        r8 = rbx;
        r8 = ~r8;
        rax = r15;
        rax = ~rax;
        r8 *= rax;
        rax = rcx;
        rax >>= 0x26;
        rax ^= rcx;
        r8 += rax;
        rax = r8;
        rax >>= 0x28;
        r8 ^= rax;
        rax = 0x3224CE0A9BEB6A6E;
        r8 -= rax;
        return r8;
    }
    }
    return 0;
}

// ---- Bone base decrypt (16-way switch) ----
std::uint64_t decrypt_bone_base(ReadFn fn, void* ctx, std::uint64_t base, std::uint64_t peb)
{
    const std::uint64_t mb = base;
    std::uint64_t rax = mb, rbx = mb, rcx = mb, rdx = mb, rdi = mb, rsi = mb, r8 = mb, r9 = mb, r10 = mb, r11 = mb, r12 = mb, r13 = mb, r14 = mb, r15 = mb;
    (void)rbx; (void)rdi; (void)rsi; (void)r14;
    rdx = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::bone_enc);
    if(!rdx)
        return rdx;
    r8 = peb;
    rax = r8;
    rax >>= 0x13;
    rax &= 0xF;
    switch(rax) {
    case 0:
    {
        r9 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::bone_key);
        rax = base + 0x8C93;
        rax -= r8;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0x15;
        rax ^= rdx;
        rdx = rax;
        rdx >>= 0x2A;
        rdx ^= rax;
        rdx += r8;
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r9;
        rax = ~rax;
        rdx *= rd<std::uint64_t>(fn, ctx, rax + 0x17);
        rax = base;
        rdx ^= rax;
        rax = 0x860534C8C01FEA7B;
        rdx *= rax;
        rax = 0xEE334BF3EC572D68;
        rdx ^= rax;
        return rdx;
    }
    case 1:
    {
        r10 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::bone_key);
        r15 = base + 0xDF5D;
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r10;
        rax = ~rax;
        rdx *= rd<std::uint64_t>(fn, ctx, rax + 0x17);
        rax = 0x8A4B98169395E686ull;
        rdx ^= rax;
        rax = 0xC3957EB9F84EC5AFull;
        rdx *= rax;
        rax = rdx;
        rax >>= 0xE;
        rax ^= rdx;
        rdx = rax;
        rdx >>= 0x1C;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0x38;
        rdx ^= rax;
        rax = base + 0x31CB;
        rax -= r8;
        rdx += rax;
        rax = rdx;
        rax >>= 0xD;
        rax ^= rdx;
        rcx = rax;
        rcx >>= 0x1A;
        rcx ^= rax;
        rdx = rcx;
        rdx >>= 0x34;
        rdx ^= rcx;
        rax = r15;
        rax = ~rax;
        rdx ^= rax;
        rdx ^= r8;
        return rdx;
    }
    case 2:
    {
        r9 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::bone_key);
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r9;
        rax = ~rax;
        rdx *= rd<std::uint64_t>(fn, ctx, rax + 0x17);
        rax = base + 0x47C2AE1B;
        rax = ~rax;
        rax ^= r8;
        rax += r8;
        rdx += rax;
        rax = 0x94073D91C803188D;
        rdx ^= rax;
        rax = 0x2EEA8A0831CE333B;
        rdx *= rax;
        rdx += r8;
        rax = rdx;
        rax >>= 0x13;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0x26;
        rdx ^= rax;
        rax = 0xD4E2CCE5B7959CA0;
        rdx ^= rax;
        return rdx;
    }
    case 3:
    {
        r9 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::bone_key);
        r12 = base + 0x114B;
        rax = rdx;
        rax >>= 0x13;
        rax ^= rdx;
        rdx = rax;
        rdx >>= 0x26;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0x24;
        rdx ^= rax;
        rax = 0x764F15DD269101D3ull;
        rdx *= rax;
        rax = 0x34E81942B113C230ull;
        rdx -= rax;
        rax = 0x13805FC46F4FC36Aull;
        rdx += rax;
        rax = r8;
        rax -= base;
        rax += 0xFFFFFFFFFFFF85F3ull;
        rdx += rax;
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r9;
        rax = ~rax;
        rdx *= rd<std::uint64_t>(fn, ctx, rax + 0x17);
        rdx ^= r12;
        rdx ^= r8;
        return rdx;
    }
    case 4:
    {
        r9 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::bone_key);
        rax = rdx;
        rax >>= 0x11;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0x22;
        rdx ^= rax;
        rax = 0x2CFB6FB2F3BAD3Cull;
        rdx -= rax;
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r9;
        rax = ~rax;
        rdx *= rd<std::uint64_t>(fn, ctx, rax + 0x17);
        rax = 0xEED0F28134CE8447ull;
        rdx *= rax;
        rax = 0x52D4170A67BFFCB2ull;
        rdx ^= rax;
        rax = rdx + r8 * 1;
        rdx = rax;
        rdx >>= 0x16;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0x2C;
        rdx ^= rax;
        rdx ^= r8;
        return rdx;
    }
    case 5:
    {
        r10 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::bone_key);
        r15 = base + 0x19B7DBCB;
        r12 = base + 0x654BDD13;
        rax = r12;
        rax = ~rax;
        ++rax;
        rdx += rax;
        rax = 0x4A2AFA53025C5181ull;
        rdx += r8;
        rdx *= rax;
        rax = rdx;
        rax >>= 0x28;
        rdx ^= rax;
        rax = r8 + r15 * 1;
        rcx = base + 0xA045;
        rcx += r8;
        rcx ^= rax;
        rdx ^= rcx;
        rax = 0x574A3A5B7408079Bull;
        rdx *= rax;
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r10;
        rax = ~rax;
        rdx *= rd<std::uint64_t>(fn, ctx, rax + 0x17);
        return rdx;
    }
    case 6:
    {
        r9 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::bone_key);
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r9;
        rax = ~rax;
        rdx *= rd<std::uint64_t>(fn, ctx, rax + 0x17);
        rdx += r8;
        rcx = base + 0x4951;
        rax = r8;
        rax *= rcx;
        rdx += rax;
        rax = r8 + rdx * 1;
        r10 = base;
        rcx = r10 + 0x1d37b933;
        rcx += rax;
        rdx = rcx;
        rdx >>= 0x9;
        rdx ^= rcx;
        rax = rdx;
        rax >>= 0x12;
        rax ^= rdx;
        rcx = rax;
        rcx >>= 0x24;
        rcx ^= rax;
        rax = 0x6C2A29044A40E4C7;
        rcx *= rax;
        rcx ^= r10;
        rax = rcx;
        rax >>= 0x3;
        rax ^= rcx;
        rcx = rax;
        rcx >>= 0x6;
        rcx ^= rax;
        rax = rcx;
        rax >>= 0xC;
        rax ^= rcx;
        rdx = rax;
        rdx >>= 0x18;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0x30;
        rdx ^= rax;
        return rdx;
    }
    case 7:
    {
        r9 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::bone_key);
        rax = base;
        rdx += rax;
        rax = 0x5F80490A38DB3901;
        rdx ^= rax;
        rax = 0x4EC9DC6A5902297D;
        rdx -= rax;
        rax = rdx;
        rax >>= 0x25;
        rdx ^= rax;
        rcx = base + 0xCEFB;
        rax = r8;
        rax ^= rcx;
        rdx += rax;
        rax = 0x92B34BC27C367071;
        rdx *= rax;
        rdx -= r8;
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r9;
        rax = ~rax;
        rdx *= rd<std::uint64_t>(fn, ctx, rax + 0x17);
        return rdx;
    }
    case 8:
    {
        r10 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::bone_key);
        r13 = base + 0x5723;
        r12 = base + 0xFAB2;
        rax = 0xE62DA6375F493113ull;
        rdx *= rax;
        rax = base;
        rdx -= rax;
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r10;
        rax = ~rax;
        rdx *= rd<std::uint64_t>(fn, ctx, rax + 0x17);
        rdx -= r8;
        rax = rdx;
        rax >>= 0xF;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0x1E;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0x3C;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0x3;
        rax ^= rdx;
        rdx = rax;
        rdx >>= 0x6;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0xC;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0x18;
        rax ^= rdx;
        rdx = rax;
        rdx >>= 0x30;
        rdx ^= rax;
        rax = r8 + r12 * 1;
        rdx ^= rax;
        rdx ^= r13;
        rdx ^= r8;
        return rdx;
    }
    case 9:
    {
        r10 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::bone_key);
        r11 = base + 0x429D;
        r9 = base + 0xF1EC;
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r10;
        rax = ~rax;
        rdx *= rd<std::uint64_t>(fn, ctx, rax + 0x17);
        rax = r8 + r9 * 1;
        rcx = r8 + r11 * 1;
        rcx += rdx;
        rcx ^= rax;
        rax = base + 0x5304B0E6;
        rcx ^= rax;
        rcx ^= r8;
        rdx = rcx;
        rdx >>= 0x22;
        rdx ^= rcx;
        rax = 0xEE899EDDAF56550;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0xE;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0x1C;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0x38;
        rdx ^= rax;
        rax = 0x39D515C223A57391;
        rdx *= rax;
        return rdx;
    }
    case 10:
    {
        rax = rdx;
        rax >>= 0xF;
        rax ^= rdx;
        rdx = rax;
        rdx >>= 0x1E;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0x3C;
        rax ^= rdx;
        rdx = rax;
        rdx >>= 0x13;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0x26;
        rdx ^= rax;
        return rdx;
    }
    case 11:
    {
        r9 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::bone_key);
        rax = rdx;
        rax >>= 0x22;
        rdx ^= rax;
        rax = base + 0x67B591A2;
        rax = ~rax;
        rax ^= r8;
        rax += r8;
        rdx -= rax;
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r9;
        rax = ~rax;
        rdx *= rd<std::uint64_t>(fn, ctx, rax + 0x17);
        rdx ^= r8;
        rax = 0x112AEF7CBA9BEDF1;
        rdx *= rax;
        rax = 0x792205E77EAA6797;
        rdx ^= rax;
        return rdx;
    }
    case 12:
    {
        r9 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::bone_key);
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r9;
        rax = ~rax;
        rdx *= rd<std::uint64_t>(fn, ctx, rax + 0x17);
        rax = 0x33BF00DD8A073650;
        rdx -= rax;
        rax = rdx;
        rax >>= 0xA;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0x14;
        rax ^= rdx;
        rdx = rax;
        rdx >>= 0x28;
        rdx ^= rax;
        rax = base;
        rdx ^= rax;
        rax = base + 0x70E4B3E1;
        rax = ~rax;
        rdx += rax;
        rax = 0x37300D9E69A77B2F;
        rdx *= rax;
        rdx -= r8;
        return rdx;
    }
    case 13:
    {
        r9 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::bone_key);
        rax = base + 0x666C9DA0;
        rax ^= r8;
        rdx -= rax;
        rax = 0x124569EA4125D98;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0x5;
        rax ^= rdx;
        rcx = rax;
        rcx >>= 0xA;
        rcx ^= rax;
        rdx = rcx;
        rdx >>= 0x14;
        rdx ^= rcx;
        rax = rdx;
        rax >>= 0x28;
        rax ^= rdx;
        rdx = rax;
        rdx >>= 0x1A;
        rdx ^= rax;
        rax = rdx;
        rcx = 0;
        rax >>= 0x34;
        rcx = _rotl64(rcx, 0x10);
        rdx ^= rax;
        rcx ^= r9;
        rcx = ~rcx;
        rdx *= rd<std::uint64_t>(fn, ctx, rcx + 0x17);
        rdx ^= r8;
        rax = 0xD83F30F92C64DF4F;
        rdx ^= rax;
        rax = 0xB69AFD2628432A9D;
        rdx *= rax;
        return rdx;
    }
    case 14:
    {
        r9 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::bone_key);
        r10 = base + 0xD03A;
        rax = rdx;
        rax >>= 0x1B;
        rdx ^= rax;
        rax = rdx;
        rcx = 0;
        rax >>= 0x36;
        rcx = _rotl64(rcx, 0x10);
        rdx ^= rax;
        rcx ^= r9;
        rcx = ~rcx;
        rdx *= rd<std::uint64_t>(fn, ctx, rcx + 0x17);
        rax = 0xDC4274449EFE767B;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0x6;
        rax ^= rdx;
        rcx = rax;
        rcx >>= 0xC;
        rcx ^= rax;
        rdx = rcx;
        rdx >>= 0x18;
        rdx ^= rcx;
        rax = rdx;
        rax >>= 0x30;
        rdx ^= rax;
        rax = base + 0x5113;
        rax ^= r8;
        rdx -= rax;
        rax = 0x4480AA60A21867F9;
        rdx *= rax;
        rax = r8 + r10 * 1;
        rdx += rax;
        return rdx;
    }
    case 15:
    {
        r10 = rd<std::uint64_t>(fn, ctx, base + off::decrypt_rva::bone_key);
        r13 = base + 0x642A39AC;
        r12 = base + 0x6744783A;
        rdx += r8;
        rax = r8;
        rax = ~rax;
        rax ^= r13;
        rdx -= rax;
        rdx ^= r12;
        rdx ^= r8;
        rax = 0;
        rax = _rotl64(rax, 0x10);
        rax ^= r10;
        rax = ~rax;
        rdx *= rd<std::uint64_t>(fn, ctx, rax + 0x17);
        rax = 0x54750E0E4638841Aull;
        rdx += rax;
        rax = 0x17257FE07A931EB4ull;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0x4;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0x8;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0x10;
        rdx ^= rax;
        rax = rdx;
        rax >>= 0x20;
        rdx ^= rax;
        rax = 0x7493CCED6314B08Bull;
        rdx *= rax;
        return rdx;
    }
    }
    return 0;
}

// ---- Bone index decrypt ----
std::uint16_t get_bone_index(ReadFn fn, void* ctx, std::uint64_t base, std::uint32_t bone_index)
{
    const std::uint64_t mb = base;
    std::uint64_t rax = mb, rbx = mb, rcx = mb, rdx = mb, r8 = mb, r9 = mb, r10 = mb, r11 = mb, r14 = mb;
    (void)r9;
    rbx = bone_index;
    rcx = rbx * 0x13C8;
    rax = 0xCB182C584BD5193;
    r11 = base;
    rax = _umul128(rax, rcx, (std::uint64_t*)&rdx);
    rax = rcx;
    r10 = 0xD6FB75C08B670E5B;
    rax -= rdx;
    rax >>= 0x1;
    rax += rdx;
    rax >>= 0xC;
    rax = rax * 0x1E7D;
    rcx -= rax;
    rax = 0x4078E2A8FCDA18EF;
    r8 = rcx * 0x1E7D;
    rax = _umul128(rax, r8, (std::uint64_t*)&rdx);
    rdx >>= 0xB;
    rax = rdx * 0x1FC4;
    r8 -= rax;
    rax = 0xF0F0F0F0F0F0F0F1;
    rax = _umul128(rax, r8, (std::uint64_t*)&rdx);
    rax = 0x624DD2F1A9FBE77;
    rdx >>= 0x6;
    rcx = rdx * 0x44;
    rax = _umul128(rax, r8, (std::uint64_t*)&rdx);
    rax = r8;
    rax -= rdx;
    rax >>= 0x1;
    rax += rdx;
    rax >>= 0x6;
    rcx += rax;
    rax = rcx * 0xFA;
    rcx = r8 * 0xFC;
    rcx -= rax;
    rax = rd<std::uint16_t>(fn, ctx, rcx + r11 * 1 + 0xC51BD00);
    r8 = rax * 0x13C8;
    rax = r10;
    rax = _umul128(rax, r8, (std::uint64_t*)&rdx);
    rax = r10;
    rdx >>= 0xD;
    rcx = rdx * 0x261B;
    r8 -= rcx;
    r9 = r8 * 0x2F75;
    rax = _umul128(rax, r9, (std::uint64_t*)&rdx);
    rdx >>= 0xD;
    rax = rdx * 0x261B;
    r9 -= rax;
    rax = 0x8FB823EE08FB823F;
    rax = _umul128(rax, r9, (std::uint64_t*)&rdx);
    rax = 0x579D6EE340579D6F;
    rdx >>= 0x5;
    rcx = rdx * 0x39;
    rax = _umul128(rax, r9, (std::uint64_t*)&rdx);
    rdx >>= 0x6;
    rcx += rdx;
    rax = rcx * 0x176;
    rcx = r9 * 0x178;
    rcx -= rax;
    r14 = rd<std::uint16_t>(fn, ctx, rcx + r11 * 1 + 0xC51FF70);
    return static_cast<std::uint16_t>(r14);
}

// ---- Camera origin decrypt (Key3-style per-float XOR) ----
Vec3 decrypt_camera_origin(ReadFn fn, void* ctx, std::uint64_t camera_base)
{
    Vec3 origin{};
    if (!fn || !camera_base) return origin;
    std::uint32_t enc[3]{};
    if (!fn(ctx, camera_base + off::camera::pos_enc, enc, sizeof(enc)))
        return origin;
    const std::uint32_t key = rd<std::uint32_t>(fn, ctx, camera_base + off::camera::pos_key);
    float* c = &origin.x;
    for (int j = 0; j < 3; ++j) {
        const std::uint32_t t = static_cast<std::uint32_t>(
            camera_base + off::camera::pos_enc + 4u * static_cast<std::uint32_t>(j)) ^ key;
        const std::uint32_t d = enc[j] ^ (t * (t + 2u));
        std::memcpy(&c[j], &d, sizeof(float));
    }
    return origin;
}
