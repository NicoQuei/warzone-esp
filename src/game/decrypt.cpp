// decrypt.cpp — Warzone Battle.net 0x6B029255 decrypt routines
// Machine-lifted from game binary — every constant must be exact.
// dump : bnet 12-3 cod.exe
#include "game/decrypt.h"
#include "game/offsets_live.h"
#include <cmath>
#include <cstring>
#include <cstdio>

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

// ---- Client info decrypt (Bnet — single path, no mode) ----
std::uint64_t decrypt_client_info(ReadFn fn, void* ctx, std::uint64_t base, std::uint64_t peb)
{
    if (!base) return 0;
    const std::uint64_t mb = base;
    uint64_t rax = mb, rbx = mb, rcx = mb, rdx = mb, rbp = mb,
             rdi = mb, rsi = mb, r8 = mb, r9 = mb, r10 = mb,
             r11 = mb, r12 = mb, r13 = mb, r14 = mb, r15 = mb;

    rax = rd<uint64_t>(fn, ctx, mb + 0xEB588E0);
    if (!rax) return 0;
    wprintf(L"[CI] step1 enc=%llX\n", (unsigned long long)rax);

    rcx = peb;
    rdx = rdi + 0x4B7BA3E5;
    rcx ^= rdx;
    rax -= rcx;
    wprintf(L"[CI] step2 after sub peb_xor: rax=%llX\n", (unsigned long long)rax);

    rcx = 0x6A92536971617EA5ULL;
    rax *= rcx;
    wprintf(L"[CI] step3 after mul: rax=%llX\n", (unsigned long long)rax);

    rcx = 0;
    rcx = _rotl64(rcx, 0x10);
    uint64_t key_addr_enc = rd<uint64_t>(fn, ctx, mb + 0xD6C5F2C);
    wprintf(L"[CI] step4 key_ptr at mb+0xD6C5F2C = %llX\n", (unsigned long long)key_addr_enc);
    rcx ^= key_addr_enc;
    rcx = ~rcx;
    wprintf(L"[CI] step5 deref addr = %llX\n", (unsigned long long)(rcx + 0x11));
    uint64_t key_val = rd<uint64_t>(fn, ctx, rcx + 0x11);
    wprintf(L"[CI] step6 key_val = %llX\n", (unsigned long long)key_val);
    rax *= key_val;
    wprintf(L"[CI] step7 after key mul: rax=%llX\n", (unsigned long long)rax);

    rcx = rax;
    rcx >>= 0x17;
    rdx = rax;
    rdx >>= 0x2E;
    rdx ^= rcx;
    rcx = 0x2E4FD31E58FDC149ULL;
    rax ^= rcx;
    rax ^= rdx;
    rcx = rax;
    rcx >>= 0x7;
    rcx ^= rax;
    rbx = rcx;
    rbx >>= 0xE;
    rbx ^= rcx;
    rcx >>= 0x38;
    rcx ^= rbx;
    rbx >>= 0x1C;
    rbx ^= rcx;
    wprintf(L"[CI] step8 final_ptr rbx=%llX\n", (unsigned long long)rbx);
    rax = rd<uint64_t>(fn, ctx, rbx);
    wprintf(L"[CI] step9 result=%llX heap=%d\n", (unsigned long long)rax, is_heap(rax) ? 1 : 0);
    return rax;
}

// ---- Client base decrypt (Bnet — 16-way switch on (peb >> 0x1E) & 0xF) ----
std::uint64_t decrypt_client_base(ReadFn fn, void* ctx, std::uint64_t base, std::uint64_t peb, std::uint64_t client_info)
{
    if (!base || !client_info) return 0;
    const std::uint64_t mb = base;
    uint64_t rax = mb, rbx = mb, rcx = mb, rdx = mb, rbp = mb,
             rdi = mb, rsi = mb, r8 = mb, r9 = mb, r10 = mb,
             r11 = mb, r12 = mb, r13 = mb, r14 = mb, r15 = mb;

    rbp = rd<uint64_t>(fn, ctx, client_info + 0x27f398);
    if (!rbp) return rbp;

    rcx = peb;
    rdx = rcx;
    rdx >>= 0x1E;
    rdx &= 0xF;

    switch (rdx) {
    case 0:
    {
        r15 = 0;
        r15 = _rotl64(r15, 0x10);
        r15 ^= rd<uint64_t>(fn, ctx, mb + 0xD6C5F48);
        r15 = _byteswap_uint64(r15);
        rax = r15;
        r8 = 0x2038C282A9928A93ULL;
        r12 = rbp;
        r12 >>= 0x27;
        rbp ^= r12;
        r12 = mb;
        rbp += r12;
        r12 = mb;
        rbp ^= r12;
        r12 = 0x49E0769EE2EAA594ULL;
        rbp += r12;
        rbp *= rd<uint64_t>(fn, ctx, rax + 0x11);
        rbp *= r8;
        r12 = mb;
        rbp += r12;
        r12 = 0x99F8AF2D7232E36ULL;
        rbp += r12;
        return rbp;
    }
    case 1:
    {
        r15 = 0;
        r15 = _rotl64(r15, 0x10);
        r15 ^= rd<uint64_t>(fn, ctx, mb + 0xD6C5F48);
        r15 = _byteswap_uint64(r15);
        rax = r15;
        r13 += 0x75F656FD;
        r13 = ~r13;
        rdx = rcx;
        rdx -= r13;
        rsi = 0xFAF0CFEB1BB35ABFULL;
        r14 = 0xF2D4741942134F83ULL;
        rbp *= r14;
        rbp *= rd<uint64_t>(fn, ctx, rax + 0x11);
        rbp += rcx;
        r15 = rbp;
        r15 >>= 0x2;
        rbp ^= r15;
        r15 = rbp;
        r15 >>= 0x4;
        rbp ^= r15;
        r15 = rbp;
        r15 >>= 0x8;
        rbp ^= r15;
        r15 = rbp;
        r15 >>= 0x10;
        r15 ^= rbp;
        rbp = r15;
        rbp >>= 0x20;
        rbp ^= r15;
        r15 = rbp;
        r15 >>= 0x22;
        rbp ^= r15;
        rbp += rdx;
        rbp *= rsi;
        r15 = 0x2D5F7EC83039CCC9ULL;
        rbp *= r15;
        return rbp;
    }
    case 2:
    {
        rdx = mb + 0x4091;
        rdx ^= rcx;
        r15 = 0;
        r15 = _rotl64(r15, 0x10);
        r15 ^= rd<uint64_t>(fn, ctx, mb + 0xD6C5F48);
        rdx = ~rdx;
        r15 = _byteswap_uint64(r15);
        rax = r15;
        r11 = 0x2945211A5CBC9C53ULL;
        r15 = rbp;
        r15 >>= 0x1B;
        rbp ^= r15;
        r15 = rbp;
        r15 >>= 0x36;
        rbp ^= r15;
        r15 = 0xF9D0D756ADC523CULL;
        rbp += r15;
        rbp += r11;
        rbp ^= rcx;
        rbp *= rd<uint64_t>(fn, ctx, rax + 0x11);
        r15 = 0x2A25F6070CB7F517ULL;
        rbp *= r15;
        rbp -= rdx;
        rbp -= rcx;
        return rbp;
    }
    case 3:
    {
        rdx = r13 + 0x6AC3F1C2;
        rdx ^= rcx;
        r8 = rcx + r13;
        r8 += 0x9184;
        r9 = rcx + 0x1;
        r11 = mb + 0x3E9;
        r9 *= r11;
        r10 = mb + 0x676D;
        r15 = 0;
        r15 = _rotl64(r15, 0x10);
        r15 ^= rd<uint64_t>(fn, ctx, mb + 0xD6C5F48);
        r10 ^= rcx;
        r15 = _byteswap_uint64(r15);
        r12 = r15;
        rbp *= rd<uint64_t>(fn, ctx, r12 + 0x11);
        rax = 0x84465F647CF6971FULL;
        rbp *= rax;
        rax = 0xE0E578AEBE5E7E68ULL;
        rbp += rax;
        rbp -= rdx;
        rbp ^= r8;
        rax = rbp;
        rax >>= 0xF;
        rbp ^= rax;
        r15 = rbp;
        r15 >>= 0x1E;
        rax = rbp;
        rax >>= 0x3C;
        rax ^= r15;
        rbp ^= rax;
        rbp += r9;
        rbp ^= r10;
        return rbp;
    }
    case 4:
    {
        rdx = r13 + 0x5A01D7C0;
        rdx ^= rcx;
        r15 = 0;
        r15 = _rotl64(r15, 0x10);
        r15 ^= rd<uint64_t>(fn, ctx, mb + 0xD6C5F48);
        r15 = _byteswap_uint64(r15);
        r12 = r15;
        rbp += rdx;
        rbp *= rd<uint64_t>(fn, ctx, r12 + 0x11);
        rax = mb;
        rbp -= rax;
        rax = 0x34B4B7B742102403ULL;
        rbp *= rax;
        rax = rbp;
        rax >>= 0x26;
        rbp ^= rax;
        rbp += rcx;
        rax = rbp;
        rax >>= 0x1A;
        rbp ^= rax;
        rax = rbp;
        rax >>= 0x34;
        rbp ^= rax;
        rax = 0xC96562464A80B43AULL;
        rbp ^= rax;
        return rbp;
    }
    case 5:
    {
        rdx = mb + 0xC370;
        r15 = 0;
        r15 = _rotl64(r15, 0x10);
        r15 ^= rd<uint64_t>(fn, ctx, mb + 0xD6C5F48);
        r15 = _byteswap_uint64(r15);
        rdx ^= rcx;
        r8 = r13 + 0x7BA47956;
        r8 ^= rcx;
        rbp ^= r8;
        rbp -= rdx;
        rbp *= rd<uint64_t>(fn, ctx, r15 + 0x11);
        rax = 0xA7A68AEA7103C3DFULL;
        rbp += rax;
        rax = mb;
        rbp += rax;
        rax = rbp;
        rax >>= 0x1F;
        rbp ^= rax;
        rax = rbp;
        rax >>= 0x3E;
        rbp ^= rax;
        rax = 0x5A425568AC619166ULL;
        rbp ^= rax;
        rax = 0x27BD7CF12811CFDBULL;
        rbp *= rax;
        return rbp;
    }
    case 6:
    {
        r15 = 0;
        r15 = _rotl64(r15, 0x10);
        r15 ^= rd<uint64_t>(fn, ctx, mb + 0xD6C5F48);
        r15 = _byteswap_uint64(r15);
        rdi = 0x10D28CB82D4B6E02ULL;
        r13 = 0xC7130A4BE573A3EAULL;
        rsi = 0x35FEBEC6EADF50EBULL;
        rax = rbp;
        rax >>= 0xE;
        rax ^= rbp;
        rbp >>= 0x38;
        rbp ^= rax;
        rax >>= 0x1C;
        rbp ^= rax;
        rax = rbp;
        rax >>= 0x17;
        rbp ^= rax;
        rax = rbp;
        rax >>= 0x2E;
        rbp ^= rax;
        rax = mb;
        rbp += rax;
        rbp *= rd<uint64_t>(fn, ctx, r15 + 0x11);
        rbp *= rsi;
        rbp += rdi;
        rbp ^= r13;
        rbp -= rcx;
        return rbp;
    }
    case 7:
    {
        rdx = rcx;
        rdx -= r13;
        r8 = 0x612699A10BC456F5ULL;
        r8 += rdx;
        r13 += 0x27183DAC;
        r13 ^= rcx;
        r13 = ~r13;
        r15 = 0;
        r15 = _rotl64(r15, 0x10);
        r15 ^= rd<uint64_t>(fn, ctx, mb + 0xD6C5F48);
        r15 = _byteswap_uint64(r15);
        r11 = 0xB55E2905FB6C82B3ULL;
        rbp += rcx;
        rax = rbp;
        rax >>= 0x1E;
        r10 = rbp;
        r10 >>= 0x3C;
        r10 ^= rax;
        r10 ^= rbp;
        r10 += r13;
        r10 *= rd<uint64_t>(fn, ctx, r15 + 0x11);
        rbp = r10;
        rbp *= r11;
        rbp += r8;
        return rbp;
    }
    case 8:
    {
        r15 = 0;
        r15 = _rotl64(r15, 0x10);
        r15 ^= rd<uint64_t>(fn, ctx, mb + 0xD6C5F48);
        r15 = _byteswap_uint64(r15);
        rdx = mb + 0xC543;
        rdx = ~rdx;
        rdx += rcx;
        rbp -= rcx;
        rax = 0x592371A77BB1CDDEULL;
        rbp += rax;
        rbp ^= rdx;
        rax = rbp;
        rax >>= 0x1E;
        rsi = rbp;
        rsi >>= 0x3C;
        rsi ^= rax;
        rbp ^= rsi;
        rax = mb;
        rbp -= rax;
        rbp *= rd<uint64_t>(fn, ctx, r15 + 0x11);
        rax = 0xEFE8E6F0A1C49101ULL;
        rbp *= rax;
        rax = rbp;
        rax >>= 0xB;
        rbp ^= rax;
        rax = rbp;
        rax >>= 0x16;
        rsi = rbp;
        rsi >>= 0x2C;
        rsi ^= rax;
        rbp ^= rsi;
        return rbp;
    }
    case 9:
    {
        r15 = 0;
        r15 = _rotl64(r15, 0x10);
        r15 ^= rd<uint64_t>(fn, ctx, mb + 0xD6C5F48);
        r15 = _byteswap_uint64(r15);
        r12 = r15;
        rdx = mb + 0x9DCE;
        rdx = ~rdx;
        rdx *= rcx;
        r10 = 0xBAC3F3593A1B9F1ULL;
        rbp ^= rcx;
        rax = rbp;
        rax >>= 0x23;
        rbp ^= rax;
        rbp ^= rdx;
        rbp -= rcx;
        rbp *= rd<uint64_t>(fn, ctx, r12 + 0x11);
        rax = mb;
        rbp += rax;
        rax = 0xAF8051E6DBE6BF5FULL;
        rbp *= rax;
        rbp *= r10;
        return rbp;
    }
    case 10:
    {
        rdx = r13 + 0x49FDC981;
        rdx = ~rdx;
        r15 = 0;
        r15 = _rotl64(r15, 0x10);
        r15 ^= rd<uint64_t>(fn, ctx, mb + 0xD6C5F48);
        r15 = _byteswap_uint64(r15);
        rdx -= rcx;
        r13 += 0x6844AC7B;
        r9 = rcx;
        r9 -= r13;
        rbp += rcx;
        rbp *= rd<uint64_t>(fn, ctx, r15 + 0x11);
        rax = rbp;
        rax >>= 0xC;
        rax ^= rbp;
        r12 = rax;
        r12 >>= 0x18;
        rbp = rax;
        rbp >>= 0x30;
        rbp ^= r12;
        rbp ^= rax;
        rbp += rdx;
        rax = 0x502FE78D3714F4BDULL;
        rbp *= rax;
        rbp ^= r9;
        rax = 0xEDA9D00703DF4D7CULL;
        rbp += rax;
        return rbp;
    }
    case 11:
    {
        rdx = mb + 0x69C8;
        rdx = ~rdx;
        r9 = mb + 0x283C;
        r9 = ~r9;
        r11 = rcx;
        r11 = ~r11;
        r13 += 0x49E8C752;
        r15 = 0;
        r15 = _rotl64(r15, 0x10);
        r15 ^= rd<uint64_t>(fn, ctx, mb + 0xD6C5F48);
        r15 = _byteswap_uint64(r15);
        r12 = r15;
        r13 *= r11;
        rdx -= rcx;
        r9 -= rcx;
        rsi = 0xE0EF70CB71A2AFC3ULL;
        rbp += r9;
        rbp += rcx;
        rbp ^= r13;
        rbp *= rd<uint64_t>(fn, ctx, r12 + 0x11);
        rbp += rdx;
        rbp *= rsi;
        rax = rbp;
        rax >>= 0x4;
        rax ^= rbp;
        rbp = rax;
        rbp >>= 0x8;
        rbp ^= rax;
        rax = rbp;
        rax >>= 0x10;
        rbp ^= rax;
        rax = rbp;
        rax >>= 0x20;
        rbp ^= rax;
        rax = rbp;
        rax >>= 0x28;
        rbp ^= rax;
        return rbp;
    }
    case 12:
    {
        rdx = mb + 0xA17D;
        rdx ^= rcx;
        r13 += 0x6119809F;
        r13 ^= rcx;
        r15 = 0;
        r15 = _rotl64(r15, 0x10);
        r15 ^= rd<uint64_t>(fn, ctx, mb + 0xD6C5F48);
        r15 = _byteswap_uint64(r15);
        r8 = mb + 0x48A7;
        r8 *= rcx;
        rbp += rdx;
        rax = 0xBAD022AE9CD95542ULL;
        rbp ^= rax;
        rax = rbp;
        rax >>= 0xE;
        rax ^= rbp;
        rbp = rax;
        rbp >>= 0x1C;
        rbp ^= rax;
        rax = rbp;
        rax >>= 0x38;
        rax ^= rbp;
        r12 = 0xF43DFDD3F9BCBFC1ULL;
        rax += r12;
        rbp = rax;
        rax = 0xC194CB4526F905ABULL;
        rbp *= rax;
        rbp -= r13;
        rbp ^= r8;
        rbp *= rd<uint64_t>(fn, ctx, r15 + 0x11);
        return rbp;
    }
    case 13:
    {
        r15 = 0;
        r15 = _rotl64(r15, 0x10);
        r15 ^= rd<uint64_t>(fn, ctx, mb + 0xD6C5F48);
        r15 = _byteswap_uint64(r15);
        rdx = r13;
        rdx -= rcx;
        rdx += 0x5C83;
        r13 += 0x7F4D4090;
        r13 = ~r13;
        r8 = rcx;
        r8 -= r13;
        r11 = 0xF07039134149D117ULL;
        rbp *= rd<uint64_t>(fn, ctx, r15 + 0x11);
        rbp *= r11;
        rbp ^= r8;
        rax = rbp;
        rax >>= 0xB;
        rax ^= rbp;
        r12 = rax;
        r12 >>= 0x16;
        rbp = rax;
        rbp >>= 0x2C;
        rbp ^= r12;
        rbp ^= rax;
        rax = 0x26A71A09ADC0F783ULL;
        rbp ^= rax;
        rax = rbp;
        rax >>= 0x1E;
        r12 = rdx;
        r12 ^= rbp;
        rbp >>= 0x3C;
        rbp ^= rax;
        rbp ^= r12;
        return rbp;
    }
    case 14:
    {
        rcx = ~rcx;
        rdx = rcx + r13;
        rdx += 0x19C30710;
        r15 = 0;
        r15 = _rotl64(r15, 0x10);
        r15 ^= rd<uint64_t>(fn, ctx, mb + 0xD6C5F48);
        r15 = _byteswap_uint64(r15);
        r12 = r15;
        r8 = r13 + 0x3D327DC5;
        r8 ^= rcx;
        rax = 0x5798923F3C92FD8BULL;
        rbp *= rax;
        rax = 0xA6720977AC458D61ULL;
        rbp *= rax;
        rax = rbp;
        rax >>= 0xC;
        rbp ^= rax;
        rax = rbp;
        rax >>= 0x18;
        rbp ^= rax;
        rax = rbp;
        rax >>= 0x30;
        rbp ^= rax;
        rax = mb;
        rbp += rax;
        rbp *= rd<uint64_t>(fn, ctx, r12 + 0x11);
        rbp -= r8;
        rbp ^= rdx;
        rax = 0xC1993351D8C890EDULL;
        rbp *= rax;
        return rbp;
    }
    case 15:
    {
        rdx = mb + 0xBD9E;
        rdx ^= rcx;
        rdx = ~rdx;
        rcx -= r13;
        rcx += 0xFFFFFFFFFFFFD392ULL;
        r15 = 0;
        r15 = _rotl64(r15, 0x10);
        r15 ^= rd<uint64_t>(fn, ctx, mb + 0xD6C5F48);
        r15 = _byteswap_uint64(r15);
        r14 = 0xDAB2784A40864B11ULL;
        rsi = 0xDC55FB467201432BULL;
        rbp += rcx;
        rbp += rdx;
        rbp *= rsi;
        rax = 0x317B10ECFFF883DBULL;
        rbp ^= rax;
        rbp *= rd<uint64_t>(fn, ctx, r15 + 0x11);
        rbp *= r14;
        rax = mb;
        rbp ^= rax;
        rax = rbp;
        rax >>= 0x1F;
        r9 = rbp;
        r9 >>= 0x3E;
        r9 ^= rax;
        rbp ^= r9;
        return rbp;
    }
    }
    return 0;
}

// ---- Bone base decrypt (Bnet — 16-way switch on (~peb >> 0xC) & 0xF) ----
std::uint64_t decrypt_bone_base(ReadFn fn, void* ctx, std::uint64_t base, std::uint64_t peb)
{
    if (!base) return 0;
    const std::uint64_t mb = base;
    uint64_t rax = mb, rbx = mb, rcx = mb, rdx = mb, rbp = mb,
             rdi = mb, rsi = mb, r8 = mb, r9 = mb, r10 = mb,
             r11 = mb, r12 = mb, r13 = mb, r14 = mb, r15 = mb;

    r15 = rd<uint64_t>(fn, ctx, mb + 0x132EB878);
    if (!r15) return r15;

    rdx = peb;
    rcx = rdx;
    rcx = ~rcx;
    rax = rcx;
    rax >>= 0xC;
    rax &= 0xF;

    switch (rax) {
    case 0:
    {
        rax = mb;
        rsi = rax + rdx;
        r8 = rax + 0x48759776;
        r8 ^= rdx;
        r8 = ~r8;
        r9 = rd<uint64_t>(fn, ctx, mb + 0xD6C604C);
        r10 = rax + 0x6AB0087B;
        r10 = ~r10;
        r10 += rdx;
        rdx = r10;
        r11 = 0xFFFFFFFFD2A1A090ULL;
        r11 -= rsi;
        r9 = ~r9;
        rsi = r15;
        rsi >>= 0x1C;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x38;
        r15 ^= rsi;
        r15 += r11;
        rsi = 0xA37A719472334AD3ULL;
        r15 *= rsi;
        rsi = 0xEF5C2985507565CCULL;
        r15 ^= rsi;
        rsi = 0;
        rsi = _rotl64(rsi, 0x10);
        r15 += r8;
        rsi ^= r9;
        r15 *= rd<uint64_t>(fn, ctx, rsi + 0xb);
        r15 += rdx;
        return r15;
    }
    case 1:
    {
        rax = mb;
        rcx -= rax;
        rcx += 0xFFFFFFFFFFFF7DFFULL;
        rdx = rd<uint64_t>(fn, ctx, mb + 0xD6C604C);
        rdx = ~rdx;
        r15 += rcx;
        rsi = 0;
        rsi = _rotl64(rsi, 0x10);
        rsi ^= rdx;
        r15 *= rd<uint64_t>(fn, ctx, rsi + 0xb);
        r15 += rax;
        rsi = r15;
        rsi >>= 0xE;
        rsi ^= r15;
        r15 = rsi;
        r15 >>= 0x1C;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x38;
        r15 ^= rsi;
        rsi = 0x212615240726B94CULL;
        r15 ^= rsi;
        rsi = 0x90AA09A4ED5CA60DULL;
        r15 *= rsi;
        rsi = 0x1F15F9566EEA4529ULL;
        r15 *= rsi;
        rsi = r15;
        rsi >>= 0x16;
        rbx = r15;
        rbx >>= 0x2C;
        rbx ^= rsi;
        r15 ^= rbx;
        return r15;
    }
    case 2:
    {
        rcx = rd<uint64_t>(fn, ctx, mb + 0xD6C604C);
        rcx = ~rcx;
        rsi = r15;
        rsi >>= 0x1D;
        rbx = r15;
        rbx >>= 0x3A;
        rbx ^= rsi;
        r15 ^= rbx;
        rsi = 0x5C7A4BCDD580B87DULL;
        r15 *= rsi;
        rsi = r15;
        rsi >>= 0x20;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x6;
        rsi ^= r15;
        rbx = rsi;
        rbx >>= 0xC;
        rbx ^= rsi;
        r15 = rbx;
        r15 >>= 0x18;
        r15 ^= rbx;
        rsi = r15;
        rsi >>= 0x30;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x13;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x26;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x1E;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x3C;
        rsi ^= r15;
        rbx = 0;
        rbx = _rotl64(rbx, 0x10);
        rbx ^= rcx;
        rsi *= rd<uint64_t>(fn, ctx, rbx + 0xb);
        rbx = 0xF53B587B4BC65CA5ULL;
        rsi ^= rbx;
        r15 = rsi;
        return r15;
    }
    case 3:
    {
        rax = mb;
        rdx += rax;
        r8 = rd<uint64_t>(fn, ctx, mb + 0xD6C604C);
        r9 = 0xFFFFFFFFFFFF5DEDULL;
        r9 -= rdx;
        r8 = ~r8;
        r15 ^= rax;
        rsi = 0x13506C65084F432FULL;
        r15 *= rsi;
        rsi = 0;
        rsi = _rotl64(rsi, 0x10);
        rsi ^= r8;
        r15 *= rd<uint64_t>(fn, ctx, rsi + 0xb);
        r15 += r9;
        rsi = 0xD571B8280C0F523AULL;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x26;
        r15 ^= rsi;
        rsi = 0xC2D83D540D7B8339ULL;
        r15 *= rsi;
        r15 -= rax;
        return r15;
    }
    case 4:
    {
        rax = rd<uint64_t>(fn, ctx, mb + 0xD6C604C);
        rdx = mb;
        r8 = rcx + rdx;
        r8 += 0x8E1E;
        rax = ~rax;
        r12 = 0xACF7D04B271F6DD2ULL;
        r15 += rcx;
        rsi = 0x3B17E9567F874639ULL;
        r15 *= rsi;
        r15 += r12;
        rsi = 0;
        rsi = _rotl64(rsi, 0x10);
        rsi ^= rax;
        r15 *= rd<uint64_t>(fn, ctx, rsi + 0xb);
        rsi = 0x9B4F802C1CD01311ULL;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x28;
        r15 ^= rsi;
        r15 += r8;
        rsi = r15;
        rsi >>= 0x7;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0xE;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x1C;
        rbx = r15;
        rbx >>= 0x38;
        rbx ^= rsi;
        r15 ^= rbx;
        return r15;
    }
    case 5:
    {
        rax = rd<uint64_t>(fn, ctx, mb + 0xD6C604C);
        rdx = mb;
        r8 = rdx + 0x25F00F88;
        r8 = ~r8;
        r8 *= rcx;
        rax = ~rax;
        rsi = r15;
        rsi >>= 0xC;
        rsi ^= r15;
        r15 = rsi;
        r15 >>= 0x18;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x30;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x20;
        rsi ^= r15;
        rsi -= rcx;
        r15 = rsi;
        rsi = 0x5EE9C7C3342CF2B1ULL;
        r15 *= rsi;
        rsi = 0x19D07F026C446F0ULL;
        r15 ^= rsi;
        rsi = 0;
        rsi = _rotl64(rsi, 0x10);
        r15 += r8;
        rsi ^= rax;
        r15 *= rd<uint64_t>(fn, ctx, rsi + 0xb);
        r15 -= rcx;
        return r15;
    }
    case 6:
    {
        rax = mb;
        r8 = rax + rdx;
        r8 += 0x7E53AC54;
        r10 = rd<uint64_t>(fn, ctx, mb + 0xD6C604C);
        rdx += rax;
        rdx += 0x9D0F;
        r10 = ~r10;
        rsi = r15;
        rsi >>= 0x25;
        rsi ^= r15;
        rbx = 0xFD4EDCB353CE8409ULL;
        rsi ^= rbx;
        r15 = rsi;
        r15 ^= rdx;
        rsi = 0;
        rsi = _rotl64(rsi, 0x10);
        rsi ^= r10;
        r15 *= rd<uint64_t>(fn, ctx, rsi + 0xb);
        rsi = 0xAFA58A1CC675EDA9ULL;
        r15 *= rsi;
        rsi = r15;
        rsi >>= 0x5;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0xA;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x14;
        rsi ^= r15;
        r15 = rsi;
        r15 >>= 0x28;
        r15 ^= rsi;
        r15 += r8;
        return r15;
    }
    case 7:
    {
        rax = mb;
        rcx += rax;
        rcx += 0x39A5366A;
        r8 = rax + 0x66329CE9;
        r8 ^= rdx;
        rdx = 0x22F902ADDB1A390FULL;
        rdx ^= r8;
        r9 = rd<uint64_t>(fn, ctx, mb + 0xD6C604C);
        r9 = ~r9;
        rsi = 0xF8EFA5B99601C7AEULL;
        r15 += rsi;
        r15 ^= rcx;
        rsi = r15;
        rsi >>= 0x7;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0xE;
        rsi ^= r15;
        r15 = rsi;
        r15 >>= 0x1C;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x38;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x17;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x2E;
        rsi ^= r15;
        r15 = 0x3B8C102D73662653ULL;
        rsi *= r15;
        r15 = rsi;
        r15 ^= rdx;
        rsi = 0;
        rsi = _rotl64(rsi, 0x10);
        rsi ^= r9;
        r15 *= rd<uint64_t>(fn, ctx, rsi + 0xb);
        return r15;
    }
    case 8:
    {
        rax = mb + 0x1CC0;
        rdx ^= rax;
        r8 = rd<uint64_t>(fn, ctx, mb + 0xD6C604C);
        r8 = ~r8;
        r15 ^= rcx;
        r15 ^= rdx;
        rsi = 0xB7AC4F4146F6EF2BULL;
        r15 *= rsi;
        r15 += rcx;
        rsi = r15;
        rsi >>= 0x1;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x2;
        rsi ^= r15;
        r15 = rsi;
        r15 >>= 0x4;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x8;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x10;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x20;
        r15 ^= rsi;
        r15 ^= rcx;
        rsi = r15;
        rsi >>= 0x16;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x2C;
        rsi ^= r15;
        rbx = 0;
        rbx = _rotl64(rbx, 0x10);
        rbx ^= r8;
        rsi *= rd<uint64_t>(fn, ctx, rbx + 0xb);
        return rsi;
    }
    case 9:
    {
        rax = mb;
        rdx += rax;
        rdx += 0x7137721E;
        r8 = rd<uint64_t>(fn, ctx, mb + 0xD6C604C);
        r8 = ~r8;
        rsi = 0x5F01D755CE2F2B8DULL;
        r15 += rsi;
        rsi = 0;
        rsi = _rotl64(rsi, 0x10);
        rsi ^= r8;
        r15 *= rd<uint64_t>(fn, ctx, rsi + 0xb);
        rsi = 0xD882F9C96EEEDE91ULL;
        r15 *= rsi;
        r15 += rdx;
        r15 += rcx;
        rsi = 0x9B97129E44CE8AA0ULL;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x12;
        rsi ^= r15;
        r15 = rsi;
        r15 >>= 0x24;
        r15 ^= rsi;
        r15 += rax;
        return r15;
    }
    case 10:
    {
        r8 = mb;
        rax = r8 + 0x32E6A72D;
        rdx ^= rax;
        rax = rd<uint64_t>(fn, ctx, mb + 0xD6C604C);
        rax = ~rax;
        rsi = r15;
        rsi >>= 0x5;
        rsi ^= r15;
        r15 = rsi;
        r15 >>= 0xA;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x14;
        rsi ^= r15;
        r15 = rsi;
        r15 >>= 0x28;
        r15 ^= rsi;
        rsi = 0x3DC5360D35295420ULL;
        r15 += rsi;
        r15 -= rcx;
        rsi = 0x9218D0F68D761B81ULL;
        r15 ^= rsi;
        rsi = 0xE0388707A75EA387ULL;
        r15 *= rsi;
        rsi = 0;
        rsi = _rotl64(rsi, 0x10);
        rsi ^= rax;
        r15 *= rd<uint64_t>(fn, ctx, rsi + 0xb);
        r15 += rdx;
        r15 ^= rcx;
        return r15;
    }
    case 11:
    {
        rax = mb;
        rdx = rax + 0x40B42DD1;
        rdx *= rcx;
        r8 = rd<uint64_t>(fn, ctx, mb + 0xD6C604C);
        r8 = ~r8;
        r15 ^= rcx;
        rsi = r15;
        rsi >>= 0x9;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x12;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x24;
        rbx = r15;
        rbx >>= 0x27;
        rbx ^= rsi;
        r15 ^= rbx;
        r15 ^= rdx;
        rsi = r15;
        rsi >>= 0x20;
        r15 ^= rsi;
        rsi = 0xC31BCA9C239A56C9ULL;
        r15 *= rsi;
        rsi = 0;
        rsi = _rotl64(rsi, 0x10);
        rsi ^= r8;
        r15 *= rd<uint64_t>(fn, ctx, rsi + 0xb);
        r15 += rax;
        return r15;
    }
    case 12:
    {
        rax = mb + 0xBFF8;
        rcx *= rax;
        rax = rd<uint64_t>(fn, ctx, mb + 0xD6C604C);
        rax = ~rax;
        rdi = mb;
        r9 = 0x6E9418BDA3032968ULL;
        rsi = 0;
        rsi = _rotl64(rsi, 0x10);
        rsi ^= rax;
        r15 *= rd<uint64_t>(fn, ctx, rsi + 0xb);
        rsi = r15;
        rsi >>= 0x20;
        r15 ^= rsi;
        r15 ^= rdi;
        r15 += rcx;
        r15 += rdi;
        r15 ^= r9;
        rsi = 0x8FEF94A5F679AC9DULL;
        r15 *= rsi;
        rsi = 0x5A1CF54C022FBE78ULL;
        r15 += rsi;
        return r15;
    }
    case 13:
    {
        rax = mb;
        rdx = rax + 0x78A9CF23;
        rcx *= rdx;
        r8 = rd<uint64_t>(fn, ctx, mb + 0xD6C604C);
        r8 = ~r8;
        r11 = 0x23D8079453A11252ULL;
        r15 += r11;
        rsi = 0;
        rsi = _rotl64(rsi, 0x10);
        rsi ^= r8;
        r15 *= rd<uint64_t>(fn, ctx, rsi + 0xb);
        rsi = r15;
        rsi >>= 0xE;
        r15 ^= rsi;
        rsi = r15;
        rbx = r15;
        rbx >>= 0x26;
        rbx ^= r15;
        r15 >>= 0x1C;
        rsi >>= 0x38;
        rsi ^= r15;
        rbx ^= rsi;
        r11 = 0x1BE7FAD0A9F8F2A9ULL;
        rbx *= r11;
        r15 = rbx;
        r15 += rax;
        rsi = 0x5EE2051FE46BD04FULL;
        r15 *= rsi;
        r15 += rcx;
        return r15;
    }
    case 14:
    {
        rax = rd<uint64_t>(fn, ctx, mb + 0xD6C604C);
        rdx = mb;
        r8 = rcx + rdx;
        r8 += 0x6327;
        r9 = mb + 0xD704;
        r9 *= rcx;
        rax = ~rax;
        rsi = r15;
        rsi >>= 0xA;
        rsi ^= r15;
        r15 = rsi;
        r15 >>= 0x14;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x28;
        rsi ^= r15;
        rbx = 0;
        rbx = _rotl64(rbx, 0x10);
        rbx ^= rax;
        rsi *= rd<uint64_t>(fn, ctx, rbx + 0xb);
        rsi += r8;
        rbx = 0x7C97B72196C3270FULL;
        rsi ^= rbx;
        rbx = 0xF53F4B7B2D042B57ULL;
        rsi *= rbx;
        r15 = rsi;
        r15 -= r9;
        rsi = r15;
        rsi >>= 0x1D;
        r15 ^= rsi;
        rsi = r15;
        rsi >>= 0x3A;
        rsi ^= r15;
        rbx = 0x2F22288443CB2F59ULL;
        rsi *= rbx;
        return rsi;
    }
    case 15:
    {
        rax = rd<uint64_t>(fn, ctx, mb + 0xD6C604C);
        r8 = mb + 0x62EF;
        r8 ^= rdx;
        r9 = mb;
        r10 = r9 + 0x48E1A5C7;
        r10 = ~r10;
        r10 *= rdx;
        r8 += rcx;
        rax = ~rax;
        rsi = r15;
        rsi >>= 0x26;
        r15 ^= rsi;
        rsi = 0x99E7FC186F22C709ULL;
        r15 *= rsi;
        r15 -= r9;
        rsi = 0x328A07A0AC0A422BULL;
        r15 *= rsi;
        r15 ^= r10;
        rsi = 0;
        rsi = _rotl64(rsi, 0x10);
        rsi ^= rax;
        r15 *= rd<uint64_t>(fn, ctx, rsi + 0xb);
        r15 += r8;
        return r15;
    }
    }
    return 0;
}

// ---- Bone index (Bnet) ----
std::uint16_t get_bone_index(ReadFn fn, void* ctx, std::uint64_t base, std::uint32_t bone_index)
{
    if (!base) return 0;
    const std::uint64_t mb = base;
    uint64_t rax = mb, rbx = mb, rcx = mb, rdx = mb, rbp = mb,
             rdi = mb, rsi = mb, r8 = mb, r9 = mb, r10 = mb,
             r11 = mb, r12 = mb, r13 = mb, r14 = mb, r15 = mb;

    rcx = bone_index;
    rdx = 0x80341528987DF32BULL;
    rax = rcx;
    rax = _umul128(rax, rdx, &rdx);
    rdx >>= 0xC;
    rax = (uint32_t)(rdx * 0x1FF3);
    rcx = (uint32_t)(rcx - rax);
    rax = (uint32_t)(rcx * 0x1FF3);
    rcx = rax * 0x32C9D07ULL;
    rcx >>= 0x27;
    rcx = (uint32_t)(rcx * 0x2853);
    rax = (uint32_t)(rax - rcx);
    rcx = (uint32_t)(rax * 0x669);
    rcx = (uint32_t)(rcx >> 0x14);
    rcx = (uint32_t)(rcx * 0x27F);
    rdx = (uint32_t)rax;
    rdx = (uint32_t)(rdx - rcx);
    rcx = rdx & 0xFFFF;
    rcx = rcx * 0x38;
    rdx = mb + 0xD40CFE0;
    rdx += rcx;
    rcx = (uint32_t)(rax * 0x4925);
    rcx = (uint32_t)(rcx >> 0x13);
    r8 = (uint32_t)(rcx + rcx * 8);
    r8 = (uint32_t)(r8 + r8 * 2);
    r8 = (uint32_t)(r8 + rcx);
    rax = (uint32_t)(rax - r8);
    rax = rax & 0xFFFF;
    rax = rd<uint16_t>(fn, ctx, rdx + rax * 2);
    rax = (uint32_t)(rax * 0x13C8);
    rcx = rax * 0x1D08974BULL;
    rcx >>= 0x2A;
    rcx = (uint32_t)(rcx * 0x2345);
    rax = (uint32_t)(rax - rcx);
    rax = (uint32_t)(rax * 0x2CFD);
    rcx = rax * 0x74225D3ULL;
    rcx >>= 0x28;
    rcx = (uint32_t)(rcx * 0x2345);
    rax = (uint32_t)(rax - rcx);
    rcx = (uint32_t)(rax * 0xEA1);
    rcx = (uint32_t)(rcx >> 0x11);
    rcx = (uint32_t)(rcx * 0x23);
    rdx = (uint32_t)rax;
    rdx = (uint32_t)(rdx - rcx);
    rcx = rdx & 0xFFFF;
    rcx = rcx * 0x3CC;
    rdx = mb + 0xD404AF0;
    rdx += rcx;
    rcx = (uint32_t)(rax * 0x436D);
    rcx = (uint32_t)(rcx >> 0x17);
    rcx = (uint32_t)(rcx * 0x1E6);
    rax = (uint32_t)(rax - rcx);
    rax = rax & 0xFFFF;
    rcx = rd<uint16_t>(fn, ctx, rdx + rax * 2);
    return static_cast<uint16_t>(rcx);
}

// ---- Camera origin decrypt (Key3-style per-float XOR) ----
Vec3 decrypt_camera_origin(ReadFn fn, void* ctx, std::uint64_t camera_base)
{
    Vec3 out{};
    if (!camera_base) return out;

    const std::uint64_t pos_enc_addr = camera_base + off::camera::pos_enc;
    const std::uint64_t pos_key_addr = camera_base + off::camera::pos_key;

    std::uint32_t enc[3]{}, key[3]{};
    fn(ctx, pos_enc_addr, enc, sizeof(enc));
    fn(ctx, pos_key_addr, key, sizeof(key));

    std::uint32_t dec[3];
    for (int i = 0; i < 3; ++i) dec[i] = enc[i] ^ key[i];
    std::memcpy(&out, dec, sizeof(out));

    // Plausibility check
    if (std::fabs(out.x) > 100000.f || std::fabs(out.y) > 100000.f || std::fabs(out.z) > 100000.f) {
        out = {};
    }
    return out;
}
