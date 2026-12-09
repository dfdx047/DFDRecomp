#pragma once

#include "dfd/rt/context.hpp"

#include <atomic>
#include <bit>
#include <cstdint>
#include <cstring>

namespace dfd::rt {

// ============================================================================
// Acesso a memoria guest (base + (uint32_t)endereco, little-endian, sem UB)
// ============================================================================

inline uint8_t mem_r8(const uint8_t* base, uint32_t addr) {
    return base[addr];
}

inline uint16_t mem_r16(const uint8_t* base, uint32_t addr) {
    uint16_t v = 0;
    std::memcpy(&v, base + addr, 2);
    return v;
}

inline uint32_t mem_r32(const uint8_t* base, uint32_t addr) {
    uint32_t v = 0;
    std::memcpy(&v, base + addr, 4);
    return v;
}

inline uint64_t mem_r64(const uint8_t* base, uint32_t addr) {
    uint64_t v = 0;
    std::memcpy(&v, base + addr, 8);
    return v;
}

inline void mem_w8(uint8_t* base, uint32_t addr, uint8_t v) {
    base[addr] = v;
}

inline void mem_w16(uint8_t* base, uint32_t addr, uint16_t v) {
    std::memcpy(base + addr, &v, 2);
}

inline void mem_w32(uint8_t* base, uint32_t addr, uint32_t v) {
    std::memcpy(base + addr, &v, 4);
}

inline void mem_w64(uint8_t* base, uint32_t addr, uint64_t v) {
    std::memcpy(base + addr, &v, 8);
}

// ============================================================================
// Helpers de sub-registradores 8/16 bits
// ============================================================================

inline uint8_t  lo8(uint32_t r)  { return static_cast<uint8_t>(r & 0xFFu); }
inline uint8_t  hi8(uint32_t r)  { return static_cast<uint8_t>((r >> 8) & 0xFFu); }
inline uint16_t lo16(uint32_t r) { return static_cast<uint16_t>(r & 0xFFFFu); }

inline void set_lo8(uint32_t& r, uint8_t v)   { r = (r & 0xFFFFFF00u) | v; }
inline void set_hi8(uint32_t& r, uint8_t v)   { r = (r & 0xFFFF00FFu) | (static_cast<uint32_t>(v) << 8); }
inline void set_lo16(uint32_t& r, uint16_t v) { r = (r & 0xFFFF0000u) | v; }

// ============================================================================
// Flags x86 exatos
// ============================================================================

inline uint8_t calc_pf(uint32_t v) {
    uint8_t b = static_cast<uint8_t>(v & 0xFFu);
    b ^= static_cast<uint8_t>(b >> 4);
    b ^= static_cast<uint8_t>(b >> 2);
    b ^= static_cast<uint8_t>(b >> 1);
    return static_cast<uint8_t>((~b) & 1u);
}

inline uint32_t pack_eflags(uint8_t cf, uint8_t pf, uint8_t af, uint8_t zf, uint8_t sf, uint8_t of, uint8_t df) {
    uint32_t f = 0x00000002u; // bit 1 sempre 1 em x86
    if (cf) f |= (1u << 0);
    if (pf) f |= (1u << 2);
    if (af) f |= (1u << 4);
    if (zf) f |= (1u << 6);
    if (sf) f |= (1u << 7);
    if (df) f |= (1u << 10);
    if (of) f |= (1u << 11);
    return f;
}

inline void unpack_eflags(uint32_t f, uint8_t& cf, uint8_t& pf, uint8_t& af, uint8_t& zf, uint8_t& sf, uint8_t& of, uint8_t& df) {
    cf = static_cast<uint8_t>((f >> 0) & 1u);
    pf = static_cast<uint8_t>((f >> 2) & 1u);
    af = static_cast<uint8_t>((f >> 4) & 1u);
    zf = static_cast<uint8_t>((f >> 6) & 1u);
    sf = static_cast<uint8_t>((f >> 7) & 1u);
    df = static_cast<uint8_t>((f >> 10) & 1u);
    of = static_cast<uint8_t>((f >> 11) & 1u);
}

// ============================================================================
// ALU inteira 8 / 16 / 32 bits com flags exatos
// ============================================================================

template <typename T>
inline T op_add(T a, T b, uint8_t& cf, uint8_t& pf, uint8_t& af, uint8_t& zf, uint8_t& sf, uint8_t& of) {
    constexpr unsigned bits = sizeof(T) * 8;
    const uint64_t ua = a;
    const uint64_t ub = b;
    const uint64_t ur = ua + ub;
    const T res = static_cast<T>(ur);
    cf = static_cast<uint8_t>((ur >> bits) & 1u);
    pf = calc_pf(res);
    af = static_cast<uint8_t>(((a ^ b ^ res) >> 4) & 1u);
    zf = (res == 0) ? 1 : 0;
    sf = static_cast<uint8_t>((res >> (bits - 1)) & 1u);
    of = static_cast<uint8_t>((((~(a ^ b)) & (a ^ res)) >> (bits - 1)) & 1u);
    return res;
}

template <typename T>
inline T op_adc(T a, T b, uint8_t& cf, uint8_t& pf, uint8_t& af, uint8_t& zf, uint8_t& sf, uint8_t& of) {
    constexpr unsigned bits = sizeof(T) * 8;
    const uint64_t cin = cf & 1u;
    const uint64_t ua = a;
    const uint64_t ub = b;
    const uint64_t ur = ua + ub + cin;
    const T res = static_cast<T>(ur);
    cf = static_cast<uint8_t>((ur >> bits) & 1u);
    pf = calc_pf(res);
    af = static_cast<uint8_t>(((a ^ b ^ res) >> 4) & 1u);
    zf = (res == 0) ? 1 : 0;
    sf = static_cast<uint8_t>((res >> (bits - 1)) & 1u);
    of = static_cast<uint8_t>((((~(a ^ b)) & (a ^ res)) >> (bits - 1)) & 1u);
    return res;
}

template <typename T>
inline T op_sub(T a, T b, uint8_t& cf, uint8_t& pf, uint8_t& af, uint8_t& zf, uint8_t& sf, uint8_t& of) {
    constexpr unsigned bits = sizeof(T) * 8;
    const uint64_t ua = a;
    const uint64_t ub = b;
    const T res = static_cast<T>(ua - ub);
    cf = (ua < ub) ? 1 : 0;
    pf = calc_pf(res);
    af = static_cast<uint8_t>(((a ^ b ^ res) >> 4) & 1u);
    zf = (res == 0) ? 1 : 0;
    sf = static_cast<uint8_t>((res >> (bits - 1)) & 1u);
    of = static_cast<uint8_t>((((a ^ b) & (a ^ res)) >> (bits - 1)) & 1u);
    return res;
}

template <typename T>
inline T op_sbb(T a, T b, uint8_t& cf, uint8_t& pf, uint8_t& af, uint8_t& zf, uint8_t& sf, uint8_t& of) {
    constexpr unsigned bits = sizeof(T) * 8;
    const uint64_t cin = cf & 1u;
    const uint64_t ua = a;
    const uint64_t ub = b;
    const uint64_t ur = ua - ub - cin;
    const T res = static_cast<T>(ur);
    cf = (ua < ub + cin) ? 1 : 0;
    pf = calc_pf(res);
    af = static_cast<uint8_t>(((a ^ b ^ res) >> 4) & 1u);
    zf = (res == 0) ? 1 : 0;
    sf = static_cast<uint8_t>((res >> (bits - 1)) & 1u);
    of = static_cast<uint8_t>((((a ^ b) & (a ^ res)) >> (bits - 1)) & 1u);
    return res;
}

template <typename T>
inline T op_inc(T a, uint8_t& pf, uint8_t& af, uint8_t& zf, uint8_t& sf, uint8_t& of) {
    constexpr unsigned bits = sizeof(T) * 8;
    const T res = static_cast<T>(a + 1);
    pf = calc_pf(res);
    af = static_cast<uint8_t>(((a ^ 1u ^ res) >> 4) & 1u);
    zf = (res == 0) ? 1 : 0;
    sf = static_cast<uint8_t>((res >> (bits - 1)) & 1u);
    of = (res == static_cast<T>(1u << (bits - 1))) ? 1 : 0;
    return res;
}

template <typename T>
inline T op_dec(T a, uint8_t& pf, uint8_t& af, uint8_t& zf, uint8_t& sf, uint8_t& of) {
    constexpr unsigned bits = sizeof(T) * 8;
    const T res = static_cast<T>(a - 1);
    pf = calc_pf(res);
    af = static_cast<uint8_t>(((a ^ 1u ^ res) >> 4) & 1u);
    zf = (res == 0) ? 1 : 0;
    sf = static_cast<uint8_t>((res >> (bits - 1)) & 1u);
    of = (a == static_cast<T>(1u << (bits - 1))) ? 1 : 0;
    return res;
}

template <typename T>
inline T op_neg(T a, uint8_t& cf, uint8_t& pf, uint8_t& af, uint8_t& zf, uint8_t& sf, uint8_t& of) {
    return op_sub<T>(0, a, cf, pf, af, zf, sf, of);
}

template <typename T>
inline T op_logic(T res, uint8_t& cf, uint8_t& pf, uint8_t& af, uint8_t& zf, uint8_t& sf, uint8_t& of) {
    constexpr unsigned bits = sizeof(T) * 8;
    cf = 0;
    of = 0;
    af = 0;
    pf = calc_pf(res);
    zf = (res == 0) ? 1 : 0;
    sf = static_cast<uint8_t>((res >> (bits - 1)) & 1u);
    return res;
}

// ============================================================================
// Deslocamentos e rotacoes (respeitando mascara & 0x1F e count == 0)
// ============================================================================

template <typename T>
inline T op_shl(T a, uint8_t raw_cnt, uint8_t& cf, uint8_t& pf, uint8_t& af, uint8_t& zf, uint8_t& sf, uint8_t& of) {
    constexpr unsigned bits = sizeof(T) * 8;
    const unsigned cnt = raw_cnt & 0x1Fu;
    if (cnt == 0) return a;
    T res = (cnt >= bits) ? static_cast<T>(0) : static_cast<T>(a << cnt);
    if (cnt <= bits) {
        cf = static_cast<uint8_t>((static_cast<uint64_t>(a) >> (bits - cnt)) & 1u);
    } else {
        cf = 0;
    }
    const uint8_t msb = static_cast<uint8_t>((res >> (bits - 1)) & 1u);
    of = static_cast<uint8_t>(msb ^ cf);
    pf = calc_pf(res);
    af = 0;
    zf = (res == 0) ? 1 : 0;
    sf = msb;
    return res;
}

template <typename T>
inline T op_shr(T a, uint8_t raw_cnt, uint8_t& cf, uint8_t& pf, uint8_t& af, uint8_t& zf, uint8_t& sf, uint8_t& of) {
    constexpr unsigned bits = sizeof(T) * 8;
    const unsigned cnt = raw_cnt & 0x1Fu;
    if (cnt == 0) return a;
    const uint8_t orig_msb = static_cast<uint8_t>((a >> (bits - 1)) & 1u);
    T res = (cnt >= bits) ? static_cast<T>(0) : static_cast<T>(a >> cnt);
    if (cnt <= bits) {
        cf = static_cast<uint8_t>((static_cast<uint64_t>(a) >> (cnt - 1)) & 1u);
    } else {
        cf = 0;
    }
    if (cnt == 1) of = orig_msb;
    pf = calc_pf(res);
    af = 0;
    zf = (res == 0) ? 1 : 0;
    sf = static_cast<uint8_t>((res >> (bits - 1)) & 1u);
    return res;
}

template <typename T>
inline T op_sar(T a, uint8_t raw_cnt, uint8_t& cf, uint8_t& pf, uint8_t& af, uint8_t& zf, uint8_t& sf, uint8_t& of) {
    constexpr unsigned bits = sizeof(T) * 8;
    using S = std::make_signed_t<T>;
    const unsigned cnt = raw_cnt & 0x1Fu;
    if (cnt == 0) return a;
    const S sa = static_cast<S>(a);
    T res;
    if (cnt >= bits) {
        res = (sa < 0) ? static_cast<T>(~T(0)) : static_cast<T>(0);
        cf = (sa < 0) ? 1 : 0;
    } else {
        res = static_cast<T>(sa >> cnt);
        cf = static_cast<uint8_t>((a >> (cnt - 1)) & 1u);
    }
    if (cnt == 1) of = 0;
    pf = calc_pf(res);
    af = 0;
    zf = (res == 0) ? 1 : 0;
    sf = static_cast<uint8_t>((res >> (bits - 1)) & 1u);
    return res;
}

template <typename T>
inline T op_rol(T a, uint8_t raw_cnt, uint8_t& cf, uint8_t& of) {
    constexpr unsigned bits = sizeof(T) * 8;
    const unsigned cnt = raw_cnt & 0x1Fu;
    if (cnt == 0) return a;
    const unsigned r = cnt % bits;
    const T res = (r == 0) ? a : static_cast<T>((a << r) | (a >> (bits - r)));
    cf = static_cast<uint8_t>(res & 1u);
    if (cnt == 1) {
        of = static_cast<uint8_t>(((res >> (bits - 1)) & 1u) ^ cf);
    }
    return res;
}

template <typename T>
inline T op_ror(T a, uint8_t raw_cnt, uint8_t& cf, uint8_t& of) {
    constexpr unsigned bits = sizeof(T) * 8;
    const unsigned cnt = raw_cnt & 0x1Fu;
    if (cnt == 0) return a;
    const unsigned r = cnt % bits;
    const T res = (r == 0) ? a : static_cast<T>((a >> r) | (a << (bits - r)));
    cf = static_cast<uint8_t>((res >> (bits - 1)) & 1u);
    if (cnt == 1) {
        of = static_cast<uint8_t>(((res >> (bits - 1)) & 1u) ^ ((res >> (bits - 2)) & 1u));
    }
    return res;
}

template <typename T>
inline T op_rcl(T a, uint8_t raw_cnt, uint8_t& cf, uint8_t& of) {
    constexpr unsigned bits = sizeof(T) * 8;
    unsigned cnt = raw_cnt & 0x1Fu;
    if (cnt == 0) return a;
    cnt %= (bits + 1);
    T res = a;
    uint8_t c = cf & 1u;
    for (unsigned i = 0; i < cnt; ++i) {
        const uint8_t new_c = static_cast<uint8_t>((res >> (bits - 1)) & 1u);
        res = static_cast<T>((res << 1) | c);
        c = new_c;
    }
    cf = c;
    if ((raw_cnt & 0x1Fu) == 1) {
        of = static_cast<uint8_t>(((res >> (bits - 1)) & 1u) ^ cf);
    }
    return res;
}

template <typename T>
inline T op_rcr(T a, uint8_t raw_cnt, uint8_t& cf, uint8_t& of) {
    constexpr unsigned bits = sizeof(T) * 8;
    unsigned cnt = raw_cnt & 0x1Fu;
    if (cnt == 0) return a;
    if (cnt == 1) {
        of = static_cast<uint8_t>(((a >> (bits - 1)) & 1u) ^ (cf & 1u));
    }
    cnt %= (bits + 1);
    T res = a;
    uint8_t c = cf & 1u;
    for (unsigned i = 0; i < cnt; ++i) {
        const uint8_t new_c = static_cast<uint8_t>(res & 1u);
        res = static_cast<T>((res >> 1) | (static_cast<T>(c) << (bits - 1)));
        c = new_c;
    }
    cf = c;
    return res;
}

template <typename T>
inline T op_shld(T dst, T src, uint8_t raw_cnt, uint8_t& cf, uint8_t& pf, uint8_t& af, uint8_t& zf, uint8_t& sf, uint8_t& of) {
    constexpr unsigned bits = sizeof(T) * 8;
    const unsigned cnt = raw_cnt & 0x1Fu;
    if (cnt == 0) return dst;
    T res = 0;
    if (cnt < bits) {
        cf  = static_cast<uint8_t>((dst >> (bits - cnt)) & 1u);
        res = static_cast<T>((dst << cnt) | (src >> (bits - cnt)));
    } else if (cnt == bits) {
        cf  = static_cast<uint8_t>(dst & 1u);
        res = src;
    } else {
        // Caso raro 16-bit com cnt > 16
        const unsigned rem = cnt - bits;
        cf  = static_cast<uint8_t>((src >> (bits - rem)) & 1u);
        res = static_cast<T>(src << rem);
    }
    const uint8_t msb = static_cast<uint8_t>((res >> (bits - 1)) & 1u);
    if (cnt == 1) of = static_cast<uint8_t>(msb ^ ((dst >> (bits - 1)) & 1u));
    pf = calc_pf(res);
    af = 0;
    zf = (res == 0) ? 1 : 0;
    sf = msb;
    return res;
}

template <typename T>
inline T op_shrd(T dst, T src, uint8_t raw_cnt, uint8_t& cf, uint8_t& pf, uint8_t& af, uint8_t& zf, uint8_t& sf, uint8_t& of) {
    constexpr unsigned bits = sizeof(T) * 8;
    const unsigned cnt = raw_cnt & 0x1Fu;
    if (cnt == 0) return dst;
    T res = 0;
    if (cnt < bits) {
        cf  = static_cast<uint8_t>((dst >> (cnt - 1)) & 1u);
        res = static_cast<T>((dst >> cnt) | (src << (bits - cnt)));
    } else if (cnt == bits) {
        cf  = static_cast<uint8_t>((dst >> (bits - 1)) & 1u);
        res = src;
    } else {
        const unsigned rem = cnt - bits;
        cf  = static_cast<uint8_t>((src >> (rem - 1)) & 1u);
        res = static_cast<T>(src >> rem);
    }
    const uint8_t msb = static_cast<uint8_t>((res >> (bits - 1)) & 1u);
    if (cnt == 1) of = static_cast<uint8_t>(msb ^ ((dst >> (bits - 1)) & 1u));
    pf = calc_pf(res);
    af = 0;
    zf = (res == 0) ? 1 : 0;
    sf = msb;
    return res;
}

// ============================================================================
// Multiplicacao e divisao com flags exatos
// ============================================================================

template <typename T>
inline T op_imul_trunc(T a, T b, uint8_t& cf, uint8_t& of) {
    using S = std::make_signed_t<T>;
    const int64_t full = static_cast<int64_t>(static_cast<S>(a)) * static_cast<int64_t>(static_cast<S>(b));
    const T res = static_cast<T>(full);
    const int64_t sext = static_cast<int64_t>(static_cast<S>(res));
    const uint8_t ov = (full != sext) ? 1 : 0;
    cf = ov;
    of = ov;
    return res;
}

inline uint32_t op_bswap32(uint32_t v) {
    return ((v & 0x000000FFu) << 24) |
           ((v & 0x0000FF00u) << 8)  |
           ((v & 0x00FF0000u) >> 8)  |
           ((v & 0xFF000000u) >> 24);
}

inline uint32_t op_bsf32(uint32_t src, uint32_t prev_dst, uint8_t& zf) {
    if (src == 0) {
        zf = 1;
        return prev_dst;
    }
    zf = 0;
    return static_cast<uint32_t>(std::countr_zero(src));
}

inline uint32_t op_bsr32(uint32_t src, uint32_t prev_dst, uint8_t& zf) {
    if (src == 0) {
        zf = 1;
        return prev_dst;
    }
    zf = 0;
    return 31u - static_cast<uint32_t>(std::countl_zero(src));
}

inline uint16_t op_bsf16(uint16_t src, uint16_t prev_dst, uint8_t& zf) {
    if (src == 0) {
        zf = 1;
        return prev_dst;
    }
    zf = 0;
    return static_cast<uint16_t>(std::countr_zero(src));
}

inline uint16_t op_bsr16(uint16_t src, uint16_t prev_dst, uint8_t& zf) {
    if (src == 0) {
        zf = 1;
        return prev_dst;
    }
    zf = 0;
    return static_cast<uint16_t>(15u - static_cast<unsigned>(std::countl_zero(src)));
}

inline uint64_t read_scaled_rdtsc() {
#if defined(__aarch64__)
    uint64_t cnt = 0;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(cnt));
    return cnt * 100ULL;
#elif defined(__x86_64__) || defined(__i386__)
    return __builtin_ia32_rdtsc();
#else
    return 0;
#endif
}

} // namespace dfd::rt
