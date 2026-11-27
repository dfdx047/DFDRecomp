#pragma once

#include "dfd/rt/context.hpp"
#include "dfd/rt/ops.hpp"

#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>

namespace dfd::rt {

// ============================================================================
// Emulacao precisa da FPU x87 (pilha circular de 8 registradores, double por
// padrao; suporte a conversao fiel 80-bit extended para memoria m80fp)
// ============================================================================

inline double& x87_st(X87State& f, unsigned i) {
    return f.st[(f.top + i) & 7u];
}

inline double x87_get(const X87State& f, unsigned i) {
    return f.st[(f.top + i) & 7u];
}

inline void x87_sync_sw_top(X87State& f) {
    f.sw = static_cast<uint16_t>((f.sw & ~0x3800u) | ((static_cast<uint16_t>(f.top) & 7u) << 11));
}

inline void x87_push(X87State& f, double v) {
    f.top = static_cast<uint8_t>((f.top - 1u) & 7u);
    f.st[f.top] = v;
    f.tag[f.top] = 0; // valido
    x87_sync_sw_top(f);
}

inline double x87_pop(X87State& f) {
    const double v = f.st[f.top];
    f.tag[f.top] = 3; // vazio
    f.top = static_cast<uint8_t>((f.top + 1u) & 7u);
    x87_sync_sw_top(f);
    return v;
}

inline void x87_init(X87State& f) {
    f.cw  = 0x037Fu;
    f.sw  = 0x0000u;
    f.tw  = 0xFFFFu;
    f.top = 0;
    for (int i = 0; i < 8; ++i) {
        f.st[i] = 0.0;
        f.tag[i] = 3;
    }
}

// Arredondamento conforme bits RC (10..11) do x87 Control Word
inline double x87_round_cw(double v, uint16_t cw) {
    if (!std::isfinite(v)) return v;
    const unsigned rc = (cw >> 10) & 3u;
    switch (rc) {
        case 0: return std::nearbyint(v); // Round to nearest (ties to even — assume FE_TONEAREST padrao)
        case 1: return std::floor(v);     // Round down (-inf)
        case 2: return std::ceil(v);      // Round up (+inf)
        case 3: return std::trunc(v);     // Truncate toward zero
        default: return v;
    }
}

// Conversao para inteiro com semantica exata x87 (indefinite 0x8000... em NaN/Inf/overflow)
inline int16_t x87_to_i16(double v, uint16_t cw, bool force_trunc = false) {
    if (!std::isfinite(v)) return static_cast<int16_t>(0x8000);
    const double r = force_trunc ? std::trunc(v) : x87_round_cw(v, cw);
    if (r < -32768.0 || r > 32767.0) return static_cast<int16_t>(0x8000);
    return static_cast<int16_t>(r);
}

inline int32_t x87_to_i32(double v, uint16_t cw, bool force_trunc = false) {
    if (!std::isfinite(v)) return static_cast<int32_t>(0x80000000u);
    const double r = force_trunc ? std::trunc(v) : x87_round_cw(v, cw);
    if (r < -2147483648.0 || r > 2147483647.0) return static_cast<int32_t>(0x80000000u);
    return static_cast<int32_t>(r);
}

inline int64_t x87_to_i64(double v, uint16_t cw, bool force_trunc = false) {
    if (!std::isfinite(v)) return static_cast<int64_t>(0x8000000000000000ULL);
    const double r = force_trunc ? std::trunc(v) : x87_round_cw(v, cw);
    if (r < -9223372036854775808.0 || r >= 9223372036854775808.0) {
        return static_cast<int64_t>(0x8000000000000000ULL);
    }
    return static_cast<int64_t>(r);
}

// Comparacao x87 atualizando C0 (bit 8), C2 (bit 10), C3 (bit 14) em x87.sw
inline void x87_compare_sw(X87State& f, double a, double b) {
    f.sw &= static_cast<uint16_t>(~0x4500u); // limpa C0, C2, C3 (e C1=0)
    if (std::isnan(a) || std::isnan(b)) {
        f.sw |= 0x4500u; // C3=1, C2=1, C0=1 (unordered)
    } else if (a < b) {
        f.sw |= 0x0100u; // C0=1
    } else if (a == b) {
        f.sw |= 0x4000u; // C3=1
    }
    x87_sync_sw_top(f);
}

// Comparacao x87 direto para EFLAGS (FCOMI / FUCOMI / FCOMIP / FUCOMIP)
inline void x87_compare_eflags(double a, double b, uint8_t& cf, uint8_t& pf, uint8_t& af, uint8_t& zf, uint8_t& sf, uint8_t& of) {
    of = 0; sf = 0; af = 0;
    if (std::isnan(a) || std::isnan(b)) {
        zf = 1; pf = 1; cf = 1;
    } else if (a < b) {
        zf = 0; pf = 0; cf = 1;
    } else if (a == b) {
        zf = 1; pf = 0; cf = 0;
    } else {
        zf = 0; pf = 0; cf = 0;
    }
}

// Leitura/escrita float32, float64 e float80 (10 bytes extended) na memoria guest
inline float mem_rf32(const uint8_t* base, uint32_t addr) {
    float v = 0.0f;
    std::memcpy(&v, base + addr, 4);
    return v;
}

inline double mem_rf64(const uint8_t* base, uint32_t addr) {
    double v = 0.0;
    std::memcpy(&v, base + addr, 8);
    return v;
}

inline void mem_wf32(uint8_t* base, uint32_t addr, float v) {
    std::memcpy(base + addr, &v, 4);
}

inline void mem_wf64(uint8_t* base, uint32_t addr, double v) {
    std::memcpy(base + addr, &v, 8);
}

inline double mem_rf80(const uint8_t* base, uint32_t addr) {
    uint64_t mant80 = 0;
    uint16_t sign_exp = 0;
    std::memcpy(&mant80, base + addr, 8);
    std::memcpy(&sign_exp, base + addr + 8, 2);
    const uint64_t sign = (sign_exp >> 15) & 1u;
    const int32_t exp80 = sign_exp & 0x7FFFu;
    if (exp80 == 0 && mant80 == 0) {
        uint64_t z = sign << 63;
        double d = 0.0;
        std::memcpy(&d, &z, 8);
        return d;
    }
    if (exp80 == 0x7FFF) {
        const uint64_t frac = (mant80 & 0x7FFFFFFFFFFFFFFFULL) >> 11;
        uint64_t bits = (sign << 63) | (0x7FFULL << 52) | frac;
        if ((mant80 & 0x7FFFFFFFFFFFFFFFULL) != 0 && frac == 0) bits |= 1ULL;
        double d = 0.0;
        std::memcpy(&d, &bits, 8);
        return d;
    }
    const double val = std::ldexp(static_cast<double>(mant80), (exp80 - 16383) - 63);
    return sign ? -val : val;
}

inline void mem_wf80(uint8_t* base, uint32_t addr, double d) {
    uint64_t bits = 0;
    std::memcpy(&bits, &d, 8);
    const uint16_t sign = static_cast<uint16_t>((bits >> 63) & 1u);
    const uint32_t exp64 = static_cast<uint32_t>((bits >> 52) & 0x7FFu);
    const uint64_t frac64 = bits & 0x000FFFFFFFFFFFFFULL;
    uint16_t exp80 = 0;
    uint64_t mant80 = 0;
    if (exp64 == 0) {
        if (frac64 != 0) {
            int shift = 0;
            uint64_t f = frac64;
            while ((f & (1ULL << 52)) == 0) { f <<= 1; ++shift; }
            exp80 = static_cast<uint16_t>(16383 - 1022 - shift);
            mant80 = f << 11;
        }
    } else if (exp64 == 0x7FFu) {
        exp80 = 0x7FFFu;
        mant80 = (1ULL << 63) | (frac64 << 11);
    } else {
        exp80 = static_cast<uint16_t>(exp64 - 1023 + 16383);
        mant80 = (1ULL << 63) | (frac64 << 11);
    }
    const uint16_t sign_exp = static_cast<uint16_t>((sign << 15) | (exp80 & 0x7FFFu));
    std::memcpy(base + addr, &mant80, 8);
    std::memcpy(base + addr + 8, &sign_exp, 2);
}

// FPREM / FPREM1 com bits C0/C1/C3 de quociente
inline void x87_fprem(X87State& f, bool ieee_mode) {
    const double a = x87_get(f, 0);
    const double b = x87_get(f, 1);
    double r = ieee_mode ? std::remainder(a, b) : std::fmod(a, b);
    int64_t q = 0;
    if (std::isfinite(a) && std::isfinite(b) && b != 0.0) {
        const double qd = ieee_mode ? std::nearbyint(a / b) : std::trunc(a / b);
        if (std::fabs(qd) < 9e18) q = static_cast<int64_t>(std::fabs(qd));
    }
    x87_st(f, 0) = r;
    f.sw &= static_cast<uint16_t>(~0x4700u); // C2=0 (reducao completa)
    if (q & 1) f.sw |= 0x0200u; // C1 = bit 0
    if (q & 2) f.sw |= 0x4000u; // C3 = bit 1
    if (q & 4) f.sw |= 0x0100u; // C0 = bit 2
    x87_sync_sw_top(f);
}

inline void x87_fxam(X87State& f) {
    const double v = x87_get(f, 0);
    f.sw &= static_cast<uint16_t>(~0x4700u);
    if (std::signbit(v)) f.sw |= 0x0200u; // C1 = sinal
    if (f.tag[f.top] == 3) {
        f.sw |= 0x4100u; // vazio: C3=1, C0=1
    } else if (std::isnan(v)) {
        f.sw |= 0x0100u; // NaN: C0=1
    } else if (std::isinf(v)) {
        f.sw |= 0x0500u; // Inf: C2=1, C0=1
    } else if (v == 0.0) {
        f.sw |= 0x4000u; // Zero: C3=1
    } else if (std::fpclassify(v) == FP_SUBNORMAL) {
        f.sw |= 0x4400u; // Denormal: C3=1, C2=1
    } else {
        f.sw |= 0x0400u; // Normal: C2=1
    }
    x87_sync_sw_top(f);
}

inline void x87_fnstenv(const X87State& f, uint8_t* base, uint32_t addr) {
    uint16_t sw = static_cast<uint16_t>((f.sw & ~0x3800u) | ((static_cast<uint16_t>(f.top) & 7u) << 11));
    mem_w32(base, addr + 0,  f.cw);
    mem_w32(base, addr + 4,  sw);
    mem_w32(base, addr + 8,  f.tw);
    mem_w32(base, addr + 12, 0u);
    mem_w32(base, addr + 16, 0u);
    mem_w32(base, addr + 20, 0u);
    mem_w32(base, addr + 24, 0u);
}

inline void x87_fldenv(X87State& f, const uint8_t* base, uint32_t addr) {
    f.cw  = static_cast<uint16_t>(mem_r32(base, addr + 0) & 0xFFFFu);
    f.sw  = static_cast<uint16_t>(mem_r32(base, addr + 4) & 0xFFFFu);
    f.tw  = static_cast<uint16_t>(mem_r32(base, addr + 8) & 0xFFFFu);
    f.top = static_cast<uint8_t>((f.sw >> 11) & 7u);
}

} // namespace dfd::rt
