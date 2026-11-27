#pragma once

#include "dfd/rt/context.hpp"
#include "dfd/rt/ops.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>

// Em ARM64, ativa sse2neon com precisao estrita (min/max com NaN, div/sqrt precisos)
#if defined(__aarch64__) && defined(DFD_USE_SSE2NEON)
#define SSE2NEON_PRECISE_MINMAX 1
#define SSE2NEON_PRECISE_DIV    1
#define SSE2NEON_PRECISE_SQRT   1
#include <sse2neon.h>
#endif

namespace dfd::rt {

// ============================================================================
// Memoria 128-bit (XMM)
// ============================================================================

inline XmmReg mem_r128(const uint8_t* base, uint32_t addr) {
    XmmReg r{};
    std::memcpy(r.u8, base + addr, 16);
    return r;
}

inline void mem_w128(uint8_t* base, uint32_t addr, const XmmReg& r) {
    std::memcpy(base + addr, r.u8, 16);
}

// ============================================================================
// Semantica EXATA x86 para casos criticos de ponto flutuante (evita bugs de fisica!)
// ============================================================================

// min/max x86: se a ou b for NaN (ou ambos 0 de sinais diferentes), devolve SEMPRE b!
inline float x86_minss(float a, float b) {
    return (a < b) ? a : b;
}

inline float x86_maxss(float a, float b) {
    return (a > b) ? a : b;
}

inline double x86_minsd(double a, double b) {
    return (a < b) ? a : b;
}

inline double x86_maxsd(double a, double b) {
    return (a > b) ? a : b;
}

// rsqrt x86: rsqrt(+0.0f) = +inf, rsqrt(-0.0f) = -inf (NUNCA NaN!), rsqrt(negativo) = -NaN
inline float x86_rsqrt(float a) {
    if (a == 0.0f) {
        return std::signbit(a) ? -std::numeric_limits<float>::infinity()
                               :  std::numeric_limits<float>::infinity();
    }
    if (a < 0.0f) {
        return -std::numeric_limits<float>::quiet_NaN();
    }
    return 1.0f / std::sqrt(a);
}

inline float x86_rcp(float a) {
    return 1.0f / a;
}

// Conversao float/double -> int32 com semantica exata x86 (indefinite 0x80000000 em NaN/overflow)
inline int32_t x86_cvttss2si(float a) {
    if (!std::isfinite(a) || a < -2147483648.0f || a >= 2147483648.0f) {
        return static_cast<int32_t>(0x80000000u);
    }
    return static_cast<int32_t>(a);
}

inline int32_t x86_cvtss2si(float a, uint32_t mxcsr) {
    if (!std::isfinite(a)) return static_cast<int32_t>(0x80000000u);
    const unsigned rc = (mxcsr >> 13) & 3u;
    double r = a;
    if (rc == 0)      r = std::nearbyint(static_cast<double>(a));
    else if (rc == 1) r = std::floor(static_cast<double>(a));
    else if (rc == 2) r = std::ceil(static_cast<double>(a));
    else              r = std::trunc(static_cast<double>(a));
    if (r < -2147483648.0 || r > 2147483647.0) return static_cast<int32_t>(0x80000000u);
    return static_cast<int32_t>(r);
}

inline int32_t x86_cvttsd2si(double a) {
    if (!std::isfinite(a) || a < -2147483648.0 || a >= 2147483648.0) {
        return static_cast<int32_t>(0x80000000u);
    }
    return static_cast<int32_t>(a);
}

inline int32_t x86_cvtsd2si(double a, uint32_t mxcsr) {
    if (!std::isfinite(a)) return static_cast<int32_t>(0x80000000u);
    const unsigned rc = (mxcsr >> 13) & 3u;
    double r = a;
    if (rc == 0)      r = std::nearbyint(a);
    else if (rc == 1) r = std::floor(a);
    else if (rc == 2) r = std::ceil(a);
    else              r = std::trunc(a);
    if (r < -2147483648.0 || r > 2147483647.0) return static_cast<int32_t>(0x80000000u);
    return static_cast<int32_t>(r);
}

// Comparacao escalar COMISS/UCOMISS/COMISD/UCOMISD -> EFLAGS
template <typename F>
inline void sse_comi(F a, F b, uint8_t& cf, uint8_t& pf, uint8_t& af, uint8_t& zf, uint8_t& sf, uint8_t& of) {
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

// Predicado CMPPS / CMPSS / CMPPD / CMPSD (imm8 bits 0..2)
template <typename F>
inline bool sse_cmp_pred(F a, F b, uint8_t pred) {
    const bool unord = std::isnan(a) || std::isnan(b);
    switch (pred & 7u) {
        case 0: return !unord && (a == b);  // EQ
        case 1: return !unord && (a < b);   // LT
        case 2: return !unord && (a <= b);  // LE
        case 3: return unord;               // UNORD
        case 4: return unord || (a != b);   // NEQ
        case 5: return unord || !(a < b);   // NLT
        case 6: return unord || !(a <= b);  // NLE
        case 7: return !unord;              // ORD
        default: return false;
    }
}

inline uint32_t sse_movmskps(const XmmReg& r) {
    uint32_t m = 0;
    for (int i = 0; i < 4; ++i) {
        if (r.u32[i] & 0x80000000u) m |= (1u << i);
    }
    return m;
}

inline uint32_t sse_movmskpd(const XmmReg& r) {
    uint32_t m = 0;
    if (r.u64[0] & 0x8000000000000000ULL) m |= 1u;
    if (r.u64[1] & 0x8000000000000000ULL) m |= 2u;
    return m;
}

inline uint32_t sse_pmovmskb128(const XmmReg& r) {
    uint32_t m = 0;
    for (int i = 0; i < 16; ++i) {
        if (r.u8[i] & 0x80u) m |= (1u << i);
    }
    return m;
}

inline uint32_t sse_pmovmskb64(uint64_t v) {
    uint32_t m = 0;
    for (int i = 0; i < 8; ++i) {
        if ((v >> (i * 8 + 7)) & 1u) m |= (1u << i);
    }
    return m;
}

// Saturacao inteira (MMX/SSE2)
inline int8_t  sat_s8(int32_t v)  { return static_cast<int8_t>(std::clamp(v, -128, 127)); }
inline uint8_t sat_u8(int32_t v)  { return static_cast<uint8_t>(std::clamp(v, 0, 255)); }
inline int16_t sat_s16(int32_t v) { return static_cast<int16_t>(std::clamp(v, -32768, 32767)); }
inline uint16_t sat_u16(int32_t v){ return static_cast<uint16_t>(std::clamp(v, 0, 65535)); }

// Helpers empacotados 4x float32 (com caminho rapido NEON em ARM64 via sse2neon quando disponivel)
inline XmmReg sse_addps(const XmmReg& a, const XmmReg& b) {
    XmmReg r{};
#if defined(__aarch64__) && defined(DFD_USE_SSE2NEON)
    vst1q_f32(r.f32, vaddq_f32(vld1q_f32(a.f32), vld1q_f32(b.f32)));
#else
    for (int i = 0; i < 4; ++i) r.f32[i] = a.f32[i] + b.f32[i];
#endif
    return r;
}

inline XmmReg sse_subps(const XmmReg& a, const XmmReg& b) {
    XmmReg r{};
#if defined(__aarch64__) && defined(DFD_USE_SSE2NEON)
    vst1q_f32(r.f32, vsubq_f32(vld1q_f32(a.f32), vld1q_f32(b.f32)));
#else
    for (int i = 0; i < 4; ++i) r.f32[i] = a.f32[i] - b.f32[i];
#endif
    return r;
}

inline XmmReg sse_mulps(const XmmReg& a, const XmmReg& b) {
    XmmReg r{};
#if defined(__aarch64__) && defined(DFD_USE_SSE2NEON)
    vst1q_f32(r.f32, vmulq_f32(vld1q_f32(a.f32), vld1q_f32(b.f32)));
#else
    for (int i = 0; i < 4; ++i) r.f32[i] = a.f32[i] * b.f32[i];
#endif
    return r;
}

inline XmmReg sse_divps(const XmmReg& a, const XmmReg& b) {
    XmmReg r{};
#if defined(__aarch64__) && defined(DFD_USE_SSE2NEON)
    vst1q_f32(r.f32, vdivq_f32(vld1q_f32(a.f32), vld1q_f32(b.f32)));
#else
    for (int i = 0; i < 4; ++i) r.f32[i] = a.f32[i] / b.f32[i];
#endif
    return r;
}

inline XmmReg sse_sqrtps(const XmmReg& a) {
    XmmReg r{};
#if defined(__aarch64__) && defined(DFD_USE_SSE2NEON)
    vst1q_f32(r.f32, vsqrtq_f32(vld1q_f32(a.f32)));
#else
    for (int i = 0; i < 4; ++i) r.f32[i] = std::sqrt(a.f32[i]);
#endif
    return r;
}

inline XmmReg sse_minps(const XmmReg& a, const XmmReg& b) {
    XmmReg r{};
    for (int i = 0; i < 4; ++i) r.f32[i] = x86_minss(a.f32[i], b.f32[i]);
    return r;
}

inline XmmReg sse_maxps(const XmmReg& a, const XmmReg& b) {
    XmmReg r{};
    for (int i = 0; i < 4; ++i) r.f32[i] = x86_maxss(a.f32[i], b.f32[i]);
    return r;
}

inline XmmReg sse_rsqrtps(const XmmReg& a) {
    XmmReg r{};
    for (int i = 0; i < 4; ++i) r.f32[i] = x86_rsqrt(a.f32[i]);
    return r;
}

inline XmmReg sse_rcpps(const XmmReg& a) {
    XmmReg r{};
    for (int i = 0; i < 4; ++i) r.f32[i] = x86_rcp(a.f32[i]);
    return r;
}

inline XmmReg sse_andps(const XmmReg& a, const XmmReg& b) {
    XmmReg r{};
    r.u64[0] = a.u64[0] & b.u64[0];
    r.u64[1] = a.u64[1] & b.u64[1];
    return r;
}

inline XmmReg sse_andnps(const XmmReg& a, const XmmReg& b) {
    XmmReg r{};
    r.u64[0] = (~a.u64[0]) & b.u64[0];
    r.u64[1] = (~a.u64[1]) & b.u64[1];
    return r;
}

inline XmmReg sse_orps(const XmmReg& a, const XmmReg& b) {
    XmmReg r{};
    r.u64[0] = a.u64[0] | b.u64[0];
    r.u64[1] = a.u64[1] | b.u64[1];
    return r;
}

inline XmmReg sse_xorps(const XmmReg& a, const XmmReg& b) {
    XmmReg r{};
    r.u64[0] = a.u64[0] ^ b.u64[0];
    r.u64[1] = a.u64[1] ^ b.u64[1];
    return r;
}

inline XmmReg sse_shufps(const XmmReg& a, const XmmReg& b, uint8_t imm) {
    XmmReg r{};
    r.u32[0] = a.u32[(imm >> 0) & 3u];
    r.u32[1] = a.u32[(imm >> 2) & 3u];
    r.u32[2] = b.u32[(imm >> 4) & 3u];
    r.u32[3] = b.u32[(imm >> 6) & 3u];
    return r;
}

inline XmmReg sse_shufpd(const XmmReg& a, const XmmReg& b, uint8_t imm) {
    XmmReg r{};
    r.u64[0] = a.u64[(imm >> 0) & 1u];
    r.u64[1] = b.u64[(imm >> 1) & 1u];
    return r;
}

inline XmmReg sse_pshufd(const XmmReg& a, uint8_t imm) {
    XmmReg r{};
    r.u32[0] = a.u32[(imm >> 0) & 3u];
    r.u32[1] = a.u32[(imm >> 2) & 3u];
    r.u32[2] = a.u32[(imm >> 4) & 3u];
    r.u32[3] = a.u32[(imm >> 6) & 3u];
    return r;
}

inline XmmReg sse_pshuflw(const XmmReg& a, uint8_t imm) {
    XmmReg r = a;
    r.u16[0] = a.u16[(imm >> 0) & 3u];
    r.u16[1] = a.u16[(imm >> 2) & 3u];
    r.u16[2] = a.u16[(imm >> 4) & 3u];
    r.u16[3] = a.u16[(imm >> 6) & 3u];
    return r;
}

inline XmmReg sse_pshufhw(const XmmReg& a, uint8_t imm) {
    XmmReg r = a;
    r.u16[4] = a.u16[4 + ((imm >> 0) & 3u)];
    r.u16[5] = a.u16[4 + ((imm >> 2) & 3u)];
    r.u16[6] = a.u16[4 + ((imm >> 4) & 3u)];
    r.u16[7] = a.u16[4 + ((imm >> 6) & 3u)];
    return r;
}

inline uint64_t mmx_pshufw(uint64_t a, uint8_t imm) {
    uint16_t s[4], d[4];
    std::memcpy(s, &a, 8);
    d[0] = s[(imm >> 0) & 3u];
    d[1] = s[(imm >> 2) & 3u];
    d[2] = s[(imm >> 4) & 3u];
    d[3] = s[(imm >> 6) & 3u];
    uint64_t r = 0;
    std::memcpy(&r, d, 8);
    return r;
}

// Emulacao MMX mapeada no campo baixo (64 bits) de X87State::st (ou registradores mm[8] dedicados no contexto)
inline uint64_t mmx_read(const X87State& f, unsigned idx) {
    uint64_t v = 0;
    std::memcpy(&v, &f.st[idx & 7u], 8);
    return v;
}

inline void mmx_write(X87State& f, unsigned idx, uint64_t v) {
    std::memcpy(&f.st[idx & 7u], &v, 8);
}

} // namespace dfd::rt
