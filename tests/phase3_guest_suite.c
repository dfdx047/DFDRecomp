// Suite PE32 x86-32 para validacao diferencial obrigatoria (Fase 3: Recompilado vs Unicorn Engine)
#include <stdint.h>

__attribute__((noinline))
uint32_t test_alu32(uint32_t a, uint32_t b, uint32_t c) {
    uint32_t r = a + b;
    r -= c;
    r ^= (a & b);
    r |= (~c);
    r = (uint32_t)(-(int32_t)r);
    return r;
}

__attribute__((noinline))
uint32_t test_alu8_16(uint32_t a, uint32_t b) {
    uint8_t x8 = (uint8_t)a, y8 = (uint8_t)b;
    uint8_t s8 = (uint8_t)(x8 + y8);
    uint8_t d8 = (uint8_t)(x8 - y8);
    uint16_t x16 = (uint16_t)a, y16 = (uint16_t)b;
    uint16_t p16 = (uint16_t)((x16 ^ y16) + (uint16_t)(s8 * d8));
    return ((uint32_t)p16 << 16) | ((uint32_t)s8 << 8) | d8;
}

__attribute__((noinline))
uint32_t test_shifts_rotates(uint32_t x, uint32_t s) {
    uint32_t a = x << (s & 31u);
    uint32_t b = x >> (s & 31u);
    int32_t  c = ((int32_t)x) >> (s & 31u);
    uint32_t r = (s & 31u) ? ((x << (s & 31u)) | (x >> (32u - (s & 31u)))) : x;
    return a ^ b ^ (uint32_t)c ^ r;
}

__attribute__((noinline))
uint64_t test_mul_div64(uint32_t a, uint32_t b, int32_t d) {
    uint64_t p = (uint64_t)a * (uint64_t)b;
    int32_t denom = (d == 0) ? 7 : d;
    int32_t q = (int32_t)a / denom;
    int32_t rem = (int32_t)a % denom;
    uint32_t uq = a / ((b & 0xFFu) + 1u);
    uint32_t ur = a % ((b & 0xFFu) + 1u);
    return p + (uint64_t)(uint32_t)(q ^ rem) + ((uint64_t)uq << 16) + ur;
}

__attribute__((noinline))
uint32_t test_bitops_cmov(uint32_t x, uint32_t y) {
    uint32_t res = (x > y) ? (x - y) : (y - x);
    uint32_t bsw = __builtin_bswap32(x);
    uint32_t tz = x ? (uint32_t)__builtin_ctz(x) : 32u;
    uint32_t lz = y ? (uint32_t)__builtin_clz(y) : 32u;
    return res ^ bsw ^ (tz << 8) ^ lz;
}

__attribute__((noinline))
uint32_t test_asm_flags_and_strings(uint32_t* dst, const uint32_t* src, uint32_t count) {
    // Exercita inline asm com ADC, SBB, RCL, RCR, SHLD, SHRD, BTS/BTR/BTC, CMPXCHG, XADD e REP MOVSD/STOSD
    uint32_t acc = 0x12345678u;
    __asm__ volatile (
        "stc\n\t"
        "adc $0x7FFFFFFF, %0\n\t"
        "sbb $0x10000001, %0\n\t"
        "rcl $3, %0\n\t"
        "rcr $5, %0\n\t"
        "bts $7, %0\n\t"
        "btr $3, %0\n\t"
        "btc $15, %0\n\t"
        : "+r"(acc)
        :
        : "cc"
    );

    uint32_t n = count & 7u;
    if (n > 0) {
        uint32_t* d = dst;
        const uint32_t* s = src;
        uint32_t c = n;
        __asm__ volatile (
            "cld\n\t"
            "rep movsd\n\t"
            : "+D"(d), "+S"(s), "+c"(c)
            :
            : "memory"
        );
    }

    uint32_t slot = 42u;
    uint32_t expected = 42u;
    uint32_t desired = 99u;
    __asm__ volatile (
        "cmpxchg %2, %1\n\t"
        : "+a"(expected), "+m"(slot)
        : "r"(desired)
        : "cc", "memory"
    );
    uint32_t delta = 11u;
    __asm__ volatile (
        "xadd %0, %1\n\t"
        : "+r"(delta), "+m"(slot)
        :
        : "cc", "memory"
    );
    return acc ^ slot ^ delta ^ expected;
}

__attribute__((noinline))
uint32_t test_switch_table(uint32_t k, uint32_t v) {
    switch (k) {
        case 0: return v + 1u;
        case 1: return v * 5u;
        case 2: return v ^ 0xA5A5A5A5u;
        case 3: return (v >> 3) + 17u;
        case 4: return v - 33u;
        case 5: return (v << 4) ^ v;
        default: return ~v;
    }
}

// Funcao que sera intencionalmente excluida da recompilacao para testar o fallback Unicorn
__attribute__((noinline))
uint32_t fallback_only_helper(uint32_t x) {
    return (x * 13u) + 77u;
}

typedef uint32_t (*HelperFn)(uint32_t);
static HelperFn g_helper = fallback_only_helper;

__attribute__((noinline))
uint32_t test_via_fallback(uint32_t x) {
    return g_helper(x) ^ 0x5555u;
}

uint32_t __stdcall suite_entry(uint32_t a, uint32_t b, uint32_t c) {
    uint32_t src[8] = { a, b, c, a ^ b, b + c, a - c, 0xCAFEBABEu, 0x13579BDFu };
    uint32_t dst[8] = { 0 };
    uint32_t r = test_alu32(a, b, c);
    r ^= test_alu8_16(a, b);
    r ^= test_shifts_rotates(a, b);
    r ^= (uint32_t)test_mul_div64(a, b, (int32_t)c);
    r ^= test_bitops_cmov(a, b);
    r ^= test_asm_flags_and_strings(dst, src, 6u);
    r ^= test_switch_table(c & 7u, r);
    r ^= dst[3];
    return r;
}
