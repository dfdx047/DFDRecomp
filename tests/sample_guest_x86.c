// Programa PE32 x86 32-bit de teste para validacao end-to-end da Fase 2 (compilado com clang -target i686-pc-windows-msvc + lld-link)
#include <stdint.h>

// Funcoes marcadas noinline para exercitar CALL direto, pilha, cdecl/stdcall e icall
__attribute__((noinline))
static int32_t fib(int32_t n) {
    if (n <= 1) return n;
    return fib(n - 1) + fib(n - 2);
}

__attribute__((noinline))
static uint32_t switch_dispatch(uint32_t k, uint32_t x) {
    switch (k) {
        case 0: return x + 10u;
        case 1: return x * 3u;
        case 2: return (x >> 1) ^ 0x55AAu;
        case 3: return x - 7u;
        case 4: return (x << 2) | 1u;
        case 5: return x / 3u;
        default: return x ^ 0xFFFFu;
    }
}

typedef uint32_t (*OpFn)(uint32_t, uint32_t);

__attribute__((noinline))
static uint32_t op_add_mul(uint32_t a, uint32_t b) {
    return (a + b) * 7u;
}

__attribute__((noinline))
static uint32_t op_sub_xor(uint32_t a, uint32_t b) {
    return (a - b) ^ 0x12345678u;
}

static OpFn g_ops[2] = { op_add_mul, op_sub_xor };

__attribute__((noinline))
static uint32_t checksum_buf(const uint8_t* p, uint32_t n) {
    uint32_t h = 2166136261u;
    for (uint32_t i = 0; i < n; ++i) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

// Entry point PE32: calcula um resultado deterministico combinando todas as operacoes inteiras/flags/memoria/calls/icalls/switch
uint32_t __stdcall guest_main(void) {
    volatile uint32_t f10 = (uint32_t)fib(10); // 55
    uint32_t acc = f10;
    for (uint32_t k = 0; k <= 6; ++k) {
        acc += switch_dispatch(k, 100u + k * 5u);
    }
    // Chamadas indiretas via tabela de ponteiros de funcao (exercita x86_icall + reloc)
    acc ^= g_ops[0](acc, 13u);
    acc += g_ops[1](acc, 99u);

    // Manipulacao de memoria local (pilha) e divisao com sinal
    uint8_t buf[16];
    for (uint32_t i = 0; i < 16; ++i) {
        buf[i] = (uint8_t)((acc + i * 17u) & 0xFFu);
    }
    int32_t sdiv = -12345 / 7; // -1763
    acc ^= checksum_buf(buf, 16);
    acc += (uint32_t)sdiv;
    return acc;
}
