#pragma once

#include <cstdint>

namespace dfd::rt {

// Registrador XMM de 128 bits (alinhado para mapeamento direto em NEON/SSE)
struct alignas(16) XmmReg {
    union {
        uint8_t  u8[16];
        uint16_t u16[8];
        uint32_t u32[4];
        uint64_t u64[2];
        float    f32[4];
        double   f64[2];
    };
};

// Estado emulado da pilha x87 (double por padrao; modo 80-bit via softfloat configuravel por funcao no TOML)
struct X87State {
    double   st[8]{};         // Pilha fisica de 8 registradores
    uint8_t  tag[8]{};        // Tags dos registradores (vazio/valido)
    uint16_t cw = 0x037F;     // Control Word padrao x87
    uint16_t sw = 0x0000;     // Status Word (inclui TOP nos bits 11..13 e C0..C3)
    uint16_t tw = 0xFFFF;     // Tag Word
    uint8_t  top = 0;         // Indice do topo da pilha (0..7)
};

struct X86Context;
using GuestFunc = void (*)(X86Context& ctx, uint8_t* base);

// Entrada do cache L1 inline de ICALL por thread (256 slots, inspirado no JC2)
struct IcallCacheEntry {
    uint32_t  va = 0;
    uint32_t  pad = 0;
    GuestFunc fn = nullptr;
};

// Contexto completo da CPU x86 32-bit compartilhado entre codigo recompilado e runtime/fallback Unicorn.
// Todas as funcoes recompiladas recebem:
//   extern "C" void __imp__sub_XXXXXXXX(X86Context& ctx, uint8_t* base);
struct alignas(16) X86Context {
    // Registradores inteiros de proposito geral (GPRs)
    uint32_t eax = 0;
    uint32_t ecx = 0;
    uint32_t edx = 0;
    uint32_t ebx = 0;
    uint32_t esp = 0;
    uint32_t ebp = 0;
    uint32_t esi = 0;
    uint32_t edi = 0;

    // Ponteiro de instrucao atual (usado em traps, logs e handoff para o fallback Unicorn)
    uint32_t eip_atual = 0;

    // Flags separados para facilitar analise de vivacidade e otimizacao pelo Clang/LLVM
    uint8_t cf = 0; // Carry Flag
    uint8_t pf = 0; // Parity Flag
    uint8_t af = 0; // Auxiliary Carry Flag
    uint8_t zf = 0; // Zero Flag
    uint8_t sf = 0; // Sign Flag
    uint8_t of = 0; // Overflow Flag
    uint8_t df = 0; // Direction Flag

    // Segmento FS (aponta para TIB/TEB na memoria virtual do guest, ex.: SEH fs:[0], TLS fs:[0x2C])
    uint32_t fs_base = 0;

    // Unidade de ponto flutuante x87
    X87State x87{};

    // Registradores SSE/SSE2 (8 registradores de 128 bits em x86 32-bit)
    XmmReg xmm[8]{};
    uint32_t mxcsr = 0x1F80; // Valor padrao MXCSR (excecoes mascaradas, round-to-nearest)

    // Cache L1 inline per-thread de alvos indiretos (vtables/ICALL/thunks IAT)
    IcallCacheEntry icall_cache[256]{};
};

} // namespace dfd::rt
