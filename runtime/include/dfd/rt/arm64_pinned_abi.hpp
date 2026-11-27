#pragma once

#include "dfd/rt/context.hpp"
#include <cstddef>
#include <cstdint>

// ============================================================================
// ABI de 6 Registradores Fixos ARM64 para codigo recompilado pelo DFDRecomp
//   Compilar os shards gerados com:
//     -DDFD_PINNED_ABI -ffixed-x23 -ffixed-x24 -ffixed-x25
//     -ffixed-x26 -ffixed-x27 -ffixed-x28
//   Por que 6 registradores em vez de 9 (-ffixed-x20..x28)?
//     - Validado empiricamente no Clang 19 AArch64 com 130.891 funcoes x86:
//       reservar x20..x28 deixa apenas 1 registrador callee-saved (x19), causando
//       explosao quadratica no RAGreedy (3m50s/shard) e +12% de spills na pilha.
//     - Reservar x23..x28 mantem x19..x22 (4 registradores callee-saved) livres
//       para o alocador do Clang e NUNCA toca x18 (Android ShadowCallStack).
//     - Os 4 registradores volateis/quentes x86 (eax/ecx/edx/esp) viajam em w23..w26
//       com unico asm volatile (impede LLVM Sink/GVN de mover leituras apos bl!).
//     - Os 4 registradores callee-saved x86 (ebx/ebp/esi/edi) ficam em [x27, #12..28]
//       com elisao compile-time via __builtin_constant_p (0 branches em runtime).
//   Mapa fixo:
//     x28 = base (uint8_t* memoria virtual 4 GB do guest, somente leitura)
//     x27 = &ctx (X86Context* da thread atual, somente leitura)
//     w25 = eax  ([x27, #0])
//     w24 = ecx  ([x27, #4])
//     w23 = edx  ([x27, #8])
//     w26 = esp  ([x27, #16])
//     ebx/ebp/esi/edi = ctx.{ebx,ebp,esi,edi} ([x27, #12/#20/#24/#28])
// ============================================================================

static_assert(offsetof(dfd::rt::X86Context, eax) == 0,  "arm64_trampoline.S espera eax em +0");
static_assert(offsetof(dfd::rt::X86Context, ecx) == 4,  "arm64_trampoline.S espera ecx em +4");
static_assert(offsetof(dfd::rt::X86Context, edx) == 8,  "arm64_trampoline.S espera edx em +8");
static_assert(offsetof(dfd::rt::X86Context, ebx) == 12, "arm64_trampoline.S espera ebx em +12");
static_assert(offsetof(dfd::rt::X86Context, esp) == 16, "arm64_trampoline.S espera esp em +16");
static_assert(offsetof(dfd::rt::X86Context, ebp) == 20, "arm64_trampoline.S espera ebp em +20");
static_assert(offsetof(dfd::rt::X86Context, esi) == 24, "arm64_trampoline.S espera esi em +24");
static_assert(offsetof(dfd::rt::X86Context, edi) == 28, "arm64_trampoline.S espera edi em +28");

extern "C" {
void dfd_guest_enter_pinned(dfd::rt::GuestFunc fn, dfd::rt::X86Context* ctx, uint8_t* base);
void dfd_guest_call_host(dfd::rt::GuestFunc host_fn, dfd::rt::X86Context* ctx, uint8_t* base);
}

#if defined(__aarch64__) && defined(DFD_PINNED_ABI)
namespace dfd::rt {

__attribute__((always_inline)) inline uint32_t pin_rd_eax() { uint32_t v; __asm__ volatile("mov %w0, w25" : "=r"(v)); return v; }
__attribute__((always_inline)) inline uint32_t pin_rd_ecx() { uint32_t v; __asm__ volatile("mov %w0, w24" : "=r"(v)); return v; }
__attribute__((always_inline)) inline uint32_t pin_rd_edx() { uint32_t v; __asm__ volatile("mov %w0, w23" : "=r"(v)); return v; }
__attribute__((always_inline)) inline uint32_t pin_rd_esp() { uint32_t v; __asm__ volatile("mov %w0, w26" : "=r"(v)); return v; }

__attribute__((always_inline)) inline void pin_wr_eax(uint32_t v) { __asm__ volatile("mov w25, %w0" :: "r"(v)); }
__attribute__((always_inline)) inline void pin_wr_ecx(uint32_t v) { __asm__ volatile("mov w24, %w0" :: "r"(v)); }
__attribute__((always_inline)) inline void pin_wr_edx(uint32_t v) { __asm__ volatile("mov w23, %w0" :: "r"(v)); }
__attribute__((always_inline)) inline void pin_wr_esp(uint32_t v) { __asm__ volatile("mov w26, %w0" :: "r"(v)); }

// Invariantes por toda a vida da thread dentro de dfd_guest_enter_pinned (sem volatile -> 1 mov por funcao).
__attribute__((always_inline)) inline uint8_t* pin_mem_base() {
    uint8_t* b; __asm__("mov %0, x28" : "=r"(b)); return b;
}
__attribute__((always_inline)) inline X86Context* pin_ctx_ptr() {
    X86Context* c; __asm__("mov %0, x27" : "=r"(c)); return c;
}

} // namespace dfd::rt

// Leitura atomica via unico asm volatile: impede que LLVM Sink/GVN/LICM mova leituras de w23..w26
// para depois de chamadas (bl) ou de escritas em w23..w26 (inclusive apos inlining intra-shard ou ThinLTO).
#define DFD_PIN_LOCALS() \
    uint32_t eax, ecx, edx, esp; \
    __asm__ volatile( \
        "mov %w0, w25\n\tmov %w1, w24\n\tmov %w2, w23\n\tmov %w3, w26" \
        : "=r"(eax), "=r"(ecx), "=r"(edx), "=r"(esp)); \
    uint32_t _i_ebx = ctx.ebx, ebx = _i_ebx; \
    uint32_t _i_ebp = ctx.ebp, ebp = _i_ebp; \
    uint32_t _i_esi = ctx.esi, esi = _i_esi; \
    uint32_t _i_edi = ctx.edi, edi = _i_edi;

#define DFD_PIN_FLUSH_GPRS() do { \
    __asm__ volatile( \
        "mov w25, %w0\n\tmov w24, %w1\n\tmov w23, %w2\n\tmov w26, %w3" \
        :: "r"(eax), "r"(ecx), "r"(edx), "r"(esp)); \
    if (!(__builtin_constant_p(ebx == _i_ebx) && (ebx == _i_ebx))) ctx.ebx = ebx; \
    if (!(__builtin_constant_p(ebp == _i_ebp) && (ebp == _i_ebp))) ctx.ebp = ebp; \
    if (!(__builtin_constant_p(esi == _i_esi) && (esi == _i_esi))) ctx.esi = esi; \
    if (!(__builtin_constant_p(edi == _i_edi) && (edi == _i_edi))) ctx.edi = edi; \
} while (0)

#define DFD_PIN_RELOAD_GPRS() do { \
    __asm__ volatile( \
        "mov %w0, w25\n\tmov %w1, w24\n\tmov %w2, w23\n\tmov %w3, w26" \
        : "=r"(eax), "=r"(ecx), "=r"(edx), "=r"(esp)); \
    _i_ebx = ctx.ebx; ebx = _i_ebx; \
    _i_ebp = ctx.ebp; ebp = _i_ebp; \
    _i_esi = ctx.esi; esi = _i_esi; \
    _i_edi = ctx.edi; edi = _i_edi; \
} while (0)
#endif
