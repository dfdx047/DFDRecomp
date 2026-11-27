#pragma once

#include "dfd/rt/context.hpp"
#include <cstddef>
#include <cstdint>

// ============================================================================
// ABI de Registradores Fixos ARM64 para codigo recompilado pelo DFDRecomp
//   Compilar os shards gerados com:
//     -DDFD_PINNED_ABI -ffixed-x20 -ffixed-x21 -ffixed-x22 -ffixed-x23
//     -ffixed-x24 -ffixed-x25 -ffixed-x26 -ffixed-x27 -ffixed-x28
//   Nota critica Android (Box64EC / Clang 19):
//     - x18 NUNCA e usado (reservado pelo ShadowCallStack no Android AArch64).
//     - x19 permanece livre para o alocador de registradores do Clang 19 (-ffixed-x19 nao e suportado).
//   Mapa fixo:
//     x28 = base (uint8_t* memoria virtual 4 GB do guest, somente leitura)
//     x27 = &ctx (X86Context* da thread atual, somente leitura)
//     w25 = eax  ([x27, #0])
//     w24 = ecx  ([x27, #4])
//     w23 = edx  ([x27, #8])
//     w22 = ebx  ([x27, #12])
//     w26 = esp  ([x27, #16])
//     w21 = ebp  ([x27, #20])
//     w20 = esi  ([x27, #24])
//     edi = ctx.edi ([x27, #28])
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

__attribute__((always_inline)) inline uint32_t pin_rd_eax(uintptr_t ep) { uint32_t v; __asm__("mov %w0, w25" : "=r"(v) : "r"(ep)); return v; }
__attribute__((always_inline)) inline uint32_t pin_rd_ecx(uintptr_t ep) { uint32_t v; __asm__("mov %w0, w24" : "=r"(v) : "r"(ep)); return v; }
__attribute__((always_inline)) inline uint32_t pin_rd_edx(uintptr_t ep) { uint32_t v; __asm__("mov %w0, w23" : "=r"(v) : "r"(ep)); return v; }
__attribute__((always_inline)) inline uint32_t pin_rd_ebx(uintptr_t ep) { uint32_t v; __asm__("mov %w0, w22" : "=r"(v) : "r"(ep)); return v; }
__attribute__((always_inline)) inline uint32_t pin_rd_esp(uintptr_t ep) { uint32_t v; __asm__("mov %w0, w26" : "=r"(v) : "r"(ep)); return v; }
__attribute__((always_inline)) inline uint32_t pin_rd_ebp(uintptr_t ep) { uint32_t v; __asm__("mov %w0, w21" : "=r"(v) : "r"(ep)); return v; }
__attribute__((always_inline)) inline uint32_t pin_rd_esi(uintptr_t ep) { uint32_t v; __asm__("mov %w0, w20" : "=r"(v) : "r"(ep)); return v; }

__attribute__((always_inline)) inline void pin_wr_eax(uint32_t v) { __asm__ volatile("mov w25, %w0" :: "r"(v)); }
__attribute__((always_inline)) inline void pin_wr_ecx(uint32_t v) { __asm__ volatile("mov w24, %w0" :: "r"(v)); }
__attribute__((always_inline)) inline void pin_wr_edx(uint32_t v) { __asm__ volatile("mov w23, %w0" :: "r"(v)); }
__attribute__((always_inline)) inline void pin_wr_ebx(uint32_t v) { __asm__ volatile("mov w22, %w0" :: "r"(v)); }
__attribute__((always_inline)) inline void pin_wr_esp(uint32_t v) { __asm__ volatile("mov w26, %w0" :: "r"(v)); }
__attribute__((always_inline)) inline void pin_wr_ebp(uint32_t v) { __asm__ volatile("mov w21, %w0" :: "r"(v)); }
__attribute__((always_inline)) inline void pin_wr_esi(uint32_t v) { __asm__ volatile("mov w20, %w0" :: "r"(v)); }

} // namespace dfd::rt

#define DFD_PIN_LOCALS() \
    uintptr_t _dfd_ep = reinterpret_cast<uintptr_t>(&ctx); \
    uint32_t _i_eax = dfd::rt::pin_rd_eax(_dfd_ep), eax = _i_eax; \
    uint32_t _i_ecx = dfd::rt::pin_rd_ecx(_dfd_ep), ecx = _i_ecx; \
    uint32_t _i_edx = dfd::rt::pin_rd_edx(_dfd_ep), edx = _i_edx; \
    uint32_t _i_ebx = dfd::rt::pin_rd_ebx(_dfd_ep), ebx = _i_ebx; \
    uint32_t _i_esp = dfd::rt::pin_rd_esp(_dfd_ep), esp = _i_esp; \
    uint32_t _i_ebp = dfd::rt::pin_rd_ebp(_dfd_ep), ebp = _i_ebp; \
    uint32_t _i_esi = dfd::rt::pin_rd_esi(_dfd_ep), esi = _i_esi; \
    uint32_t _i_edi = ctx.edi,                      edi = _i_edi;

#define DFD_PIN_FLUSH_GPRS() do { \
    const int _d_eax = !__builtin_constant_p(eax == _i_eax) || (eax != _i_eax); \
    const int _d_ecx = !__builtin_constant_p(ecx == _i_ecx) || (ecx != _i_ecx); \
    const int _d_edx = !__builtin_constant_p(edx == _i_edx) || (edx != _i_edx); \
    const int _d_ebx = !__builtin_constant_p(ebx == _i_ebx) || (ebx != _i_ebx); \
    const int _d_esp = !__builtin_constant_p(esp == _i_esp) || (esp != _i_esp); \
    const int _d_ebp = !__builtin_constant_p(ebp == _i_ebp) || (ebp != _i_ebp); \
    const int _d_esi = !__builtin_constant_p(esi == _i_esi) || (esi != _i_esi); \
    const int _d_edi = !__builtin_constant_p(edi == _i_edi) || (edi != _i_edi); \
    uint32_t _o_eax = _d_eax ? eax : 0u; \
    uint32_t _o_ecx = _d_ecx ? ecx : 0u; \
    uint32_t _o_edx = _d_edx ? edx : 0u; \
    uint32_t _o_ebx = _d_ebx ? ebx : 0u; \
    uint32_t _o_esp = _d_esp ? esp : 0u; \
    uint32_t _o_ebp = _d_ebp ? ebp : 0u; \
    uint32_t _o_esi = _d_esi ? esi : 0u; \
    if (_d_eax) __asm__ volatile("" : "+r"(_o_eax)); \
    if (_d_ecx) __asm__ volatile("" : "+r"(_o_ecx)); \
    if (_d_edx) __asm__ volatile("" : "+r"(_o_edx)); \
    if (_d_ebx) __asm__ volatile("" : "+r"(_o_ebx)); \
    if (_d_esp) __asm__ volatile("" : "+r"(_o_esp)); \
    if (_d_ebp) __asm__ volatile("" : "+r"(_o_ebp)); \
    if (_d_esi) __asm__ volatile("" : "+r"(_o_esi)); \
    if (_d_eax) dfd::rt::pin_wr_eax(_o_eax); \
    if (_d_ecx) dfd::rt::pin_wr_ecx(_o_ecx); \
    if (_d_edx) dfd::rt::pin_wr_edx(_o_edx); \
    if (_d_ebx) dfd::rt::pin_wr_ebx(_o_ebx); \
    if (_d_esp) dfd::rt::pin_wr_esp(_o_esp); \
    if (_d_ebp) dfd::rt::pin_wr_ebp(_o_ebp); \
    if (_d_esi) dfd::rt::pin_wr_esi(_o_esi); \
    if (_d_edi) ctx.edi = edi; \
} while (0)

#define DFD_PIN_RELOAD_GPRS() do { \
    uintptr_t _nep; __asm__ volatile("" : "=r"(_nep)); _dfd_ep = _nep; \
    _i_eax = dfd::rt::pin_rd_eax(_dfd_ep); eax = _i_eax; \
    _i_ecx = dfd::rt::pin_rd_ecx(_dfd_ep); ecx = _i_ecx; \
    _i_edx = dfd::rt::pin_rd_edx(_dfd_ep); edx = _i_edx; \
    _i_ebx = dfd::rt::pin_rd_ebx(_dfd_ep); ebx = _i_ebx; \
    _i_esp = dfd::rt::pin_rd_esp(_dfd_ep); esp = _i_esp; \
    _i_ebp = dfd::rt::pin_rd_ebp(_dfd_ep); ebp = _i_ebp; \
    _i_esi = dfd::rt::pin_rd_esi(_dfd_ep); esi = _i_esi; \
    _i_edi = ctx.edi;                      edi = _i_edi; \
} while (0)
#endif
