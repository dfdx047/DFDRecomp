// Trampolins AArch64 para ABI de 6 registradores fixos do DFDRecomp (-ffixed-x23..x28).
// Mantem x19..x22 livres para o alocador do Clang, preserva x18 (Android ShadowCallStack)
// e inclui diretivas .cfi_* completas para propagacao limpa de excecoes C++.
// Offsets em dfd::rt::X86Context:
//   eax=+0, ecx=+4, edx=+8, ebx=+12, esp=+16, ebp=+20, esi=+24, edi=+28

#if defined(__aarch64__)
.text
.balign 16

// void dfd_guest_enter_pinned(GuestFunc fn [x0], X86Context* ctx [x1], uint8_t* base [x2])
.global dfd_guest_enter_pinned
.hidden dfd_guest_enter_pinned
.type dfd_guest_enter_pinned, %function
dfd_guest_enter_pinned:
    .cfi_startproc
    stp     x29, x30, [sp, #-64]!
    .cfi_def_cfa_offset 64
    .cfi_offset x29, -64
    .cfi_offset x30, -56
    mov     x29, sp
    stp     x23, x24, [sp, #16]
    .cfi_offset x23, -48
    .cfi_offset x24, -40
    stp     x25, x26, [sp, #32]
    .cfi_offset x25, -32
    .cfi_offset x26, -24
    stp     x27, x28, [sp, #48]
    .cfi_offset x27, -16
    .cfi_offset x28, -8

    mov     x16, x0
    mov     x27, x1
    mov     x28, x2

    // Carrega os 4 GPRs x86 quentes (eax, ecx, edx, esp) -> w25/w24/w23/w26
    ldp     w25, w24, [x27, #0]     // eax, ecx
    ldr     w23, [x27, #8]          // edx
    ldr     w26, [x27, #16]         // esp

    mov     x0, x27
    mov     x1, x28
    blr     x16

    // Sincroniza de volta para X86Context
    stp     w25, w24, [x27, #0]
    str     w23, [x27, #8]
    str     w26, [x27, #16]

    ldp     x27, x28, [sp, #48]
    ldp     x25, x26, [sp, #32]
    ldp     x23, x24, [sp, #16]
    ldp     x29, x30, [sp], #64
    .cfi_def_cfa_offset 0
    .cfi_restore x29
    .cfi_restore x30
    .cfi_restore x23
    .cfi_restore x24
    .cfi_restore x25
    .cfi_restore x26
    .cfi_restore x27
    .cfi_restore x28
    ret
    .cfi_endproc
.size dfd_guest_enter_pinned, .-dfd_guest_enter_pinned

.balign 16

// void dfd_guest_call_host(GuestFunc host_fn [x0], X86Context* ctx [x1], uint8_t* base [x2])
// Chamado de codigo recompilado para invocar imports/bridge C++ (AAPCS64 preserva x23..x28).
.global dfd_guest_call_host
.hidden dfd_guest_call_host
.type dfd_guest_call_host, %function
dfd_guest_call_host:
    .cfi_startproc
    stp     x29, x30, [sp, #-16]!
    .cfi_def_cfa_offset 16
    .cfi_offset x29, -16
    .cfi_offset x30, -8
    mov     x29, sp

    stp     w25, w24, [x27, #0]
    str     w23, [x27, #8]
    str     w26, [x27, #16]

    mov     x16, x0
    mov     x0, x1
    mov     x1, x2
    blr     x16

    ldp     w25, w24, [x27, #0]
    ldr     w23, [x27, #8]
    ldr     w26, [x27, #16]

    ldp     x29, x30, [sp], #16
    .cfi_def_cfa_offset 0
    .cfi_restore x29
    .cfi_restore x30
    ret
    .cfi_endproc
.size dfd_guest_call_host, .-dfd_guest_call_host
#endif
