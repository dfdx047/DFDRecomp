#pragma once

// setjmp/longjmp do CRT do guest (MSVC _setjmp3 e longjmp, x86).
//
// O longjmp do guest termina com "jmp [buf+0x14]", um endereco no meio de uma funcao: o codigo recompilado nao tem como
// ir para la. Com [codegen].setjmp_address e longjmp_address no TOML do jogo, o gerador guarda tambem o ponto do host em
// cada chamada de _setjmp3, e a funcao longjmp volta por ele, desfazendo a pilha do host junto com a do guest.
//
// As funcoes recompiladas nao tem destrutores, entao o salto e seguro entre elas. Uma funcao HLE do host que chame o
// guest e seja atravessada pelo salto nao roda os destrutores dela.
#include "dfd/rt/context.hpp"
#include <csetjmp>

namespace dfd::rt {

// Onde guardar o ponto do host para o jmp_buf em [esp+4]. Chamar na funcao que faz o setjmp, antes dele.
jmp_buf& guest_setjmp_slot(X86Context& ctx, uint8_t* base, const void* host_frame);

// Se o jmp_buf em [esp+4] tem um ponto do host ainda vivo, restaura o contexto do guest e nao volta.
void guest_longjmp(X86Context& ctx, uint8_t* base);

} // namespace dfd::rt

// Chama o _setjmp3 do guest (que preenche o jmp_buf); na volta do longjmp o contexto ja esta pronto, com EAX = valor.
#define DFD_GUEST_SETJMP(ctx, base, setjmp3) do { \
    if (_setjmp(dfd::rt::guest_setjmp_slot(ctx, base, __builtin_frame_address(0))) == 0) { setjmp3(ctx, base); } \
} while (0)
