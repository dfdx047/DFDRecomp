// Harness host x64 que carrega sample_guest.exe na memoria virtual guest (4 GB),
// registra as funcoes recompiladas na tabela O(1) e executa o entry point recompilado!
#include "dfd/rt/context.hpp"
#include "dfd/rt/ops.hpp"
#include "dfd/rt/runtime.hpp"

#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>

void dfd_register_generated_module(dfd::rt::Runtime& rt);

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "Uso: " << argv[0] << " <sample_guest.exe> [valor_esperado_hex]\n";
        return 1;
    }

    auto& rt = dfd::rt::Runtime::instance();
    dfd_register_generated_module(rt);

    uint32_t entry_va = 0, image_base = 0;
    std::string erro;
    if (!rt.memory().load_pe32_image(argv[1], entry_va, image_base, erro)) {
        std::cerr << "[ERRO] Falha ao carregar PE32: " << erro << "\n";
        return 1;
    }

    // Aloca pilha de 1 MB para o guest e empilha sentinela de retorno
    const uint32_t stack_base = rt.memory().alloc_virtual(0, 0x100000u);
    const uint32_t stack_top  = stack_base + 0x0FF000u;

    dfd::rt::X86Context ctx{};
    ctx.esp = stack_top - 4u;
    dfd::rt::mem_w32(rt.memory().base(), ctx.esp, 0xDEADBEEFu); // endereco de retorno sentinela

    auto fn = rt.lookup_function(entry_va);
    if (!fn) {
        std::cerr << "[ERRO] EntryPoint 0x" << std::hex << entry_va << " nao encontrado na tabela de dispatch!\n";
        return 1;
    }

    std::printf("[Fase2-E2E] Executando entry_point recompilado 0x%08X no host x64...\n", entry_va);
    fn(ctx, rt.memory().base());

    std::printf("[Fase2-E2E] Retorno: EAX=0x%08X, ESP=0x%08X (esperado 0x%08X), EIP_ret=0x%08X, traps=%llu\n",
                ctx.eax, ctx.esp, stack_top, ctx.eip_atual,
                static_cast<unsigned long long>(rt.trap_count()));

    if (ctx.eip_atual != 0xDEADBEEFu || ctx.esp != stack_top || rt.trap_count() != 0) {
        std::cerr << "[FALHA] Estado de retorno inconsistente ou traps disparados!\n";
        return 1;
    }

    if (argc >= 3) {
        const uint32_t expected = static_cast<uint32_t>(std::stoul(argv[2], nullptr, 0));
        if (ctx.eax != expected) {
            std::fprintf(stderr, "[FALHA] EAX divergente! Obtido=0x%08X, Esperado=0x%08X\n", ctx.eax, expected);
            return 1;
        }
        std::printf("[OK] EAX=0x%08X bateu bit-a-bit com a referencia nativa!\n", ctx.eax);
    }

    return 0;
}
