// Runner diferencial da Fase 3: executa TODAS as funcoes recompiladas vs Unicorn Engine
// com multiplos vetores de entrada e valida GPRs, flags e cada byte da memoria + fallback Unicorn!
#include "dfd/rt/context.hpp"
#include "dfd/rt/ops.hpp"
#include "dfd/rt/runtime.hpp"
#include "dfd/rt/unicorn_fallback.hpp"

#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

void dfd_register_generated_module(dfd::rt::Runtime& rt);

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "Uso: " << argv[0] << " <phase3_suite.exe> [va_func_fallback_caller]\n";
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

    const uint32_t stack_base = rt.memory().alloc_virtual(0, 0x40000u);
    const uint32_t stack_top  = stack_base + 0x3F000u;

    // Usa exatamente as regioes commitadas pelo GuestMemory (imagem PE + pilha)
    std::vector<dfd::rt::GuestMemRegion> regions;
    for (const auto& cr : rt.memory().committed_regions()) {
        regions.push_back(dfd::rt::GuestMemRegion{cr.va, cr.size});
    }

    auto entry_fn = rt.lookup_function(entry_va);
    if (!entry_fn) {
        std::cerr << "[ERRO] EntryPoint nao registrado!\n";
        return 1;
    }

    struct Vec3 { uint32_t a, b, c; };
    const Vec3 vectors[] = {
        { 0x00000000u, 0x00000000u, 0x00000000u },
        { 0x00000001u, 0x00000002u, 0x00000003u },
        { 0x7FFFFFFFu, 0x80000000u, 0xFFFFFFFFu },
        { 0xDEADBEEFu, 0xCAFEBABEu, 0x00000005u },
        { 0x12345678u, 0x0000001Fu, 0xFFFFFFFDu },
        { 0x80000001u, 0x00000020u, 0x00000004u },
        { 0x00FF00FFu, 0xFF00FF00u, 0x00000002u },
        { 0x55555555u, 0xAAAAAAAAu, 0x00000007u },
    };

    int passed = 0;
    int total = 0;

    for (const auto& v : vectors) {
        ++total;
        // Prepara pilha stdcall: [esp]=ret_sentinel, [esp+4]=a, [esp+8]=b, [esp+12]=c
        dfd::rt::X86Context ctx{};
        ctx.esp = stack_top - 16u;
        dfd::rt::mem_w32(rt.memory().base(), ctx.esp + 0u,  0xDEADBEEFu);
        dfd::rt::mem_w32(rt.memory().base(), ctx.esp + 4u,  v.a);
        dfd::rt::mem_w32(rt.memory().base(), ctx.esp + 8u,  v.b);
        dfd::rt::mem_w32(rt.memory().base(), ctx.esp + 12u, v.c);

        dfd::rt::DiffCheckOptions opts{};
        opts.check_flags = true;
        opts.check_af    = false;
        opts.check_xmm   = true;
        opts.check_x87   = true;

        auto res = dfd::rt::UnicornEngineBridge::diff_function(
            entry_fn, entry_va, ctx, rt.memory().base(), regions, opts);

        if (!res.passed) {
            std::fprintf(stderr, "[FALHA] Vetor #%d (a=0x%08X, b=0x%08X, c=0x%08X): %s\n",
                         total, v.a, v.b, v.c, res.summary.c_str());
            for (const auto& mm : res.mismatches) {
                std::fprintf(stderr, "   -> %s\n", mm.c_str());
            }
            return 1;
        }
        ++passed;
    }

    std::printf("[Fase3-DIFF] %d/%d vetores diferenciais completos (GPRs + Flags + XMM + x87 + Mem) PASSARAM 100%%!\n",
                passed, total);

    // Teste do Fallback Unicorn em tempo de execucao (chamada indireta para funcao nao recompilada)
    if (argc >= 3) {
        const uint32_t fb_caller_va = static_cast<uint32_t>(std::stoul(argv[2], nullptr, 0));
        auto fb_caller = rt.lookup_function(fb_caller_va);
        if (!fb_caller) {
            std::cerr << "[ERRO] Funcao test_via_fallback nao encontrada em " << argv[2] << "\n";
            return 1;
        }
        dfd::rt::UnicornEngineBridge::clear_mapped_regions();
        for (const auto& r : regions) {
            dfd::rt::UnicornEngineBridge::register_mapped_region(r.va, r.size);
        }
        dfd::rt::UnicornEngineBridge::install_as_runtime_fallback();
        rt.reset_stats();

        dfd::rt::X86Context ctx{};
        ctx.esp = stack_top - 8u;
        dfd::rt::mem_w32(rt.memory().base(), ctx.esp + 0u, 0xDEADBEEFu);
        dfd::rt::mem_w32(rt.memory().base(), ctx.esp + 4u, 100u); // esperado: ((100*13)+77) ^ 0x5555 = 1377 ^ 0x5555
        fb_caller(ctx, rt.memory().base());

        const uint32_t expected = (100u * 13u + 77u) ^ 0x5555u;
        if (ctx.eax != expected || rt.fallback_count() == 0) {
            std::fprintf(stderr, "[FALHA] Fallback Unicorn falhou! EAX=0x%08X (esperado 0x%08X), fallbacks=%llu\n",
                         ctx.eax, expected, static_cast<unsigned long long>(rt.fallback_count()));
            return 1;
        }
        std::printf("[Fase3-FALLBACK] Fallback Unicorn executou perfeitamente! EAX=0x%08X == 0x%08X, fallbacks=%llu, VAs logados=%zu\n",
                    ctx.eax, expected,
                    static_cast<unsigned long long>(rt.fallback_count()),
                    dfd::rt::UnicornEngineBridge::recorded_fallback_vas().size());
    }

    return 0;
}
