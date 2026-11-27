// Runner diferencial da Fase 4: valida x87 + SSE/SSE2 (NaN, +/-inf, rsqrt(0), overflow) + FS:[0]/FS:[0x2C] vs Unicorn!
#include "dfd/rt/context.hpp"
#include "dfd/rt/ops.hpp"
#include "dfd/rt/runtime.hpp"
#include "dfd/rt/unicorn_fallback.hpp"

#include <cmath>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

void dfd_register_generated_module(dfd::rt::Runtime& rt);

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "Uso: " << argv[0] << " <phase4_suite.exe>\n";
        return 1;
    }

    auto& rt = dfd::rt::Runtime::instance();
    dfd_register_generated_module(rt);

    uint32_t entry_va = 0, image_base = 0;
    std::string erro;
    if (!rt.memory().load_pe32_image(argv[1], entry_va, image_base, erro)) {
        std::cerr << "[ERRO] " << erro << "\n";
        return 1;
    }

    const uint32_t stack_base = rt.memory().alloc_virtual(0, 0x40000u);
    const uint32_t stack_top  = stack_base + 0x3F000u;
    const uint32_t data_base  = rt.memory().alloc_virtual(0, 0x10000u);
    const uint32_t tib_va     = rt.memory().alloc_virtual(0, 0x2000u);

    // Monta TIB basico (FS:[0] = SEH chain, FS:[0x2C] = TLS array)
    dfd::rt::mem_w32(rt.memory().base(), tib_va + 0x00u, 0xFFFFFFFFu);
    dfd::rt::mem_w32(rt.memory().base(), tib_va + 0x18u, tib_va);
    dfd::rt::mem_w32(rt.memory().base(), tib_va + 0x2Cu, tib_va + 0x1000u);

    const uint32_t in_a_va  = data_base + 0x000u; // alinhado 16B
    const uint32_t in_b_va  = data_base + 0x040u;
    const uint32_t out_f_va = data_base + 0x100u;
    const uint32_t out_i_va = data_base + 0x200u;

    const float qnan = std::numeric_limits<float>::quiet_NaN();
    const float pinf = std::numeric_limits<float>::infinity();

    struct Case { const char* name; float a[4]; float b[4]; };
    const Case cases[] = {
        { "normais",       { 1.5f, -2.25f, 3.0f, 0.5f },     { 4.0f, 2.0f, -1.5f, 0.25f } },
        { "div_por_zero",  { 0.0f, 5.0f, -0.0f, 1.0f },      { 2.0f, 0.0f, 0.0f, -3.0f } },
        { "NaN_minmax",    { qnan, 1.0f, -3.5f, pinf },      { 7.5f, qnan, 2.0f, -pinf } },
        { "negativos_trig",{ -0.785398f, 3.14159f, -10.f, 0.f }, { 2.5f, -1.0f, 0.0f, 1.0f } },
    };

    std::vector<dfd::rt::GuestMemRegion> regions;
    for (const auto& cr : rt.memory().committed_regions()) {
        regions.push_back(dfd::rt::GuestMemRegion{cr.va, cr.size});
    }

    auto entry_fn = rt.lookup_function(entry_va);
    if (!entry_fn) {
        std::cerr << "[ERRO] EntryPoint nao registrado!\n";
        return 1;
    }

    int passed = 0;
    for (const auto& c : cases) {
        std::memcpy(rt.memory().base() + in_a_va, c.a, 16);
        std::memcpy(rt.memory().base() + in_b_va, c.b, 16);
        std::memset(rt.memory().base() + out_f_va, 0, 256);
        std::memset(rt.memory().base() + out_i_va, 0, 64);

        dfd::rt::X86Context ctx{};
        ctx.fs_base = tib_va;
        ctx.esp = stack_top - 20u;
        dfd::rt::mem_w32(rt.memory().base(), ctx.esp + 0u,  0xDEADBEEFu);
        dfd::rt::mem_w32(rt.memory().base(), ctx.esp + 4u,  in_a_va);
        dfd::rt::mem_w32(rt.memory().base(), ctx.esp + 8u,  in_b_va);
        dfd::rt::mem_w32(rt.memory().base(), ctx.esp + 12u, out_f_va);
        dfd::rt::mem_w32(rt.memory().base(), ctx.esp + 16u, out_i_va);

        // Valida primeiro a execucao direta (rsqrt(0)==+inf, cvttss2si overflow==0x80000000, fistp overflow==0x80000000)
        dfd::rt::X86Context direct = ctx;
        std::vector<uint8_t> backup_out_f(256), backup_out_i(64);
        entry_fn(direct, rt.memory().base());
        float out_f[32]{};
        int32_t out_i[8]{};
        std::memcpy(out_f, rt.memory().base() + out_f_va, sizeof(out_f));
        std::memcpy(out_i, rt.memory().base() + out_i_va, sizeof(out_i));

        if (!std::isinf(out_f[16]) || std::signbit(out_f[16])) {
            std::fprintf(stderr, "[FALHA] %s: rsqrtss(0.0f) nao deu +inf (deu %g)!\n", c.name, out_f[16]);
            return 1;
        }
        if (static_cast<uint32_t>(out_i[0]) != 0x80000000u || static_cast<uint32_t>(out_i[3]) != 0x80000000u) {
            std::fprintf(stderr, "[FALHA] %s: overflow cvttss2si/fistp nao deu 0x80000000 (0x%08X, 0x%08X)!\n",
                         c.name, static_cast<uint32_t>(out_i[0]), static_cast<uint32_t>(out_i[3]));
            return 1;
        }
        // Restaura buffers zerados para o teste diferencial limpo
        std::memset(rt.memory().base() + out_f_va, 0, 256);
        std::memset(rt.memory().base() + out_i_va, 0, 64);

        dfd::rt::DiffCheckOptions opts{};
        opts.check_flags = true;
        opts.check_xmm   = true;
        opts.check_x87   = true;
        auto res = dfd::rt::UnicornEngineBridge::diff_function(
            entry_fn, entry_va, ctx, rt.memory().base(), regions, opts);
        if (!res.passed) {
            std::fprintf(stderr, "[FALHA] Caso '%s': %s\n", c.name, res.summary.c_str());
            for (const auto& mm : res.mismatches) {
                std::fprintf(stderr, "   -> %s\n", mm.c_str());
            }
            return 1;
        }
        ++passed;
    }

    std::printf("[Fase4-DIFF] %d/%d casos x87 + SSE/SSE2 (NaN, +/-inf, rsqrt(0), fistp/cvttss2si overflow, FS:[0]/TLS) PASSARAM 100%% vs Unicorn!\n",
                passed, static_cast<int>(std::size(cases)));
    return 0;
}
