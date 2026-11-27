// Benchmark nativo ARM64 do DFDRecomp para execucao real no Mi A3 (Snapdragon 665, ARMv8.0 Cortex-A73/A53)
#include "dfd/rt/android_platform.hpp"
#include "dfd/rt/context.hpp"
#include "dfd/rt/dxt_etc2.hpp"
#include "dfd/rt/env.hpp"
#include "dfd/rt/kernel.hpp"
#include "dfd/rt/ops.hpp"
#include "dfd/rt/runtime.hpp"
#include "dfd/rt/sse_ops.hpp"
#include "dfd/rt/x87_ops.hpp"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <vector>

void dfd_register_generated_module(dfd::rt::Runtime& rt);

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "Uso: %s <pe_recompilado.exe> [iters]\n", argv[0]);
        return 1;
    }
    const int iters = (argc >= 3) ? std::atoi(argv[2]) : 200000;

    // 1. Detecta CPU e fixa nos nucleos big (Cortex-A73 no Mi A3)
    const auto topo = dfd::rt::AndroidPlatform::detect_cpu_topology();
    const bool pinned = dfd::rt::AndroidPlatform::pin_current_thread(true);
    std::printf("=== DFDRecomp Benchmark Real no Mi A3 (ARM64) ===\n");
    std::printf("CPU variante recomendada : %s (LSE atomics=%d)\n",
                topo.recommended_variant.c_str(), topo.has_lse_atomics ? 1 : 0);
    std::printf("Nucleos Big (%zu) / Little (%zu) | Pinned em Big: %s\n",
                topo.big_cores.size(), topo.little_cores.size(), pinned ? "SIM" : "NAO");

    // 2. Carrega PE32 de teste (contendo ALU, x87, SSE/NEON, jump table e icall)
    auto& rt = dfd::rt::Runtime::instance();
    dfd_register_generated_module(rt);

    uint32_t entry_va = 0, image_base = 0;
    std::string erro;
    if (!rt.memory().load_pe32_image(argv[1], entry_va, image_base, erro)) {
        std::fprintf(stderr, "[ERRO] Falha ao carregar PE32: %s\n", erro.c_str());
        return 1;
    }

    auto& kernel = dfd::rt::KernelState::instance();
    kernel.init(rt.memory(), image_base);

    const uint32_t stack_va = rt.memory().alloc_virtual(0, 0x100000u);
    const uint32_t stack_top = stack_va + 0x0FF000u;
    const uint32_t data_va  = rt.memory().alloc_virtual(0, 0x10000u);
    const uint32_t tib_va   = kernel.alloc_tib_for_thread(stack_va, 0x100000u);

    auto entry_fn = rt.lookup_function(entry_va);
    if (!entry_fn) {
        std::fprintf(stderr, "[ERRO] EntryPoint 0x%08X nao encontrado!\n", entry_va);
        return 1;
    }

    // Prepara entradas float/SSE para phase4_suite.exe (ou inteiras para phase3_suite.exe)
    const float a[4] = { 1.5f, -2.25f, 3.0f, 0.5f };
    const float b[4] = { 4.0f, 2.0f, -1.5f, 0.25f };
    std::memcpy(rt.memory().base() + data_va + 0x00u, a, 16);
    std::memcpy(rt.memory().base() + data_va + 0x40u, b, 16);

    // 3. Benchmark de execucao de codigo x86 recompilado (x87 + SSE/NEON + SEH FS:[0])
    const auto t0 = std::chrono::steady_clock::now();
    uint32_t checksum = 0;
    for (int i = 0; i < iters; ++i) {
        dfd::rt::X86Context ctx{};
        ctx.fs_base = tib_va;
        ctx.esp = stack_top - 20u;
        dfd::rt::mem_w32(rt.memory().base(), ctx.esp + 0u,  0xDEADBEEFu);
        dfd::rt::mem_w32(rt.memory().base(), ctx.esp + 4u,  data_va + 0x00u);
        dfd::rt::mem_w32(rt.memory().base(), ctx.esp + 8u,  data_va + 0x40u);
        dfd::rt::mem_w32(rt.memory().base(), ctx.esp + 12u, data_va + 0x100u);
        dfd::rt::mem_w32(rt.memory().base(), ctx.esp + 16u, data_va + 0x200u);
        entry_fn(ctx, rt.memory().base());
        checksum ^= ctx.eax;
    }
    const auto t1 = std::chrono::steady_clock::now();
    const double recomp_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    const double ns_per_call = (recomp_ms * 1e6) / iters;

    // 4. Benchmark de lookup O(1) da tabela plana de x86_icall (10 milhoes de consultas)
    constexpr int kLookupIters = 10000000;
    const auto l0 = std::chrono::steady_clock::now();
    uintptr_t acc_fn = 0;
    for (int i = 0; i < kLookupIters; ++i) {
        auto f = rt.lookup_function(entry_va);
        acc_fn ^= reinterpret_cast<uintptr_t>(f);
    }
    const auto l1 = std::chrono::steady_clock::now();
    const double lookup_ns = (std::chrono::duration<double, std::nano>(l1 - l0).count()) / kLookupIters;

    // 5. Benchmark DXT1 -> RGBA8 e DXT1 -> ETC2 (textura 512x512 em 1 vs 4 threads)
    std::vector<uint8_t> dxt1(512 * 512 / 16 * 8, 0x3C);
    std::vector<uint8_t> rgba(512 * 512 * 4, 0);
    std::vector<uint8_t> etc2(512 * 512 / 16 * 8, 0);

    auto d0 = std::chrono::steady_clock::now();
    dfd::rt::decode_dxt_to_rgba8_mt(dxt1.data(), rgba.data(), 512, 512, dfd::rt::DxtFormat::DXT1, 4);
    auto d1 = std::chrono::steady_clock::now();
    dfd::rt::transcode_dxt1_to_etc2_mt(dxt1.data(), etc2.data(), 512, 512, 4);
    auto d2 = std::chrono::steady_clock::now();

    const double dxt_rgba_ms = std::chrono::duration<double, std::milli>(d1 - d0).count();
    const double dxt_etc2_ms = std::chrono::duration<double, std::milli>(d2 - d1).count();

    // 6. Testa normalizacao de modo Fullscreen vs Janela (540p fixo)
    const auto pp_fs = dfd::rt::AndroidPlatform::normalize_d3d9_present(1280, 720, false, 60);
    const auto pp_win = dfd::rt::AndroidPlatform::normalize_d3d9_present(1280, 720, true, 0);

    std::printf("Execucao recompilada (%d iters): %.2f ms (%.1f ns/call, checksum=0x%08X, traps=%llu)\n",
                iters, recomp_ms, ns_per_call, checksum, static_cast<unsigned long long>(rt.trap_count()));
    std::printf("Tabela plana x86_icall O(1)     : %.2f ns/lookup (acc=%zx)\n", lookup_ns, static_cast<size_t>(acc_fn));
    std::printf("DXT1 512x512 -> RGBA8 (4 thr)   : %.2f ms\n", dxt_rgba_ms);
    std::printf("DXT1 512x512 -> ETC2  (4 thr)   : %.2f ms\n", dxt_etc2_ms);
    std::printf("D3D9 PresentPolicy Fullscreen   : %ux%u dxvk_windowed=%d refresh=%u\n",
                pp_fs.backbuffer_width, pp_fs.backbuffer_height, pp_fs.dxvk_windowed ? 1 : 0, pp_fs.refresh_rate_hz);
    std::printf("D3D9 PresentPolicy Windowed     : %ux%u dxvk_windowed=%d refresh=%u\n",
                pp_win.backbuffer_width, pp_win.backbuffer_height, pp_win.dxvk_windowed ? 1 : 0, pp_win.refresh_rate_hz);

    kernel.shutdown();
    return 0;
}
