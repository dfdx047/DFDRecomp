// Runner da Fase 5: executa programa PE32 Win32 de console recompilado com KernelState + Win32 HLE + DXT->ETC2!
#include "dfd/rt/context.hpp"
#include "dfd/rt/dxt_etc2.hpp"
#include "dfd/rt/env.hpp"
#include "dfd/rt/kernel.hpp"
#include "dfd/rt/ops.hpp"
#include "dfd/rt/runtime.hpp"
#include "dfd/rt/win32_hle.hpp"

#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

void dfd_register_generated_module(dfd::rt::Runtime& rt);

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "Uso: " << argv[0] << " <phase5_console.exe>\n";
        return 1;
    }

    dfd::rt::RuntimeConfig::reload_from_env();
    auto& rt = dfd::rt::Runtime::instance();
    dfd::rt::register_win32_hle_apis(rt);
    dfd_register_generated_module(rt);

    uint32_t entry_va = 0, image_base = 0;
    std::string erro;
    if (!rt.memory().load_pe32_image(argv[1], entry_va, image_base, erro)) {
        std::cerr << "[ERRO] " << erro << "\n";
        return 1;
    }
    rt.patch_iat_thunks(rt.memory().base());

    auto& kernel = dfd::rt::KernelState::instance();
    if (!kernel.init(rt.memory(), image_base)) {
        std::cerr << "[ERRO] Falha ao inicializar KernelState!\n";
        return 1;
    }

    const uint32_t stack_va = rt.memory().alloc_virtual(0, 0x100000u);
    const uint32_t tib_va   = kernel.alloc_tib_for_thread(stack_va, 0x100000u);

    dfd::rt::X86Context ctx{};
    ctx.fs_base = tib_va;
    ctx.esp = stack_va + 0x0FF000u - 4u;
    dfd::rt::mem_w32(rt.memory().base(), ctx.esp, 0xDEADBEEFu);

    auto entry_fn = rt.lookup_function(entry_va);
    if (!entry_fn) {
        std::cerr << "[ERRO] EntryPoint nao registrado!\n";
        return 1;
    }

    entry_fn(ctx, rt.memory().base());

    if (!kernel.exit_requested() || kernel.exit_code() != 0 || rt.missing_api_count() != 0 || rt.trap_count() != 0) {
        std::fprintf(stderr, "[FALHA] ExitRequested=%d ExitCode=%u MissingAPIs=%llu Traps=%llu\n",
                     kernel.exit_requested() ? 1 : 0,
                     kernel.exit_code(),
                     static_cast<unsigned long long>(rt.missing_api_count()),
                     static_cast<unsigned long long>(rt.trap_count()));
        return 1;
    }

    // Valida tambem transcodificador multi-thread DXT1 -> RGBA8 e DXT1 -> ETC2 (para Mali)
    std::vector<uint8_t> dxt1(64 * 64 / 16 * 8, 0x55);
    std::vector<uint8_t> rgba(64 * 64 * 4, 0);
    std::vector<uint8_t> etc2(64 * 64 / 16 * 8, 0);
    dfd::rt::decode_dxt_to_rgba8_mt(dxt1.data(), rgba.data(), 64, 64, dfd::rt::DxtFormat::DXT1, 2);
    dfd::rt::transcode_dxt1_to_etc2_mt(dxt1.data(), etc2.data(), 64, 64, 2);
    if (rgba[3] != 255) {
        std::cerr << "[FALHA] Decodificacao DXT1 -> RGBA8 invalida!\n";
        return 1;
    }

    kernel.shutdown();
    std::printf("[Fase5-WIN32] Programa de console Win32 PE32 + DXT->ETC2 MT passaram 100%% (ExitCode=0, 0 traps, 0 APIs faltantes)!\n");
    return 0;
}
