#pragma once

#include "dfd/rt/context.hpp"
#include "dfd/rt/runtime.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace dfd::rt {

// Regiao de memoria guest a expor ao Unicorn Engine
struct GuestMemRegion {
    uint32_t va = 0;
    uint32_t size = 0;
};

// Resultado de uma comparacao diferencial (codigo recompilado vs Unicorn Engine)
struct DiffCheckResult {
    bool passed = false;
    uint32_t func_va = 0;
    std::string summary;
    std::vector<std::string> mismatches;
};

// Opcoes de comparacao diferencial
struct DiffCheckOptions {
    bool check_flags = true;
    bool check_af = false;       // AF e indefinido em varias instrucoes x86 (shifts/mul/logic); opcional
    bool check_xmm = true;
    bool check_x87 = true;
    double x87_abs_tol = 1e-12;  // Tolerancia para comparacao double vs 80-bit do Unicorn
    uint64_t max_insns = 200000;
};

// Motor de fallback e validacao diferencial baseado no Unicorn Engine (x86 32-bit)
class UnicornEngineBridge {
public:
    UnicornEngineBridge() = default;
    ~UnicornEngineBridge() = default;

    // Registra regioes mapeadas para o modo fallback em tempo de execucao
    static void register_mapped_region(uint32_t va, uint32_t size);
    static void clear_mapped_regions();

    // Instala este bridge como fallback oficial do Runtime para x86_icall em alvos nao recompilados
    static void install_as_runtime_fallback();

    // Executa codigo x86 nativo no Unicorn a partir de target_va ate retornar (ret_sentinel)
    // ou entrar em uma funcao ja recompilada (quando stop_on_recompiled == true).
    static bool run_x86_range(X86Context& ctx,
                              uint8_t* base,
                              uint32_t start_va,
                              uint32_t ret_sentinel,
                              const std::vector<GuestMemRegion>& regions,
                              bool stop_on_recompiled,
                              uint64_t max_insns,
                              std::string& erro_msg);

    // Executa a funcao recompilada E a mesma funcao no Unicorn com o mesmo estado inicial e compara tudo!
    static DiffCheckResult diff_function(GuestFunc recompiled_fn,
                                         uint32_t func_va,
                                         const X86Context& initial_ctx,
                                         const uint8_t* source_mem_base,
                                         const std::vector<GuestMemRegion>& regions,
                                         const DiffCheckOptions& opts = {});

    // Loga e lista todos os VAs que cairam no fallback Unicorn (para adicionar ao TOML)
    static std::vector<uint32_t> recorded_fallback_vas();

private:
    static bool fallback_entry(X86Context& ctx, uint8_t* base, uint32_t target_va);
};

} // namespace dfd::rt
