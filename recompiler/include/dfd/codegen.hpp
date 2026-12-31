#pragma once

#include "dfd/analyzer.hpp"
#include "dfd/config.hpp"
#include "dfd/pe_image.hpp"

#include <cstdint>
#include <filesystem>
#include <map>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace dfd {

// Estatisticas do processo de geracao de codigo C++
struct CodegenStats {
    double elapsed_seconds = 0.0;
    uint32_t functions_emitted = 0;
    uint32_t files_written = 0;
    uint64_t instructions_emitted = 0;
    uint64_t traps_emitted = 0;
    std::map<std::string, uint64_t> trap_mnemonics;
    uint32_t functions_reading_flags_at_entry = 0;   // Precisam das flags de quem chama
    uint32_t functions_returning_flags = 0;          // Quem chama le as flags depois do RET
    uint32_t indirect_calls_with_live_flags = 0;     // Chamada indireta com flags lidas depois: destino desconhecido
    std::vector<std::filesystem::path> generated_cpp_files;
};

// Opcoes de geracao de codigo
struct CodegenRunOptions {
    std::filesystem::path output_dir;
    uint32_t functions_per_file = 2000;
    bool emit_comments = true;           // Inclui disassembly Zydis como comentario por instrucao
    bool enable_flag_liveness = false;   // Analise de vivacidade de flags intra-funcao (Fase 7)
    bool abi_dead_flags = false;         // Trata CF..OF como mortos em CALL/RET conforme ABI Win32 C/C++ (Fase 7)
    std::string module_prefix = "dfd_gen";
};

// O que uma funcao espera das flags alem do seu proprio corpo (ver CodeGenerator::analyze_flags_across_calls)
struct FlagSummary {
    uint8_t live_at_entry = 0;
    std::vector<std::pair<uint32_t, uint8_t>> calls; // destino direto, flags lidas depois da volta
    std::vector<uint32_t> tail_targets;              // saltos para fora: o RET do destino volta para quem chamou esta funcao
    uint32_t indirect_live = 0;
};

// Gerador de codigo C++20 a partir do resultado da Fase 1 + Zydis
class CodeGenerator {
public:
    CodeGenerator(const PeImage& pe, const GameConfig& config, const AnalysisResult& analysis);

    bool generate(const CodegenRunOptions& opts, CodegenStats& out_stats, std::string& erro_msg);

    // Gera o codigo C++ de uma unica funcao (util para testes diferenciais da Fase 3!)
    std::string generate_single_function_cpp(const DiscoveredFunction& fn,
                                             bool emit_comments,
                                             bool enable_flag_liveness,
                                             CodegenStats* accum_stats = nullptr,
                                             bool abi_dead_flags = false,
                                             FlagSummary* summary_only = nullptr);

private:
    // A ABI diz que CF..OF morrem em CALL e RET, mas a biblioteca C em assembly devolve e recebe resultado nelas (sqrt,
    // acos e pow do MSVC). Calcula, sobre o grafo de chamadas diretas, quais flags cada funcao le na entrada e quais
    // sao lidas por quem a chama depois do RET.
    void analyze_flags_across_calls(CodegenStats& out_stats);

    std::unordered_map<uint32_t, uint8_t> flags_at_entry_;
    std::unordered_map<uint32_t, uint8_t> flags_at_return_;

    const PeImage& pe_;
    const GameConfig& config_;
    const AnalysisResult& analysis_;

    // Indices rapidos preparados no construtor
    std::unordered_map<uint32_t, const DiscoveredFunction*> func_by_va_;
    std::unordered_map<uint32_t, const DetectedJumpTable*> jt_by_branch_va_;
    std::unordered_map<uint32_t, uint32_t> iat_va_to_import_id_;
};

} // namespace dfd
