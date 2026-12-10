#pragma once

#include "dfd/config.hpp"
#include "dfd/pe_image.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

struct ZydisDecodedInstruction_;
struct ZydisDecodedOperand_;

namespace dfd {

// Bitmask das origens pelas quais uma funcao foi descoberta
enum FuncOrigin : uint32_t {
    kOriginNone            = 0,
    kOriginEntryPoint      = 1u << 0,
    kOriginExport          = 1u << 1,
    kOriginTlsCallback     = 1u << 2,
    kOriginSafeSeh         = 1u << 3,
    kOriginPdata           = 1u << 4,
    kOriginDirectCall      = 1u << 5,
    kOriginTailJump        = 1u << 6,
    kOriginVtableRtti      = 1u << 7,
    kOriginVtableHeuristic = 1u << 8,
    kOriginRelocCodePtr    = 1u << 9,
    kOriginManualToml      = 1u << 10,
};

// Resultado da deteccao de uma jump table de switch
struct DetectedJumpTable {
    uint32_t branch_va = 0;       // VA da instrucao jmp indireta
    uint32_t func_va = 0;         // Funcao proprietaria
    uint32_t table_va = 0;        // VA da tabela de ponteiros
    uint32_t index_table_va = 0;  // VA da tabela de indices indiretos (se switch de 2 niveis)
    bool from_toml = false;       // True se veio de override manual no TOML
    bool bound_proven = false;    // True se o numero de casos veio de cmp/movzx no bloco
    std::vector<uint32_t> targets;
};

// Vtable identificada em .rdata
struct DetectedVtable {
    uint32_t vtable_va = 0;
    bool from_rtti = false;
    std::string class_name;       // Nome RTTI bruto (se disponivel)
    std::vector<uint32_t> methods;
};

// Metadados de uma funcao descoberta
struct DiscoveredFunction {
    uint32_t entry_va = 0;
    uint32_t end_va = 0;          // Maior endereco alcançado dentro da funcao (exclusivo)
    uint32_t origins = kOriginNone;
    std::string name;             // Nome amigavel (export, TOML ou sub_XXXXXXXX)
    uint32_t instruction_count = 0;
    uint32_t basic_block_count = 0;
    uint32_t direct_call_count = 0;
    uint32_t import_call_count = 0;
    uint32_t indirect_call_count = 0;
    uint32_t unsupported_insn_count = 0;
    bool is_import_thunk = false;
    std::string thunk_import_name;
    bool uses_x87 = false;
    bool uses_sse = false;
    bool uses_seh = false;        // Referencia fs:[0]
    bool uses_gs_cookie = false;  // Referencia SecurityCookie
};

// Registro de instrucao nao suportada para o relatorio
struct UnsupportedInsnStat {
    std::string mnemonic;
    uint64_t count = 0;
    uint32_t first_va = 0;
    std::string first_text;
};

// Chamada ou salto indireto nao resolvido estaticamente
struct IndirectTransferSite {
    uint32_t va = 0;
    uint32_t func_va = 0;
    bool is_call = true;          // true = call indireto, false = jmp indireto nao-switch
    std::string insn_text;
};

// Contadores por familia de instrucoes x86
struct InstructionBreakdown {
    uint64_t total_decoded = 0;
    uint64_t decode_errors = 0;
    uint64_t integer_alu_mem = 0;
    uint64_t control_flow = 0;
    uint64_t string_ops = 0;
    uint64_t atomic_ops = 0;
    uint64_t x87_basic = 0;
    uint64_t x87_transcendental = 0;
    uint64_t mmx = 0;
    uint64_t sse = 0;
    uint64_t sse2 = 0;
    uint64_t sse3_plus = 0;
    uint64_t system_misc = 0;
    uint64_t unsupported_total = 0;
};

// Resultado completo da analise da Fase 1
struct AnalysisResult {
    double elapsed_seconds = 0.0;

    // Funcoes ordenadas por VA
    std::vector<DiscoveredFunction> functions;
    std::vector<DetectedVtable> vtables;
    std::vector<DetectedJumpTable> jump_tables;
    std::vector<IndirectTransferSite> unresolved_indirect_calls;
    std::vector<IndirectTransferSite> unresolved_indirect_jumps;

    // Estatisticas
    InstructionBreakdown insn_stats{};
    std::map<std::string, UnsupportedInsnStat> unsupported_insns;
    std::map<std::string, uint64_t> top_mnemonics;
    std::map<std::string, uint32_t> imports_by_dll;

    // Contagem de funcoes por origem (uma funcao pode ter mais de uma origem)
    uint32_t count_entry_point = 0;
    uint32_t count_exports = 0;
    uint32_t count_tls_callbacks = 0;
    uint32_t count_safe_seh = 0;
    uint32_t count_pdata = 0;
    uint32_t count_direct_calls = 0;
    uint32_t count_tail_jumps = 0;
    uint32_t count_vtable_rtti = 0;
    uint32_t count_vtable_heuristic = 0;
    uint32_t count_reloc_code_ptr = 0;
    uint32_t count_manual_toml = 0;
    uint32_t count_import_thunks = 0;
    uint32_t count_excluded_skipped = 0;

    uint32_t funcs_using_x87 = 0;
    uint32_t funcs_using_sse = 0;
    uint32_t funcs_using_seh = 0;
    uint32_t funcs_using_gs_cookie = 0;

    // Enderecos das instrucoes decodificadas de forma unica (evita dupla contagem se houver alias)
    uint64_t unique_instructions_decoded = 0;
    uint64_t total_code_bytes_covered = 0;
    uint64_t executable_section_bytes = 0;
};

// Analisador estatico da Fase 1 baseado em Zydis
class Analyzer {
public:
    Analyzer(const PeImage& pe, const GameConfig& config);
    AnalysisResult run();

private:
    bool is_valid_code_entry(uint32_t va) const;
    void add_seed(uint32_t va, FuncOrigin origin, const std::string& optional_name = "");
    void collect_initial_seeds();
    void scan_vtables_rtti();
    void scan_vtables_heuristic();
    void scan_relocations_for_code_ptrs();
    void process_worklist();
    void explore_function(uint32_t entry_va);

    bool try_detect_jump_table(
        uint32_t func_va,
        uint32_t branch_va,
        const ::ZydisDecodedInstruction_& insn,
        const ::ZydisDecodedOperand_* operands,
        const std::vector<struct RecentInsn>& recent,
        DetectedJumpTable& out_jt);
    bool try_detect_jump_table_x64(
        uint32_t func_va,
        uint32_t branch_va,
        uint32_t jmp_reg,  // ZydisRegister
        const std::vector<struct RecentInsn>& recent,
        DetectedJumpTable& out_jt);

    const PeImage& pe_;
    const GameConfig& config_;

    std::unordered_map<uint32_t, DiscoveredFunction> funcs_;
    std::unordered_set<uint32_t> explored_funcs_;
    std::vector<uint32_t> worklist_;

    // Enderecos que ja sao conhecidos como corpo interno (nao inicio) de funcoes ou alvos de switch
    std::unordered_set<uint32_t> known_internal_vas_;
    // Slots de tabela (jump tables e vtables) para evitar reinterpretar como outro tipo
    std::unordered_set<uint32_t> jump_table_slot_vas_;
    std::unordered_set<uint32_t> rtti_vtable_slot_vas_;
    std::unordered_map<uint32_t, JumpTableOverride> jt_override_map_;

    std::vector<DetectedVtable> vtables_;
    std::vector<DetectedJumpTable> jump_tables_;
    std::unordered_set<uint32_t> recorded_jt_branches_;
    std::vector<IndirectTransferSite> unresolved_icalls_;
    std::vector<IndirectTransferSite> unresolved_ijumps_;

    // Controle de instrucoes unicas para estatisticas sem duplicacao
    std::unordered_set<uint32_t> globally_decoded_vas_;
    InstructionBreakdown insn_stats_{};
    std::map<std::string, UnsupportedInsnStat> unsupported_insns_;
    std::map<std::string, uint64_t> top_mnemonics_;
    uint64_t total_code_bytes_covered_ = 0;
    uint32_t count_excluded_skipped_ = 0;

    // Estado Zydis encapsulado em ponteiro opaco ou inicializado em run()
    void* decoder_ = nullptr;
    void* formatter_ = nullptr;
};

std::string format_va(uint32_t va);
std::string format_origins(uint32_t origins);

} // namespace dfd
