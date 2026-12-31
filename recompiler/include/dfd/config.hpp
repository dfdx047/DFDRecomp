#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace dfd {

// Override manual de uma jump table de switch definido no arquivo TOML do jogo
struct JumpTableOverride {
    uint32_t branch_va = 0;       // VA da instrucao jmp indireta
    uint32_t table_va = 0;        // VA da tabela de ponteiros (opcional se targets for informado)
    uint32_t entry_count = 0;     // Quantidade de entradas na tabela
    uint32_t entry_size = 4;      // Tamanho de cada entrada em bytes (padrao 4)
    std::vector<uint32_t> targets; // Lista explicita de destinos (tem prioridade se nao vazia)
};

// Opcoes de descoberta de funcoes e analise estatica
struct AnalysisOptions {
    bool scan_relocations = true;          // Usar tabela .reloc para encontrar ponteiros de codigo
    bool scan_vtables_rtti = true;         // Varrer vtables guiadas por RTTI MSVC em .rdata
    bool scan_vtables_heuristic = true;    // Varrer vtables sem RTTI em .rdata
    bool scan_jump_tables = true;          // Detectar jump tables de switch automaticamente
    bool follow_tail_jumps = true;         // Promover saltos de cauda (tail calls) a funcoes
    uint32_t max_vtable_slots = 512;       // Limite de seguranca por vtable para evitar falsos positivos
    uint32_t max_jump_table_entries = 512; // Limite maximo de entradas em jump table heuristica
    uint32_t min_vtable_slots = 2;         // Minimo de slots consecutivos para vtable heuristica
};

// Opcoes de geracao de codigo (usadas a partir da Fase 2)
struct CodegenOptions {
    uint32_t functions_per_file = 2000;
    std::string output_dir = "generated";
    std::unordered_set<uint32_t> x87_80bit_functions; // Funcoes que exigem precisao 80-bit via softfloat
    uint32_t setjmp_address = 0;  // _setjmp3 do CRT do guest; 0 = o jogo nao usa (ver runtime guest_setjmp.hpp)
    uint32_t longjmp_address = 0; // longjmp do CRT do guest
};

// Configuracao completa carregada a partir do TOML de um jogo
struct GameConfig {
    std::string name;                          // Nome legivel do jogo
    std::filesystem::path pe_path;             // Caminho do .exe/.dll PE32 (pode ser sobrescrito via CLI)
    std::filesystem::path config_dir;          // Diretorio base do TOML para resolver caminhos relativos

    std::vector<uint32_t> manual_functions;    // Lista manual de VAs de funcoes
    std::unordered_set<uint32_t> excluded_functions; // VAs que nao devem ser tratados como funcoes
    std::unordered_map<uint32_t, std::string> function_names; // Nomes amigaveis opcionais por VA
    std::vector<JumpTableOverride> jump_table_overrides;      // Overrides manuais de switch/jump table

    AnalysisOptions analysis{};
    CodegenOptions codegen{};

    // Carrega configuracao de um arquivo TOML. Retorna false e preenche erro_msg em caso de falha.
    static bool load_from_file(const std::filesystem::path& path, GameConfig& out, std::string& erro_msg);
};

} // namespace dfd
