#include "dfd/report.hpp"

#include <algorithm>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace dfd {

namespace {

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '\"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8]{};
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned char>(c));
                    out += buf;
                } else {
                    out.push_back(c);
                }
                break;
        }
    }
    return out;
}

std::string format_perm(const PeSection& s) {
    std::string p;
    p.push_back(s.is_readable()   ? 'R' : '-');
    p.push_back(s.is_writable()   ? 'W' : '-');
    p.push_back(s.is_executable() ? 'X' : '-');
    return p;
}

} // namespace

std::string generate_text_report(const PeImage& pe, const GameConfig& config, const AnalysisResult& result) {
    std::ostringstream o;
    o << "====================================================================\n";
    o << " DFDRecomp — Relatorio da Fase 1 (Analise PE32 & Descoberta Zydis)\n";
    o << "====================================================================\n";
    if (!config.name.empty()) {
        o << "Jogo              : " << config.name << "\n";
    }
    o << "Arquivo PE        : " << pe.source_name() << " (" << pe.file_size() << " bytes)\n";
    if (pe.is_pe32_plus()) {
        std::ostringstream base64;
        base64 << "0x" << std::hex << std::uppercase << pe.preferred_image_base64();
        o << "Tipo              : " << (pe.is_dll() ? "DLL PE32+ (x64)" : "EXE PE32+ (x64)")
          << "  |  ImageBase preferida " << base64.str() << " (rebaseada abaixo)\n";
    } else {
        o << "Tipo              : " << (pe.is_dll() ? "DLL PE32 (x86 i386)" : "EXE PE32 (x86 i386)") << "\n";
    }
    o << "Linker            : " << static_cast<int>(pe.linker_major()) << "." << static_cast<int>(pe.linker_minor()) << "\n";
    o << "ImageBase         : " << format_va(pe.image_base()) << "  |  SizeOfImage: " << format_va(pe.size_of_image()) << "\n";
    o << "EntryPoint        : " << format_va(pe.entry_va()) << " (RVA " << format_va(pe.entry_rva()) << ")\n";
    o << "Tempo de analise  : " << std::fixed << std::setprecision(2) << result.elapsed_seconds << " s\n\n";

    // Secoes
    o << "[1] Secoes PE (" << pe.sections().size() << ")\n";
    o << "  Nome       VA Inicio   Tam.Virt    Tam.Raw     Perm\n";
    for (const auto& s : pe.sections()) {
        o << "  " << std::left << std::setw(10) << s.name
          << " " << format_va(s.va_start(pe.image_base()))
          << "  " << format_va(s.virtual_size)
          << "  " << format_va(s.raw_size)
          << "  " << format_perm(s) << "\n";
    }
    o << "\n";

    // Recursos de seguranca e metadados PE
    o << "[2] Metadados PE (Relocs, .pdata, TLS, /GS, SafeSEH, Imports/Exports)\n";
    o << "  Exports           : " << pe.exports().size() << "\n";
    o << "  Imports (IAT)     : " << pe.imports().size() << " simbolos em " << result.imports_by_dll.size() << " DLLs\n";
    o << "  Relocacoes (.reloc): " << pe.relocations().size() << (pe.is_pe32_plus() ? " entradas DIR64 (alvos rebaseados)\n" : " entradas HIGHLOW\n");
    o << "  Excecoes (.pdata) : " << pe.pdata_entries().size() << " entradas\n";
    o << "  TLS               : " << (pe.tls_info().present ? "presente" : "ausente")
      << " (callbacks: " << pe.tls_info().callback_vas.size() << ")\n";
    o << "  SecurityCookie /GS: " << (pe.load_config().security_cookie_va ? format_va(pe.load_config().security_cookie_va) : "ausente") << "\n";
    o << "  SafeSEH handlers  : " << pe.load_config().seh_handler_vas.size() << "\n";
    if (!result.imports_by_dll.empty()) {
        o << "  Imports por DLL:\n";
        for (const auto& [dll, cnt] : result.imports_by_dll) {
            o << "    - " << std::left << std::setw(24) << dll << ": " << cnt << "\n";
        }
    }
    o << "\n";

    // Descoberta de funcoes
    const double cov_pct = result.executable_section_bytes > 0
        ? (100.0 * static_cast<double>(result.total_code_bytes_covered) / static_cast<double>(result.executable_section_bytes))
        : 0.0;

    o << "[3] Descoberta de Funcoes\n";
    o << "  Total de funcoes descobertas : " << result.functions.size() << "\n";
    o << "    - Entry point              : " << result.count_entry_point << "\n";
    o << "    - Exports                  : " << result.count_exports << "\n";
    o << "    - Callbacks TLS            : " << result.count_tls_callbacks << "\n";
    o << "    - SafeSEH handlers         : " << result.count_safe_seh << "\n";
    o << "    - .pdata                   : " << result.count_pdata << "\n";
    o << "    - Alvos de CALL direto     : " << result.count_direct_calls << "\n";
    o << "    - Tail jumps               : " << result.count_tail_jumps << "\n";
    o << "    - Vtables (RTTI MSVC)      : " << result.count_vtable_rtti << "\n";
    o << "    - Vtables (varredura)      : " << result.count_vtable_heuristic << "\n";
    o << "    - Ponteiros em .reloc      : " << result.count_reloc_code_ptr << "\n";
    o << "    - Lista manual (TOML)      : " << result.count_manual_toml << "\n";
    o << "  Thunks de import (jmp [IAT]) : " << result.count_import_thunks << "\n";
    o << "  Excluidas via TOML ignoradas : " << result.count_excluded_skipped << "\n";
    o << "  Vtables detectadas           : " << result.vtables.size() << "\n";
    o << "  Funcoes usando x87           : " << result.funcs_using_x87 << "\n";
    o << "  Funcoes usando SSE/SSE2+     : " << result.funcs_using_sse << "\n";
    o << "  Funcoes usando SEH (fs:[0])  : " << result.funcs_using_seh << "\n";
    o << "  Funcoes usando Cookie /GS    : " << result.funcs_using_gs_cookie << "\n";
    o << "  Cobertura de bytes em .text  : " << result.total_code_bytes_covered
      << " / " << result.executable_section_bytes
      << " bytes (" << std::fixed << std::setprecision(1) << cov_pct << "%)\n\n";

    // Jump tables e chamadas indiretas
    size_t jt_proven = 0, jt_toml = 0, jt_targets_total = 0;
    for (const auto& jt : result.jump_tables) {
        if (jt.bound_proven) ++jt_proven;
        if (jt.from_toml) ++jt_toml;
        jt_targets_total += jt.targets.size();
    }
    o << "[4] Jump Tables de Switch & Transferencias Indiretas\n";
    o << "  Jump tables detectadas       : " << result.jump_tables.size()
      << " (limite provado por cmp: " << jt_proven
      << ", override TOML: " << jt_toml
      << ", total de casos: " << jt_targets_total << ")\n";
    o << "  Chamadas indiretas (icall)   : " << result.unresolved_indirect_calls.size() << " sitios\n";
    o << "  Saltos indiretos nao-switch  : " << result.unresolved_indirect_jumps.size() << " sitios\n";
    if (!result.jump_tables.empty()) {
        o << "  Amostra das primeiras 10 jump tables:\n";
        const size_t lim = std::min<size_t>(10, result.jump_tables.size());
        for (size_t i = 0; i < lim; ++i) {
            const auto& jt = result.jump_tables[i];
            o << "    - jmp @ " << format_va(jt.branch_va)
              << " (func " << format_va(jt.func_va)
              << ", tabela " << format_va(jt.table_va)
              << ", " << jt.targets.size() << " casos"
              << (jt.bound_proven ? ", provado" : ", heuristico")
              << (jt.index_table_va ? ", 2-niveis" : "")
              << ")\n";
        }
    }
    o << "\n";

    // Distribuicao de instrucoes
    const auto& st = result.insn_stats;
    o << "[5] Estatisticas de Instrucoes Decodificadas (Zydis " << (pe.is_pe32_plus() ? "x86-64" : "x86-32") << ")\n";
    o << "  Instrucoes unicas decodif.   : " << st.total_decoded << "\n";
    o << "  Erros de decodificacao       : " << st.decode_errors << "\n";
    o << "    - Inteiro / ALU / Memoria  : " << st.integer_alu_mem << "\n";
    o << "    - Controle de fluxo        : " << st.control_flow << "\n";
    o << "    - Strings (movs/stos/...)  : " << st.string_ops << "\n";
    o << "    - Atomicas (lock/cmpxchg)  : " << st.atomic_ops << "\n";
    o << "    - x87 basico               : " << st.x87_basic << "\n";
    o << "    - x87 transcendente        : " << st.x87_transcendental << "\n";
    o << "    - MMX                      : " << st.mmx << "\n";
    o << "    - SSE                      : " << st.sse << "\n";
    o << "    - SSE2                     : " << st.sse2 << "\n";
    o << "    - SSE3+ (requer atencao)   : " << st.sse3_plus << "\n";
    o << "    - Sistema / misc           : " << st.system_misc << "\n";
    o << "    - NAO SUPORTADAS (trap)    : " << st.unsupported_total << "\n\n";

    // Lista detalhada de instrucoes sem suporte
    o << "[6] Instrucoes Sem Suporte (gerarao x86_trap)\n";
    if (result.unsupported_insns.empty()) {
        o << "  Nenhuma instrucao sem suporte encontrada nas funcoes descobertas!\n";
    } else {
        std::vector<UnsupportedInsnStat> sorted_u;
        sorted_u.reserve(result.unsupported_insns.size());
        for (const auto& [k, v] : result.unsupported_insns) sorted_u.push_back(v);
        std::sort(sorted_u.begin(), sorted_u.end(),
                  [](const auto& a, const auto& b) { return a.count > b.count; });
        for (const auto& u : sorted_u) {
            o << "  - " << std::left << std::setw(14) << u.mnemonic
              << " x" << std::setw(7) << u.count
              << "  primeiro em " << format_va(u.first_va)
              << " (" << u.first_text << ")\n";
        }
    }
    o << "\n";

    // Top 20 mnemonicos mais frequentes
    o << "[7] Top 20 Mnemonicos Mais Frequentes\n";
    std::vector<std::pair<std::string, uint64_t>> mnems(result.top_mnemonics.begin(), result.top_mnemonics.end());
    std::sort(mnems.begin(), mnems.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
    const size_t top_n = std::min<size_t>(20, mnems.size());
    for (size_t i = 0; i < top_n; ++i) {
        o << "  " << std::right << std::setw(2) << (i + 1) << ". "
          << std::left << std::setw(14) << mnems[i].first
          << " : " << mnems[i].second << "\n";
    }
    o << "====================================================================\n";

    return o.str();
}

bool write_text_report(const std::filesystem::path& path,
                       const PeImage& pe,
                       const GameConfig& config,
                       const AnalysisResult& result,
                       std::string& erro_msg) {
    if (path.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(path.parent_path(), ec);
    }
    std::ofstream f(path);
    if (!f) {
        erro_msg = "Nao foi possivel gravar relatorio em: " + path.string();
        return false;
    }
    f << generate_text_report(pe, config, result);
    return f.good();
}

bool write_json_report(const std::filesystem::path& path,
                       const PeImage& pe,
                       const GameConfig& config,
                       const AnalysisResult& result,
                       std::string& erro_msg) {
    if (path.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(path.parent_path(), ec);
    }
    std::ofstream f(path);
    if (!f) {
        erro_msg = "Nao foi possivel gravar relatorio JSON em: " + path.string();
        return false;
    }

    f << "{\n";
    f << "  \"game\": \"" << json_escape(config.name) << "\",\n";
    f << "  \"pe_file\": \"" << json_escape(pe.source_name()) << "\",\n";
    f << "  \"image_base\": \"" << format_va(pe.image_base()) << "\",\n";
    f << "  \"entry_va\": \"" << format_va(pe.entry_va()) << "\",\n";
    f << "  \"elapsed_seconds\": " << std::fixed << std::setprecision(3) << result.elapsed_seconds << ",\n";
    f << "  \"summary\": {\n";
    f << "    \"functions_total\": " << result.functions.size() << ",\n";
    f << "    \"vtables_total\": " << result.vtables.size() << ",\n";
    f << "    \"jump_tables_total\": " << result.jump_tables.size() << ",\n";
    f << "    \"unresolved_indirect_calls\": " << result.unresolved_indirect_calls.size() << ",\n";
    f << "    \"unresolved_indirect_jumps\": " << result.unresolved_indirect_jumps.size() << ",\n";
    f << "    \"instructions_unique\": " << result.insn_stats.total_decoded << ",\n";
    f << "    \"unsupported_instructions\": " << result.insn_stats.unsupported_total << ",\n";
    f << "    \"code_bytes_covered\": " << result.total_code_bytes_covered << ",\n";
    f << "    \"executable_section_bytes\": " << result.executable_section_bytes << "\n";
    f << "  },\n";

    // Instrucoes sem suporte
    f << "  \"unsupported_instructions\": [\n";
    size_t idx = 0;
    for (const auto& [k, u] : result.unsupported_insns) {
        f << "    {\"mnemonic\": \"" << json_escape(u.mnemonic)
          << "\", \"count\": " << u.count
          << ", \"first_va\": \"" << format_va(u.first_va)
          << "\", \"first_text\": \"" << json_escape(u.first_text) << "\"}"
          << (++idx < result.unsupported_insns.size() ? "," : "") << "\n";
    }
    f << "  ],\n";

    // Jump tables
    f << "  \"jump_tables\": [\n";
    for (size_t i = 0; i < result.jump_tables.size(); ++i) {
        const auto& jt = result.jump_tables[i];
        f << "    {\"branch_va\": \"" << format_va(jt.branch_va)
          << "\", \"func_va\": \"" << format_va(jt.func_va)
          << "\", \"table_va\": \"" << format_va(jt.table_va)
          << "\", \"bound_proven\": " << (jt.bound_proven ? "true" : "false")
          << ", \"from_toml\": " << (jt.from_toml ? "true" : "false")
          << ", \"targets_count\": " << jt.targets.size() << "}"
          << (i + 1 < result.jump_tables.size() ? "," : "") << "\n";
    }
    f << "  ],\n";

    // Funcoes descobertas (resumo compacto para alimentar a Fase 2)
    f << "  \"functions\": [\n";
    for (size_t i = 0; i < result.functions.size(); ++i) {
        const auto& fn = result.functions[i];
        f << "    {\"va\": \"" << format_va(fn.entry_va)
          << "\", \"end_va\": \"" << format_va(fn.end_va)
          << "\", \"name\": \"" << json_escape(fn.name)
          << "\", \"origins\": \"" << format_origins(fn.origins)
          << "\", \"insns\": " << fn.instruction_count
          << ", \"blocks\": " << fn.basic_block_count
          << ", \"icalls\": " << fn.indirect_call_count
          << ", \"x87\": " << (fn.uses_x87 ? "true" : "false")
          << ", \"sse\": " << (fn.uses_sse ? "true" : "false")
          << ", \"thunk\": " << (fn.is_import_thunk ? "true" : "false") << "}"
          << (i + 1 < result.functions.size() ? "," : "") << "\n";
    }
    f << "  ]\n";
    f << "}\n";
    return f.good();
}

} // namespace dfd
