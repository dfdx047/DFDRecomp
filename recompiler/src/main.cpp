#include "dfd/analyzer.hpp"
#include "dfd/codegen.hpp"
#include "dfd/config.hpp"
#include "dfd/pe_image.hpp"
#include "dfd/profile_db.hpp"
#include "dfd/report.hpp"

#include <algorithm>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <string>

namespace {

void print_usage(const char* argv0) {
    std::cout
        << "DFDRecomp — Recompilador Estatico PE32 x86 -> C++20 (Linux / Windows x64 / Android ARM64)\n\n"
        << "Uso:\n"
        << "  " << argv0 << " [--config jogo.toml] [--pe jogo.exe] [--report saida.txt] [--json saida.json]\n"
        << "              [--emit <dir_saida>] [--per-file N] [--no-comments] [--quiet]\n\n"
        << "Opcoes:\n"
        << "  --config <caminho>   Arquivo TOML de configuracao do jogo\n"
        << "  --pe <caminho>       Executavel/DLL PE32 x86 (sobrescreve game.pe_path do TOML)\n"
        << "  --report <caminho>   Salva o relatorio completo em texto plano\n"
        << "  --json <caminho>     Salva o catalogo de funcoes e estatisticas em JSON\n"
        << "  --emit <dir>         Gera os arquivos C++ recompilados neste diretorio (Fase 2+)\n"
        << "  --per-file <N>       Maximo de funcoes por arquivo .cpp (padrao: 2000 ou TOML)\n"
        << "  --flag-liveness      Ativa analise de vivacidade de flags (Fase 7, recomendado)\n"
        << "  --abi-dead-flags     Assume CF..OF mortos em CALL/RET (ABI Win32 C/C++, maxima velocidade)\n"
        << "  --profile-db <toml>  Base unificada de perfis Box64/FEX/DFD (padrao: databases/game_profiles.toml)\n"
        << "  --no-comments        Omite comentarios de disassembly por instrucao no C++ gerado\n"
        << "  --quiet              Nao imprime o relatorio completo no terminal\n"
        << "  --help               Mostra esta ajuda\n";
}

} // namespace

int main(int argc, char** argv) {
    std::filesystem::path config_path;
    std::filesystem::path pe_override;
    std::filesystem::path report_path;
    std::filesystem::path json_path;
    std::filesystem::path emit_dir;
    std::filesystem::path profile_db_path;
    uint32_t per_file_override = 0;
    bool emit_comments = true;
    bool flag_liveness = false;
    bool abi_dead_flags = false;
    bool quiet = false;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        } else if (arg == "--config" && i + 1 < argc) {
            config_path = argv[++i];
        } else if (arg == "--pe" && i + 1 < argc) {
            pe_override = argv[++i];
        } else if (arg == "--report" && i + 1 < argc) {
            report_path = argv[++i];
        } else if (arg == "--json" && i + 1 < argc) {
            json_path = argv[++i];
        } else if (arg == "--emit" && i + 1 < argc) {
            emit_dir = argv[++i];
        } else if (arg == "--per-file" && i + 1 < argc) {
            per_file_override = static_cast<uint32_t>(std::stoul(argv[++i]));
        } else if (arg == "--no-comments") {
            emit_comments = false;
        } else if (arg == "--flag-liveness") {
            flag_liveness = true;
        } else if (arg == "--abi-dead-flags") {
            flag_liveness = true;
            abi_dead_flags = true;
        } else if (arg == "--profile-db" && i + 1 < argc) {
            profile_db_path = argv[++i];
        } else if (arg == "--quiet") {
            quiet = true;
        } else {
            std::cerr << "[ERRO] Argumento desconhecido ou incompleto: " << arg << "\n";
            print_usage(argv[0]);
            return 1;
        }
    }

    dfd::GameConfig cfg{};
    std::string erro;

    if (!config_path.empty()) {
        std::cout << "[DFDRecomp] Carregando configuracao TOML: " << config_path.string() << "\n";
        if (!dfd::GameConfig::load_from_file(config_path, cfg, erro)) {
            std::cerr << "[ERRO] " << erro << "\n";
            return 1;
        }
    }

    const std::filesystem::path pe_path = !pe_override.empty() ? pe_override : cfg.pe_path;
    if (pe_path.empty()) {
        std::cerr << "[ERRO] Nenhum executavel PE informado. Use --pe <arquivo> ou informe game.pe_path no TOML.\n";
        return 1;
    }

    std::cout << "[DFDRecomp] Lendo imagem PE32: " << pe_path.string() << "\n";
    dfd::PeImage pe;
    if (!pe.load_from_file(pe_path, erro)) {
        std::cerr << "[ERRO] " << erro << "\n";
        return 1;
    }
    if (pe.is_pe32_plus()) {
        std::cout << "[DFDRecomp] PE32+ x64: ImageBase preferida 0x" << std::hex << pe.preferred_image_base64()
                  << ", analisada rebaseada em 0x" << pe.image_base() << std::dec
                  << " (so analise; o codegen x64 ainda nao existe, ver docs/x64.md)\n";
        if (!emit_dir.empty()) {
            std::cerr << "[ERRO] --emit ainda nao suporta PE32+ x64: use so --report/--json por enquanto.\n";
            return 1;
        }
    }

    // Consulta automatica na base unificada Box64 + FEX + DFDRecomp (databases/game_profiles.toml)
    if (profile_db_path.empty() && std::filesystem::exists("databases/game_profiles.toml")) {
        profile_db_path = "databases/game_profiles.toml";
    }
    if (!profile_db_path.empty() && std::filesystem::exists(profile_db_path)) {
        dfd::ProfileDatabase pdb;
        std::string pdb_err;
        if (pdb.load_from_toml(profile_db_path, pdb_err)) {
            const auto prof = pdb.resolve(pe_path.filename().string());
            std::cout << "[DFDRecomp] Base de perfis (" << pdb.profile_count() << " jogos): "
                      << (prof.matched_key.empty() ? "padrao otimizado" : (prof.matched_key + " [" + prof.source + "]"))
                      << " | TSO=" << prof.tso_mode
                      << " SAFEFLAGS=" << prof.safe_flags
                      << " X87=" << prof.x87_precision
                      << " FASTROUND=" << prof.fast_round
                      << " FLUSHTO0=" << (prof.sse_flushto0 ? 1 : 0)
                      << " MAXCPU=" << prof.max_cpu
                      << " TU=" << prof.tu_autotune << "\n";
            if (!abi_dead_flags && prof.safe_flags == 0) {
                flag_liveness = true;
                abi_dead_flags = true;
            }
        }
    }
    if (pe.load_config().has_volatile_metadata) {
        std::cout << "[DFDRecomp] PE /volatile:metadata detectado: "
                  << pe.load_config().volatile_access_rvas.size() << " RVAs volateis, "
                  << pe.load_config().volatile_info_ranges.size() << " faixas seguras (elisao de TSO pronta)\n";
    }
    if (pe.load_config().has_unity_mono_imports) {
        std::cout << "[DFDRecomp] Engine Unity/Mono detectada -> habilitando protecao TSO SPSC (0x80/0x84/0xC0/0xC4)\n";
    }
    if (pe.load_config().has_onetbb_rtti) {
        std::cout << "[DFDRecomp] Intel oneTBB detectado -> recomendando isolamento STRONGMEM=4 na janela do scheduler\n";
    }

    std::cout << "[DFDRecomp] Analisando funcoes, vtables, relocacoes e jump tables com Zydis...\n";
    dfd::Analyzer analyzer(pe, cfg);
    const dfd::AnalysisResult result = analyzer.run();

    if (!quiet) {
        std::cout << "\n" << dfd::generate_text_report(pe, cfg, result);
    }

    if (!report_path.empty()) {
        if (!dfd::write_text_report(report_path, pe, cfg, result, erro)) {
            std::cerr << "[ERRO] " << erro << "\n";
            return 1;
        }
        std::cout << "[DFDRecomp] Relatorio texto salvo em: " << report_path.string() << "\n";
    }

    if (!json_path.empty()) {
        if (!dfd::write_json_report(json_path, pe, cfg, result, erro)) {
            std::cerr << "[ERRO] " << erro << "\n";
            return 1;
        }
        std::cout << "[DFDRecomp] Relatorio JSON salvo em: " << json_path.string() << "\n";
    }

    if (!emit_dir.empty()) {
        dfd::CodegenRunOptions cg_opts{};
        cg_opts.output_dir         = emit_dir;
        cg_opts.functions_per_file   = per_file_override ? per_file_override : cfg.codegen.functions_per_file;
        cg_opts.emit_comments        = emit_comments;
        cg_opts.enable_flag_liveness = flag_liveness;
        cg_opts.abi_dead_flags       = abi_dead_flags;

        std::cout << "[DFDRecomp] Gerando codigo C++ em: " << emit_dir.string()
                  << " (" << cg_opts.functions_per_file << " funcoes/arquivo)...\n";
        dfd::CodeGenerator gen(pe, cfg, result);
        dfd::CodegenStats stats{};
        if (!gen.generate(cg_opts, stats, erro)) {
            std::cerr << "[ERRO] " << erro << "\n";
            return 1;
        }
        std::cout << "[DFDRecomp] Geracao concluida em " << std::fixed << std::setprecision(2) << stats.elapsed_seconds << " s: "
                  << stats.functions_emitted << " funcoes em " << stats.files_written << " arquivos .cpp, "
                  << stats.instructions_emitted << " instrucoes emitidas, "
                  << stats.traps_emitted << " traps.\n";
        if (stats.functions_reading_flags_at_entry || stats.functions_returning_flags) {
            std::cout << "[DFDRecomp] Flags entre funcoes: " << stats.functions_reading_flags_at_entry
                      << " leem na entrada, " << stats.functions_returning_flags << " devolvem no RET, "
                      << stats.indirect_calls_with_live_flags << " chamadas indiretas com flags lidas depois.\n";
        }
    }

    return 0;
}
