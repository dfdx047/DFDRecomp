#pragma once

#include "dfd/analyzer.hpp"
#include "dfd/config.hpp"
#include "dfd/pe_image.hpp"

#include <filesystem>
#include <string>

namespace dfd {

// Gera relatorio legivel em portugues com resumo do PE, funcoes, jump tables, instrucoes sem suporte e chamadas indiretas
std::string generate_text_report(const PeImage& pe, const GameConfig& config, const AnalysisResult& result);

// Grava relatorio em texto plano em disco
bool write_text_report(const std::filesystem::path& path,
                       const PeImage& pe,
                       const GameConfig& config,
                       const AnalysisResult& result,
                       std::string& erro_msg);

// Grava relatorio estruturado em JSON (lista de funcoes, jump tables, imports, instrucoes sem suporte)
bool write_json_report(const std::filesystem::path& path,
                       const PeImage& pe,
                       const GameConfig& config,
                       const AnalysisResult& result,
                       std::string& erro_msg);

} // namespace dfd
