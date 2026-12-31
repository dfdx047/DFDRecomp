#include "dfd/config.hpp"

#include <toml++/toml.hpp>

#include <charconv>
#include <cstdlib>
#include <sstream>

namespace dfd {

namespace {

// Converte string hexadecimal ("0x00401000") ou inteiro TOML para uint32_t
bool parse_u32_node(const toml::node& node, uint32_t& out) {
    if (auto iv = node.value<int64_t>()) {
        if (*iv < 0 || *iv > 0xFFFFFFFFLL) {
            return false;
        }
        out = static_cast<uint32_t>(*iv);
        return true;
    }
    if (auto sv = node.value<std::string>()) {
        std::string s = *sv;
        int base = 10;
        const char* begin = s.data();
        const char* end = s.data() + s.size();
        if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
            base = 16;
            begin += 2;
        }
        uint32_t val = 0;
        auto res = std::from_chars(begin, end, val, base);
        if (res.ec == std::errc{} && res.ptr == end) {
            out = val;
            return true;
        }
    }
    return false;
}

bool parse_u32_key(const std::string& key, uint32_t& out) {
    int base = 10;
    const char* begin = key.data();
    const char* end = key.data() + key.size();
    if (key.size() > 2 && key[0] == '0' && (key[1] == 'x' || key[1] == 'X')) {
        base = 16;
        begin += 2;
    }
    uint32_t val = 0;
    auto res = std::from_chars(begin, end, val, base);
    if (res.ec == std::errc{} && res.ptr == end) {
        out = val;
        return true;
    }
    return false;
}

} // namespace

bool GameConfig::load_from_file(const std::filesystem::path& path, GameConfig& out, std::string& erro_msg) {
    out = GameConfig{};
    out.config_dir = path.parent_path();

    toml::table tbl;
    try {
        tbl = toml::parse_file(path.string());
    } catch (const toml::parse_error& err) {
        std::ostringstream oss;
        oss << "Erro ao ler arquivo TOML '" << path.string() << "': " << err.description()
            << " (linha " << err.source().begin.line << ")";
        erro_msg = oss.str();
        return false;
    }

    // Secao [game]
    if (auto* game = tbl["game"].as_table()) {
        if (auto n = (*game)["name"].value<std::string>()) {
            out.name = *n;
        }
        if (auto pe = (*game)["pe_path"].value<std::string>()) {
            std::filesystem::path p(*pe);
            if (p.is_relative() && !out.config_dir.empty()) {
                p = std::filesystem::weakly_canonical(out.config_dir / p);
            }
            out.pe_path = p;
        }
    }

    // Secao [analysis]
    if (auto* an = tbl["analysis"].as_table()) {
        if (auto v = (*an)["scan_relocations"].value<bool>())       out.analysis.scan_relocations = *v;
        if (auto v = (*an)["scan_vtables_rtti"].value<bool>())      out.analysis.scan_vtables_rtti = *v;
        if (auto v = (*an)["scan_vtables_heuristic"].value<bool>()) out.analysis.scan_vtables_heuristic = *v;
        if (auto v = (*an)["scan_jump_tables"].value<bool>())       out.analysis.scan_jump_tables = *v;
        if (auto v = (*an)["follow_tail_jumps"].value<bool>())      out.analysis.follow_tail_jumps = *v;
        if (auto v = (*an)["max_vtable_slots"].value<int64_t>())    out.analysis.max_vtable_slots = static_cast<uint32_t>(*v);
        if (auto v = (*an)["min_vtable_slots"].value<int64_t>())    out.analysis.min_vtable_slots = static_cast<uint32_t>(*v);
        if (auto v = (*an)["max_jump_table_entries"].value<int64_t>()) {
            out.analysis.max_jump_table_entries = static_cast<uint32_t>(*v);
        }
    }

    // Secao [codegen]
    if (auto* cg = tbl["codegen"].as_table()) {
        if (auto v = (*cg)["functions_per_file"].value<int64_t>()) {
            out.codegen.functions_per_file = static_cast<uint32_t>(*v);
        }
        if (auto v = (*cg)["output_dir"].value<std::string>()) {
            out.codegen.output_dir = *v;
        }
        for (const auto& [key, dst] : {std::pair{"setjmp_address", &out.codegen.setjmp_address},
                                       std::pair{"longjmp_address", &out.codegen.longjmp_address}}) {
            if (const auto* node = cg->get(key); node && !parse_u32_node(*node, *dst)) {
                erro_msg = std::string("Valor invalido em [codegen].") + key;
                return false;
            }
        }
        if ((out.codegen.setjmp_address == 0) != (out.codegen.longjmp_address == 0)) {
            erro_msg = "[codegen].setjmp_address e longjmp_address vem sempre juntos";
            return false;
        }
        if (auto* arr = (*cg)["x87_80bit_functions"].as_array()) {
            for (const auto& elem : *arr) {
                uint32_t va = 0;
                if (!parse_u32_node(elem, va)) {
                    erro_msg = "Valor invalido em [codegen].x87_80bit_functions";
                    return false;
                }
                out.codegen.x87_80bit_functions.insert(va);
            }
        }
    }

    // Secao [functions]
    if (auto* funcs = tbl["functions"].as_table()) {
        if (auto* arr = (*funcs)["extra"].as_array()) {
            for (const auto& elem : *arr) {
                uint32_t va = 0;
                if (!parse_u32_node(elem, va)) {
                    erro_msg = "Endereco invalido em [functions].extra";
                    return false;
                }
                out.manual_functions.push_back(va);
            }
        }
        if (auto* arr = (*funcs)["exclude"].as_array()) {
            for (const auto& elem : *arr) {
                uint32_t va = 0;
                if (!parse_u32_node(elem, va)) {
                    erro_msg = "Endereco invalido em [functions].exclude";
                    return false;
                }
                out.excluded_functions.insert(va);
            }
        }
        if (auto* names = (*funcs)["names"].as_table()) {
            for (const auto& [k, v] : *names) {
                uint32_t va = 0;
                if (!parse_u32_key(std::string(k.str()), va)) {
                    erro_msg = "Chave de endereco invalida em [functions.names]: " + std::string(k.str());
                    return false;
                }
                if (auto sv = v.value<std::string>()) {
                    out.function_names[va] = *sv;
                }
            }
        }
    }

    // Lista [[jump_tables]] para override manual de switch
    if (auto* jts = tbl["jump_tables"].as_array()) {
        for (const auto& item : *jts) {
            auto* jt = item.as_table();
            if (!jt) {
                erro_msg = "Entrada invalida em [[jump_tables]]: esperado objeto/tabela";
                return false;
            }
            JumpTableOverride ov{};
            if (auto* n = jt->get("branch_va"); !n || !parse_u32_node(*n, ov.branch_va)) {
                erro_msg = "Entrada [[jump_tables]] sem branch_va valido";
                return false;
            }
            if (auto* n = jt->get("table_va")) {
                if (!parse_u32_node(*n, ov.table_va)) {
                    erro_msg = "Entrada [[jump_tables]] com table_va invalido";
                    return false;
                }
            }
            if (auto v = (*jt)["entry_count"].value<int64_t>()) {
                ov.entry_count = static_cast<uint32_t>(*v);
            }
            if (auto v = (*jt)["entry_size"].value<int64_t>()) {
                ov.entry_size = static_cast<uint32_t>(*v);
            }
            if (auto* arr = (*jt)["targets"].as_array()) {
                for (const auto& t : *arr) {
                    uint32_t tva = 0;
                    if (!parse_u32_node(t, tva)) {
                        erro_msg = "Destino invalido em [[jump_tables]].targets";
                        return false;
                    }
                    ov.targets.push_back(tva);
                }
            }
            out.jump_table_overrides.push_back(std::move(ov));
        }
    }

    return true;
}

} // namespace dfd
