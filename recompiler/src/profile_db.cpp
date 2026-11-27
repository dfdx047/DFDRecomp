#include "dfd/profile_db.hpp"

#include <toml++/toml.hpp>

#include <algorithm>
#include <cctype>
#include <cstdlib>

namespace dfd {

namespace {

std::string to_lower_ascii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

int parse_int(const std::string& v, int def_val) {
    try {
        return std::stoi(v, nullptr, 0);
    } catch (...) {
        return def_val;
    }
}

bool parse_bool(const std::string& v, bool def_val) {
    if (v.empty()) return def_val;
    if (v == "0" || v == "false" || v == "False" || v == "no") return false;
    if (v == "1" || v == "true" || v == "True" || v == "yes") return true;
    return def_val;
}

} // namespace

bool ProfileDatabase::wildcard_match(const std::string& pat, const std::string& str) {
    size_t p = 0, s = 0, star_p = std::string::npos, star_s = 0;
    while (s < str.size()) {
        if (p < pat.size() && (pat[p] == '?' || pat[p] == str[s])) {
            ++p;
            ++s;
        } else if (p < pat.size() && pat[p] == '*') {
            star_p = p++;
            star_s = s;
        } else if (star_p != std::string::npos) {
            p = star_p + 1;
            s = ++star_s;
        } else {
            return false;
        }
    }
    while (p < pat.size() && pat[p] == '*') ++p;
    return p == pat.size();
}

bool ProfileDatabase::load_from_toml(const std::filesystem::path& path, std::string& erro_msg) {
    entries_.clear();
    try {
        auto tbl = toml::parse_file(path.string());
        for (auto&& [k, v] : tbl) {
            const std::string key(k.str());
            if (key == "meta" || !v.is_table()) continue;
            const auto* sub = v.as_table();
            RawEntry entry{};
            entry.key = key;
            entry.key_lower = to_lower_ascii(key);
            entry.is_wildcard = (key.find('*') != std::string::npos || key.find('?') != std::string::npos);
            for (auto&& [kk, kv] : *sub) {
                const std::string kstr(kk.str());
                std::string vstr;
                if (auto s = kv.value<std::string>()) vstr = *s;
                else if (auto iv = kv.value<int64_t>()) vstr = std::to_string(*iv);
                else if (auto bv = kv.value<bool>()) vstr = *bv ? "1" : "0";
                if (kstr == "source") {
                    entry.source = vstr;
                } else {
                    entry.knobs[kstr] = vstr;
                }
            }
            entries_.push_back(std::move(entry));
        }
        return true;
    } catch (const std::exception& ex) {
        erro_msg = std::string("Falha ao carregar base de perfis TOML '") + path.string() + "': " + ex.what();
        return false;
    }
}

void ProfileDatabase::apply_knobs(const RawEntry& e, RecompOptimizationProfile& out) {
    out.matched_key = e.key;
    out.source = e.source.empty() ? "database" : e.source;

    for (const auto& [k, v] : e.knobs) {
        // Mapeamento Box64
        if (k == "BOX64_DYNAREC_STRONGMEM" || k == "DFD_TSO_MODE") {
            out.tso_mode = parse_int(v, out.tso_mode);
        } else if (k == "BOX64_DYNAREC_SAFEFLAGS" || k == "DFD_SAFE_FLAGS") {
            out.safe_flags = parse_int(v, out.safe_flags);
        } else if (k == "BOX64_DYNAREC_X87DOUBLE" || k == "DFD_X87_PRECISION") {
            out.x87_precision = parse_int(v, out.x87_precision);
        } else if (k == "BOX64_DYNAREC_FASTNAN" || k == "DFD_FAST_NAN") {
            out.fast_nan = parse_bool(v, out.fast_nan);
        } else if (k == "BOX64_DYNAREC_FASTROUND" || k == "DFD_FAST_ROUND") {
            out.fast_round = parse_int(v, out.fast_round);
        } else if (k == "BOX64_SSE_FLUSHTO0" || k == "DFD_SSE_FLUSHTO0") {
            out.sse_flushto0 = parse_bool(v, out.sse_flushto0);
        } else if (k == "BOX64_DYNAREC_DIV0" || k == "DFD_DIV0_CHECKS") {
            out.div0_checks = parse_bool(v, out.div0_checks);
        } else if (k == "BOX64_DYNAREC_ALIGNED_ATOMICS" || k == "DFD_ALIGNED_ATOMICS") {
            out.aligned_atomics = parse_bool(v, out.aligned_atomics);
        } else if (k == "BOX64_MAXCPU" || k == "DFD_MAX_CPU") {
            out.max_cpu = static_cast<uint32_t>(std::max(0, parse_int(v, 0)));
        } else if (k == "BOX64_RDTSC_1GHZ" || k == "DFD_RDTSC_1GHZ") {
            out.rdtsc_1ghz = parse_bool(v, out.rdtsc_1ghz);
        } else if (k == "BOX64_UNITYPLAYER" || k == "FEX_MonoHacks" || k == "DFD_MONO_HACKS") {
            out.mono_hacks = parse_bool(v, out.mono_hacks);
        } else if (k == "BOX64_DYNAREC_VOLATILE_METADATA" || k == "FEX_VolatileMetadata") {
            out.volatile_metadata = parse_bool(v, out.volatile_metadata);
        } else if (k == "FEX_X87ReducedPrecision") {
            // FEX 0 => exige 80-bit (ex.: Assassin's Creed 1 DX9/DX10)
            out.x87_precision = parse_bool(v, true) ? 1 : 3;
        } else if (k == "FEX_TSOEnabled") {
            out.tso_mode = parse_bool(v, false) ? std::max(out.tso_mode, 1) : 0;
        } else if (k == "DFD_PINNED_ARM64_ABI") {
            out.pinned_arm64_abi = parse_bool(v, out.pinned_arm64_abi);
        } else if (k == "DFD_TU_AUTOTUNE") {
            out.tu_autotune = v;
        } else if (k == "DFD_DXVK_UMA_COHERENT") {
            out.dxvk_uma_coherent = parse_bool(v, out.dxvk_uma_coherent);
        } else if (k == "DFD_LUMA_EVERY") {
            out.luma_every = static_cast<uint32_t>(std::max(1, parse_int(v, 16)));
        }
    }
}

RecompOptimizationProfile ProfileDatabase::resolve(const std::string& exe_or_dll_name) const {
    RecompOptimizationProfile out{};
    const std::string base = to_lower_ascii(std::filesystem::path(exe_or_dll_name).filename().string());
    const std::string dll_key = "/" + base;
    const std::string arm64_key = base + ":arm64";

    // 1. Primeiro aplica wildcards (ex.: *setup*, *install*)
    for (const auto& e : entries_) {
        if (e.is_wildcard && wildcard_match(e.key_lower, base)) {
            apply_knobs(e, out);
        }
    }
    // 2. Depois nome exato ou per-DLL (/d3d9.dll)
    for (const auto& e : entries_) {
        if (!e.is_wildcard && (e.key_lower == base || e.key_lower == dll_key)) {
            apply_knobs(e, out);
        }
    }
    // 3. Por fim, secao especifica de ARM64 ([jogo.exe:arm64])
    for (const auto& e : entries_) {
        if (!e.is_wildcard && e.key_lower == arm64_key) {
            apply_knobs(e, out);
        }
    }
    return out;
}

} // namespace dfd
