#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <unordered_map>
#include <vector>

namespace dfd {

// Perfil consolidado de otimizacao e compatibilidade (mapeia knobs do Box64, FEX-Emu, Winlator-Ludashi e DFDRecomp)
struct RecompOptimizationProfile {
    std::string matched_key;
    std::string source = "default";

    int tso_mode = 0;                 // 0=off (padrao DFDRecomp AOT), 1=SEQ escalar, 2=+SIMD, 3=a cada 3 stores, 4=TSO total
    int safe_flags = 0;               // 0=dead em CALL/RET (C/C++), 1=conservador, 2=preserva sempre (DRM/asm)
    int x87_precision = 1;            // 0=auto f32/f64, 1=double 64-bit (recomendado DX9/Havok), 2=emula CW 24-bit, 3=softfloat 80-bit
    bool fast_nan = true;             // true=ARM64 QNaN nativo, false=x86 -QNaN + src1-wins estrito
    int fast_round = 2;               // 0=exato+MXCSR, 1=rapido sem checagem, 2=0x80000000 exato sem sync MXCSR (FRINTTS)
    bool sse_flushto0 = true;         // sincroniza MXCSR.FZ/DAZ -> FPCR.FZ (evita stalls com denormais)
    bool div0_checks = false;         // gera trap #DE para SEH em divisao por zero / INT_MIN/-1 (jogos Ubisoft)
    bool aligned_atomics = true;      // assume LOCK naturalmente alinhado (ou LSE2 16B granule)
    bool pinned_arm64_abi = true;     // fixa GPRs x86 + cpu* + mem_base em x19..x28 (nunca usa x18 no Android!)
    bool mono_hacks = true;           // forca TSO nos offsets SPSC 0x80/0x84/0xC0/0xC4 da Unity/Mono
    bool volatile_metadata = true;    // usa PE /volatile:metadata para elisao cirurgica de TSO
    bool rdtsc_1ghz = false;          // modo Decima (CLOCK_MONOTONIC 1 GHz em vez de CNTVCT escalado)
    uint32_t max_cpu = 0;             // 0=auto (4 em SoCs 4+4 big.LITTLE, 8 em flagships)
    std::string tu_autotune = "prefer_gmem"; // prefer_gmem (Adreno 610) | profiled (Adreno 640+/7xx/8xx)
    bool dxvk_uma_coherent = true;    // tu_override_uncached_as_cache_coherent=true + deviceLocalConstantBuffers=False
    uint32_t luma_every = 16;         // subamostragem de readback HDR SYSTEMMEM (MGR_LUMA_EVERY)
};

// Carrega databases/game_profiles.toml (267+ perfis Box64 + FEX + DFDRecomp) e resolve o melhor perfil para um executavel/DLL
class ProfileDatabase {
public:
    bool load_from_toml(const std::filesystem::path& path, std::string& erro_msg);
    size_t profile_count() const { return entries_.size(); }

    // Faz busca com precedencia: wildcard (*setup*) < nome exato case-insensitive < override por DLL (/d3d9.dll)
    RecompOptimizationProfile resolve(const std::string& exe_or_dll_name) const;

private:
    struct RawEntry {
        std::string key;
        std::string key_lower;
        std::string source;
        bool is_wildcard = false;
        std::unordered_map<std::string, std::string> knobs;
    };

    static void apply_knobs(const RawEntry& e, RecompOptimizationProfile& out);
    static bool wildcard_match(const std::string& pattern, const std::string& text);

    std::vector<RawEntry> entries_;
};

} // namespace dfd
