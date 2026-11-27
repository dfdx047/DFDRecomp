#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace dfd::rt {

// Topologia de CPU, extensoes ARM64 e erratas de hardware (FEX-Emu + Box64 + Winlator-Ludashi)
struct CpuTopology {
    bool has_lse_atomics = false;          // ARMv8.1 LSE ("atomics"): decide .so v8.2 vs v8.0
    bool has_lse2_uscat = false;           // ARMv8.4 LSE2 ("uscat"): atomicos desalinhados no granulo 16B
    bool has_lrcpc = false;                // ARMv8.3 LRCPC ("lrcpc"): LDAPR
    bool has_lrcpc2 = false;               // ARMv8.4 LRCPC2 ("ilrcpc"): LDAPUR/STLUR
    bool has_flagm = false;                // ARMv8.4 FlagM ("flagm"): CFINV, RMIF, SETF8/16
    bool has_flagm2 = false;               // ARMv8.5 FlagM2 ("flagm2"): AXFLAG, XAFLAG
    bool has_frintts = false;              // ARMv8.5 FRINTTS ("frint"): FRINT32Z/X (FASTROUND=0 em 2 ops!)
    bool has_afp = false;                  // ARMv8.7 AFP ("afp"): FPCR.NEP/AH/FIZ
    bool has_rpres = false;                // ARMv8.7 RPRES ("rpres"): 12-bit FRECPE/FRSQRTE
    bool has_fcma = false;                 // ARMv8.3 FCMA ("fcma"): FCADD para ADDSUBPS/PD
    bool has_sve = false;                  // SVE/SVE2

    // Erratas criticas de SoCs Android (FEX HostFeatures.cpp:407-485)
    bool errata_3877900_no_ldapur = false; // Cortex-X3/X4/X925/V2/V3: LDAPUR executa como LDAR pesado -> usar LDAPR!
    bool errata_oryon_no_dczva = false;    // Qualcomm Oryon (SD 8 Elite): DC ZVA gera stall, RNDRRS falha

    uint32_t cpu_implementer = 0;
    std::vector<uint32_t> cpu_part_numbers;
    std::vector<int> big_cores;            // Nucleos de alto desempenho (ex.: A73 cores 4-7 no SD665 / Mi A3)
    std::vector<int> little_cores;         // Nucleos eficientes (ex.: A53 cores 0-3 no SD665 / Mi A3)
    std::string recommended_variant;       // "armv8.2-a+rcpc" ou "armv8-a"
};

// Politica normalizada de apresentacao D3D9/DXVK (corrige o bug de modo fullscreen vs janela no Android)
struct NormalizedPresentParams {
    uint32_t backbuffer_width = 960;
    uint32_t backbuffer_height = 540;
    bool dxvk_windowed = true;
    bool guest_requested_fullscreen = true;
    uint32_t refresh_rate_hz = 0;
    uint32_t backbuffer_count = 3;
};

class AndroidPlatform {
public:
    static CpuTopology detect_cpu_topology();

    // Fixa a thread atual nos nucleos big (ou little, se big==false) via sched_setaffinity
    static bool pin_current_thread(bool big_cores);

    // Aplica variaveis de ambiente otimizadas de Turnip/Mesa/DXVK para a GPU detectada
    // (inclui tu_override_uncached_as_cache_coherent=true do FEX e prefer_gmem para Adreno 610 do Ludashi!)
    static void apply_turnip_adreno_tuning(const std::string& gpu_name);

    // Leitura sem root do uso real de GPU Adreno via /dev/kgsl-3d0 memstore (padrao Winlator-Ludashi kgsl_busy.c)
    // com fallback para sysfs (/sys/class/kgsl/kgsl-3d0/gpu_busy_percentage). Retorna -1 se indisponivel.
    static int read_adreno_gpu_busy_percent();

    // Normaliza parametros de D3D9 CreateDevice/Reset para funcionar tanto em Fullscreen quanto em Janela
    static NormalizedPresentParams normalize_d3d9_present(uint32_t guest_w,
                                                          uint32_t guest_h,
                                                          bool guest_windowed,
                                                          uint32_t guest_refresh_hz);

    // RDTSC escalado via CNTVCT_EL0 >= 2 GHz (invariante do Box64 core.c:176-214)
    static uint64_t read_scaled_rdtsc();

    // Spin-wait de baixo consumo ARM64 estilo FEX/Box64 (SEVL/WFE em ARM64, pause em x86)
    static void cpu_pause_hint();

    // ADPF dinamico via dlopen("libandroid.so") (padrao Winlator-Ludashi displayx.cpp: funciona em qualquer minSdk)
    static bool init_adpf_session(uint64_t target_frame_ns, const std::vector<int32_t>& tids = {});
    static void report_adpf_frame_duration(uint64_t actual_ns);
    static void update_adpf_target_duration(uint64_t target_frame_ns);
    static void close_adpf_session();
};

} // namespace dfd::rt
