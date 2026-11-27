#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace dfd::rt {

// Topologia de CPU detectada a partir de /proc/cpuinfo e /sys/devices/system/cpu
struct CpuTopology {
    bool has_lse_atomics = false;      // Flag "atomics" (ARMv8.1+ LSE): decide .so v8.2 vs v8.0
    std::vector<int> big_cores;        // Nucleos de alto desempenho (ex.: A73 cores 4-7 no SD665 / Mi A3)
    std::vector<int> little_cores;     // Nucleos eficientes (ex.: A53 cores 0-3 no SD665 / Mi A3)
    std::string recommended_variant;   // "armv8.2-a+rcpc" ou "armv8-a"
};

// Politica normalizada de apresentacao D3D9/DXVK (corrige o bug de modo fullscreen vs janela no Android)
struct NormalizedPresentParams {
    uint32_t backbuffer_width = 960;
    uint32_t backbuffer_height = 540;
    bool dxvk_windowed = true;         // No Android/DXVK WSI a swapchain deve ser sempre windowed na superficie full-bleed
    bool guest_requested_fullscreen = true;
    uint32_t refresh_rate_hz = 0;      // 0 quando windowed (evita rejeicao pelo DXVK/Vulkan WSI)
    uint32_t backbuffer_count = 2;
};

class AndroidPlatform {
public:
    static CpuTopology detect_cpu_topology();

    // Fixa a thread atual nos nucleos big (ou little, se big==false) via sched_setaffinity
    static bool pin_current_thread(bool big_cores);

    // Normaliza parametros de D3D9 CreateDevice/Reset para funcionar tanto em Fullscreen quanto em Janela
    static NormalizedPresentParams normalize_d3d9_present(uint32_t guest_w,
                                                          uint32_t guest_h,
                                                          bool guest_windowed,
                                                          uint32_t guest_refresh_hz);

    // ADPF (Android Dynamic Performance Framework — NDK r28 APerformanceHintManager)
    static bool init_adpf_session(uint64_t target_frame_ns);
    static void report_adpf_frame_duration(uint64_t actual_ns);
    static void close_adpf_session();
};

} // namespace dfd::rt
