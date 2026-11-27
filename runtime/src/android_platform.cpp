#include "dfd/rt/android_platform.hpp"
#include "dfd/rt/env.hpp"

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <sstream>

#if defined(__linux__)
#include <sched.h>
#include <unistd.h>
#endif

#if defined(__ANDROID__) && __ANDROID_API__ >= 33
#include <android/performance_hint.h>
#define DFD_HAS_NDK_ADPF 1
#endif

namespace dfd::rt {

namespace {

#if defined(DFD_HAS_NDK_ADPF)
APerformanceHintSession* g_adpf_session = nullptr;
#endif

uint64_t read_cpu_max_freq(int cpu_id) {
    char path[128]{};
    std::snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d/cpufreq/cpuinfo_max_freq", cpu_id);
    std::ifstream f(path);
    uint64_t freq = 0;
    if (f) f >> freq;
    return freq;
}

} // namespace

CpuTopology AndroidPlatform::detect_cpu_topology() {
    CpuTopology topo{};

    // 1. Le /proc/cpuinfo para checar LSE atomics e part numbers
    std::ifstream cpuinfo("/proc/cpuinfo");
    std::string line;
    int max_cpu = -1;
    while (std::getline(cpuinfo, line)) {
        if (line.rfind("processor", 0) == 0) {
            auto colon = line.find(':');
            if (colon != std::string::npos) {
                int id = std::atoi(line.c_str() + colon + 1);
                if (id > max_cpu) max_cpu = id;
            }
        } else if (line.rfind("Features", 0) == 0 || line.rfind("flags", 0) == 0) {
            if (line.find(" atomics") != std::string::npos) {
                topo.has_lse_atomics = true;
            }
        }
    }

    topo.recommended_variant = topo.has_lse_atomics ? "armv8.2-a+rcpc" : "armv8-a";

    // 2. Classifica nucleos big vs little pela frequencia maxima (sysfs)
    const int ncpus = max_cpu + 1;
    if (ncpus > 0) {
        std::vector<uint64_t> freqs(static_cast<size_t>(ncpus), 0);
        uint64_t min_f = UINT64_MAX, max_f = 0;
        for (int i = 0; i < ncpus; ++i) {
            freqs[static_cast<size_t>(i)] = read_cpu_max_freq(i);
            if (freqs[static_cast<size_t>(i)] > 0) {
                min_f = std::min(min_f, freqs[static_cast<size_t>(i)]);
                max_f = std::max(max_f, freqs[static_cast<size_t>(i)]);
            }
        }
        const uint64_t threshold = (max_f > min_f) ? ((min_f + max_f) / 2) : 0;
        for (int i = 0; i < ncpus; ++i) {
            if (threshold > 0 && freqs[static_cast<size_t>(i)] > threshold) {
                topo.big_cores.push_back(i);
            } else if (threshold > 0) {
                topo.little_cores.push_back(i);
            } else {
                topo.big_cores.push_back(i);
            }
        }
    }
    return topo;
}

bool AndroidPlatform::pin_current_thread(bool big_cores) {
#if defined(__linux__)
    const auto topo = detect_cpu_topology();
    const auto& cores = big_cores ? topo.big_cores : topo.little_cores;
    if (cores.empty()) return false;

    cpu_set_t set;
    CPU_ZERO(&set);
    for (int c : cores) {
        if (c >= 0 && c < CPU_SETSIZE) CPU_SET(c, &set);
    }
    return sched_setaffinity(0, sizeof(set), &set) == 0;
#else
    (void)big_cores;
    return false;
#endif
}

NormalizedPresentParams AndroidPlatform::normalize_d3d9_present(uint32_t guest_w,
                                                                  uint32_t guest_h,
                                                                  bool guest_windowed,
                                                                  uint32_t /*guest_refresh_hz*/) {
    const auto& cfg = RuntimeConfig::get();
    NormalizedPresentParams out{};
    out.guest_requested_fullscreen = !guest_windowed;

    // Quando o usuario escolheu resolucao fixa (ex.: DFD_WIDTH=960, DFD_HEIGHT=540),
    // ou quando o jogo pede fullscreen, sempre normalizamos para DXVK Windowed=TRUE com RefreshRate=0
    // sobre a superficie Android em tela cheia (evita falha de CreateDevice/Reset no modo fullscreen!).
    out.backbuffer_width  = (cfg.width > 0)  ? cfg.width  : (guest_w ? guest_w : 960u);
    out.backbuffer_height = (cfg.height > 0) ? cfg.height : (guest_h ? guest_h : 540u);
    out.dxvk_windowed     = true;
    out.refresh_rate_hz   = 0u;
    out.backbuffer_count  = 2u;
    return out;
}

bool AndroidPlatform::init_adpf_session(uint64_t target_frame_ns) {
#if defined(DFD_HAS_NDK_ADPF)
    APerformanceHintManager* mgr = APerformanceHint_getManager();
    if (!mgr) return false;
    int32_t tid = static_cast<int32_t>(gettid());
    g_adpf_session = APerformanceHint_createSession(mgr, &tid, 1, static_cast<int64_t>(target_frame_ns));
    return g_adpf_session != nullptr;
#else
    (void)target_frame_ns;
    return false;
#endif
}

void AndroidPlatform::report_adpf_frame_duration(uint64_t actual_ns) {
#if defined(DFD_HAS_NDK_ADPF)
    if (g_adpf_session) {
        APerformanceHint_reportActualWorkDuration(g_adpf_session, static_cast<int64_t>(actual_ns));
    }
#else
    (void)actual_ns;
#endif
}

void AndroidPlatform::close_adpf_session() {
#if defined(DFD_HAS_NDK_ADPF)
    if (g_adpf_session) {
        APerformanceHint_closeSession(g_adpf_session);
        g_adpf_session = nullptr;
    }
#endif
}

} // namespace dfd::rt
