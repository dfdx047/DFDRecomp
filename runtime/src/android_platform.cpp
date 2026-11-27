#include "dfd/rt/android_platform.hpp"
#include "dfd/rt/env.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <unordered_set>

#if defined(__linux__)
#include <dlfcn.h>
#include <fcntl.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace dfd::rt {

namespace {

// Carregamento dinamico do ADPF (APerformanceHintManager) via dlopen/dlsym (Winlator-Ludashi displayx.cpp)
// Funciona a partir do Android 12 (API 31+) sem exigir minSdk 33 em tempo de compilacao!
struct AdpfApi {
    using GetMgrFn = void* (*)();
    using CreateFn = void* (*)(void*, const int32_t*, size_t, int64_t);
    using ReportFn = int (*)(void*, int64_t);
    using UpdateFn = int (*)(void*, int64_t);
    using CloseFn  = void (*)(void*);

    GetMgrFn get_manager = nullptr;
    CreateFn create_session = nullptr;
    ReportFn report_actual = nullptr;
    UpdateFn update_target = nullptr;
    CloseFn  close_session = nullptr;
    void*    session = nullptr;
    bool     probed = false;

    void probe() {
        if (probed) return;
        probed = true;
#if defined(__ANDROID__)
        void* lib = dlopen("libandroid.so", RTLD_NOW | RTLD_LOCAL);
        if (!lib) return;
        get_manager    = reinterpret_cast<GetMgrFn>(dlsym(lib, "APerformanceHint_getManager"));
        create_session = reinterpret_cast<CreateFn>(dlsym(lib, "APerformanceHint_createSession"));
        report_actual  = reinterpret_cast<ReportFn>(dlsym(lib, "APerformanceHint_reportActualWorkDuration"));
        update_target  = reinterpret_cast<UpdateFn>(dlsym(lib, "APerformanceHint_updateTargetWorkDuration"));
        close_session  = reinterpret_cast<CloseFn>(dlsym(lib, "APerformanceHint_closeSession"));
#endif
    }
} g_adpf;

uint64_t read_cpu_max_freq(int cpu_id) {
    char path[128]{};
    std::snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d/cpufreq/cpuinfo_max_freq", cpu_id);
    std::ifstream f(path);
    uint64_t freq = 0;
    if (f) f >> freq;
    return freq;
}

bool has_token(const std::string& line, const char* tok) {
    const std::string padded = " " + line + " ";
    const std::string needle = std::string(" ") + tok + " ";
    return padded.find(needle) != std::string::npos;
}

// Verifica errata ARM 3877900 (FEX HostFeatures.cpp:407-485):
// Cortex-X3 (0xd4e), X4 (0xd82), X925 (0xd85), C1Ultra (0xd8c), C1Premium (0xd90), Neoverse-V2/V3 (0xd4f/0xd84/0xd83)
bool is_errata_3877900_part(uint32_t impl, uint32_t part) {
    if (impl != 0x41u) return false;
    switch (part) {
        case 0xd4eu: case 0xd82u: case 0xd85u: case 0xd8cu:
        case 0xd90u: case 0xd4fu: case 0xd84u: case 0xd83u:
            return true;
        default:
            return false;
    }
}

bool is_qualcomm_oryon_part(uint32_t impl, uint32_t part) {
    return impl == 0x51u && (part == 0x001u || part == 0x002u);
}

#if defined(__linux__) && defined(__aarch64__)
// Monitor KGSL Adreno sem root inspirado no Winlator-Ludashi (app/src/main/cpp/gpuusage/kgsl_busy.c)
struct KgslDeviceGetProperty {
    unsigned int type;
    void* value;
    unsigned int sizebytes;
};
struct KgslShadowProp {
    unsigned long gpuaddr;
    size_t size;
    unsigned int flags;
};
constexpr unsigned long kIoctlKgslGetProp = _IOWR(0x09, 0x2, KgslDeviceGetProperty);
constexpr unsigned int kKgslPropShadow = 0x2u;

struct KgslSampler {
    int fd = -1;
    volatile uint32_t* memstore = nullptr;
    size_t map_size = 0;
    bool initialized = false;
    uint32_t busy_ticks = 0;
    uint32_t total_ticks = 0;

    void init_once() {
        if (initialized) return;
        initialized = true;
        fd = open("/dev/kgsl-3d0", O_RDONLY | O_CLOEXEC);
        if (fd < 0) return;
        KgslShadowProp sp{};
        KgslDeviceGetProperty prop{kKgslPropShadow, &sp, sizeof(sp)};
        if (ioctl(fd, kIoctlKgslGetProp, &prop) == 0 && sp.size >= 64) {
            void* p = mmap(nullptr, sp.size, PROT_READ, MAP_SHARED, fd, static_cast<off_t>(sp.gpuaddr));
            if (p != MAP_FAILED) {
                memstore = static_cast<volatile uint32_t*>(p);
                map_size = sp.size;
                return;
            }
        }
        close(fd);
        fd = -1;
    }

    int sample_percent() {
        init_once();
        if (!memstore) return -1;
        // Memstore KGSL: cada slot de contexto ocupa 32 bytes (word +0 = sop, word +2 = eop);
        // varre ate 64 slots para detectar trabalho ativo em qualquer ringbuffer/contexto Vulkan.
        const size_t slots = std::min<size_t>(map_size / 32u, 64u);
        bool active = false;
        for (size_t i = 0; i < slots; ++i) {
            const uint32_t sop = memstore[i * 8u + 0u];
            const uint32_t eop = memstore[i * 8u + 2u];
            if (sop != eop) { active = true; break; }
        }
        if (active) ++busy_ticks;
        ++total_ticks;
        if (total_ticks >= 32) {
            int pct = static_cast<int>((busy_ticks * 100u) / total_ticks);
            busy_ticks = 0;
            total_ticks = 0;
            return std::clamp(pct, 0, 100);
        }
        return static_cast<int>((busy_ticks * 100u) / std::max(1u, total_ticks));
    }
} g_kgsl;
#endif

} // namespace

CpuTopology AndroidPlatform::detect_cpu_topology() {
    CpuTopology topo{};

    std::ifstream cpuinfo("/proc/cpuinfo");
    std::string line;
    int max_cpu = -1;
    uint32_t cur_impl = 0;
    std::unordered_set<uint32_t> seen_parts;

    while (std::getline(cpuinfo, line)) {
        if (line.rfind("processor", 0) == 0) {
            auto colon = line.find(':');
            if (colon != std::string::npos) {
                int id = std::atoi(line.c_str() + colon + 1);
                if (id > max_cpu) max_cpu = id;
            }
        } else if (line.rfind("CPU implementer", 0) == 0) {
            auto colon = line.find(':');
            if (colon != std::string::npos) {
                cur_impl = static_cast<uint32_t>(std::strtoul(line.c_str() + colon + 1, nullptr, 0));
                if (topo.cpu_implementer == 0) topo.cpu_implementer = cur_impl;
            }
        } else if (line.rfind("CPU part", 0) == 0) {
            auto colon = line.find(':');
            if (colon != std::string::npos) {
                uint32_t part = static_cast<uint32_t>(std::strtoul(line.c_str() + colon + 1, nullptr, 0));
                if (seen_parts.insert(part).second) {
                    topo.cpu_part_numbers.push_back(part);
                }
                if (is_errata_3877900_part(cur_impl, part)) topo.errata_3877900_no_ldapur = true;
                if (is_qualcomm_oryon_part(cur_impl, part)) topo.errata_oryon_no_dczva = true;
            }
        } else if (line.rfind("Features", 0) == 0 || line.rfind("flags", 0) == 0) {
            if (has_token(line, "atomics")) topo.has_lse_atomics = true;
            if (has_token(line, "uscat"))   topo.has_lse2_uscat = true;
            if (has_token(line, "lrcpc"))   topo.has_lrcpc = true;
            if (has_token(line, "ilrcpc"))  topo.has_lrcpc2 = true;
            if (has_token(line, "flagm"))   topo.has_flagm = true;
            if (has_token(line, "flagm2"))  topo.has_flagm2 = true;
            if (has_token(line, "frint"))   topo.has_frintts = true;
            if (has_token(line, "afp"))     topo.has_afp = true;
            if (has_token(line, "rpres"))   topo.has_rpres = true;
            if (has_token(line, "fcma"))    topo.has_fcma = true;
            if (has_token(line, "sve"))     topo.has_sve = true;
        }
    }

    if (topo.errata_3877900_no_ldapur) {
        // Errata ARM 3877900: desabilita uso de LDAPUR (LRCPC2)
        topo.has_lrcpc2 = false;
    }

    topo.recommended_variant = topo.has_lse_atomics ? "armv8.2-a+rcpc" : "armv8-a";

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

void AndroidPlatform::apply_turnip_adreno_tuning(const std::string& gpu_name) {
#if defined(__linux__)
    const auto& cfg = RuntimeConfig::get();
    if (!cfg.use_turnip) return;

    // 1. Correcao critica do FEX-Emu para Adreno UMA (evita stalls em LDAPR/STLR sobre buffers GPU sem cache)
    setenv("tu_override_uncached_as_cache_coherent", "true", 0);

    // 2. Cache persistente de shaders Mesa/Turnip em arquivo unico (Winlator-Ludashi)
    setenv("MESA_SHADER_CACHE_DISABLE", "false", 0);
    setenv("MESA_SHADER_CACHE_MAX_SIZE", "512MB", 0);
    setenv("MESA_DISK_CACHE_SINGLE_FILE", "1", 0);

    // 3. Perfil Adreno validado no Mi A3 (SD665 / Adreno 610):
    //    NAO forcar TU_AUTOTUNE_ALGO=prefer_gmem nem FD_DEV_FEATURES=has_early_preamble=1 na Adreno 610
    //    (GMEM de 256 KB gera excesso de tiles/resolves em MRT deferred e degradou Present de 0,14-12,5 ms -> 30-36 ms).
    const bool is_adreno_610 = (gpu_name.find("610") != std::string::npos || gpu_name.find("FD610") != std::string::npos);
    setenv("TU_DEBUG", "noconform", 0);
    if (!cfg.tu_autotune.empty()) {
        setenv("TU_AUTOTUNE_ALGO", cfg.tu_autotune.c_str(), 0);
    } else if (!is_adreno_610) {
        setenv("TU_AUTOTUNE_ALGO", "profiled", 0);
    }
#else
    (void)gpu_name;
#endif
}

int AndroidPlatform::read_adreno_gpu_busy_percent() {
#if defined(__linux__)
    // 1. Tenta sysfs primeiro (quando permitido pelo SELinux)
    {
        std::ifstream f("/sys/class/kgsl/kgsl-3d0/gpu_busy_percentage");
        int pct = -1;
        if (f >> pct && pct >= 0 && pct <= 100) return pct;
    }
    // 2. Fallback sem root via /dev/kgsl-3d0 memstore (Winlator-Ludashi kgsl_busy.c)
#if defined(__aarch64__)
    return g_kgsl.sample_percent();
#else
    return -1;
#endif
#else
    return -1;
#endif
}

NormalizedPresentParams AndroidPlatform::normalize_d3d9_present(uint32_t guest_w,
                                                                  uint32_t guest_h,
                                                                  bool guest_windowed,
                                                                  uint32_t /*guest_refresh_hz*/) {
    const auto& cfg = RuntimeConfig::get();
    NormalizedPresentParams out{};
    out.guest_requested_fullscreen = !guest_windowed;
    out.backbuffer_width  = (cfg.width > 0)  ? cfg.width  : (guest_w ? guest_w : 960u);
    out.backbuffer_height = (cfg.height > 0) ? cfg.height : (guest_h ? guest_h : 540u);
    out.dxvk_windowed     = true;
    out.refresh_rate_hz   = 0u;
    out.backbuffer_count  = 3u;
    return out;
}

uint64_t AndroidPlatform::read_scaled_rdtsc() {
#if defined(__aarch64__)
    // Escala CNTVCT_EL0 (19.2 MHz no Snapdragon -> << 7 = 2.4576 GHz, invariante Box64 >= 2 GHz)
    static uint32_t shift = []() -> uint32_t {
        uint64_t freq = 0;
        asm volatile("mrs %0, cntfrq_el0" : "=r"(freq));
        if (freq == 0) return 0u;
        uint32_t s = 0;
        while ((freq << s) < 2000000000ull && s < 16u) ++s;
        return s;
    }();
    uint64_t cnt = 0;
    asm volatile("mrs %0, cntvct_el0" : "=r"(cnt));
    return cnt << shift;
#else
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count());
#endif
}

void AndroidPlatform::cpu_pause_hint() {
#if defined(__aarch64__)
    asm volatile("yield" ::: "memory");
#elif defined(__x86_64__) || defined(__i386__)
    asm volatile("pause" ::: "memory");
#endif
}

bool AndroidPlatform::init_adpf_session(uint64_t target_frame_ns, const std::vector<int32_t>& tids) {
#if defined(__ANDROID__)
    g_adpf.probe();
    if (!g_adpf.get_manager || !g_adpf.create_session) return false;
    void* mgr = g_adpf.get_manager();
    if (!mgr) return false;
    std::vector<int32_t> list = tids;
    if (list.empty()) {
        list.push_back(static_cast<int32_t>(syscall(SYS_gettid)));
    }
    g_adpf.session = g_adpf.create_session(mgr, list.data(), list.size(), static_cast<int64_t>(target_frame_ns));
    return g_adpf.session != nullptr;
#else
    (void)target_frame_ns;
    (void)tids;
    return false;
#endif
}

void AndroidPlatform::report_adpf_frame_duration(uint64_t actual_ns) {
#if defined(__ANDROID__)
    if (g_adpf.session && g_adpf.report_actual) {
        g_adpf.report_actual(g_adpf.session, static_cast<int64_t>(actual_ns));
    }
#else
    (void)actual_ns;
#endif
}

void AndroidPlatform::update_adpf_target_duration(uint64_t target_frame_ns) {
#if defined(__ANDROID__)
    if (g_adpf.session && g_adpf.update_target) {
        g_adpf.update_target(g_adpf.session, static_cast<int64_t>(target_frame_ns));
    }
#else
    (void)target_frame_ns;
#endif
}

void AndroidPlatform::close_adpf_session() {
#if defined(__ANDROID__)
    if (g_adpf.session && g_adpf.close_session) {
        g_adpf.close_session(g_adpf.session);
        g_adpf.session = nullptr;
    }
#endif
}

} // namespace dfd::rt
