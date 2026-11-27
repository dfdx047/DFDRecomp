#include "dfd/rt/env.hpp"

#include <cstdlib>

namespace dfd::rt {

namespace {

RuntimeConfig g_cfg{};
bool g_loaded = false;

std::string env_str(const char* name, const char* def_val) {
    const char* v = std::getenv(name);
    return (v && *v) ? std::string(v) : std::string(def_val);
}

uint32_t env_u32(const char* name, uint32_t def_val) {
    const char* v = std::getenv(name);
    if (!v || !*v) return def_val;
    try {
        return static_cast<uint32_t>(std::stoul(v, nullptr, 0));
    } catch (...) {
        return def_val;
    }
}

bool env_bool(const char* name, bool def_val) {
    const char* v = std::getenv(name);
    if (!v || !*v) return def_val;
    if (v[0] == '0' || v[0] == 'f' || v[0] == 'F' || v[0] == 'n' || v[0] == 'N') return false;
    return true;
}

} // namespace

void RuntimeConfig::reload_from_env() {
    g_cfg = RuntimeConfig{};
    g_cfg.game_dir       = env_str("DFD_GAME_DIR", ".");
    g_cfg.save_dir       = env_str("DFD_SAVE_DIR", (g_cfg.game_dir / "saves").string().c_str());
    g_cfg.width          = env_u32("DFD_WIDTH", 960u);
    g_cfg.height         = env_u32("DFD_HEIGHT", 540u);
    g_cfg.fps_limit      = env_u32("DFD_FPS_LIMIT", 60u);
    g_cfg.dynamic_res    = env_bool("DFD_DYNAMIC_RES", false);
    g_cfg.fullscreen     = env_bool("DFD_FULLSCREEN", true);
    g_cfg.fps_overlay    = env_bool("DFD_FPS_OVERLAY", true);
    g_cfg.use_turnip     = env_bool("DFD_USE_TURNIP", true);
    g_cfg.worker_threads = env_u32("DFD_THREADS", 4u);
    g_cfg.max_guest_cpus = env_u32("DFD_MAX_CPU", 4u);
    g_cfg.dxt_threads    = env_u32("DFD_DXT_THREADS", 2u);
    g_cfg.tso_mode       = static_cast<int>(env_u32("DFD_TSO_MODE", 0u));
    g_cfg.x87_precision  = static_cast<int>(env_u32("DFD_X87_PRECISION", 1u));
    g_cfg.fast_round     = static_cast<int>(env_u32("DFD_FAST_ROUND", 2u));
    g_cfg.fast_nan       = env_bool("DFD_FAST_NAN", true);
    g_cfg.sse_flushto0   = env_bool("DFD_SSE_FLUSHTO0", true);
    g_cfg.enable_adpf    = env_bool("DFD_ADPF", true);
    g_cfg.gpu_turbo      = env_bool("DFD_GPU_TURBO", false);
    g_cfg.dxvk_fi        = env_bool("DFD_DXVK_FI", false);
    g_cfg.dxvk_fi_quality= static_cast<int>(env_u32("DFD_DXVK_FI_QUALITY", 0u));
    g_cfg.tu_autotune    = env_str("DFD_TU_AUTOTUNE", "");
    g_cfg.log_level      = static_cast<int>(env_u32("DFD_LOG_LEVEL", 1u));
    g_cfg.log_api_calls  = env_bool("DFD_LOG_API", false);
    g_cfg.log_fallbacks  = env_bool("DFD_LOG_FALLBACK", true);
    g_cfg.log_file       = env_str("DFD_LOG_FILE", "");
    g_loaded = true;
}

const RuntimeConfig& RuntimeConfig::get() {
    if (!g_loaded) reload_from_env();
    return g_cfg;
}

} // namespace dfd::rt
