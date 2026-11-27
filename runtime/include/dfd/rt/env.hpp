#pragma once

#include <cstdint>
#include <filesystem>
#include <string>

namespace dfd::rt {

// Configuracao controlada por variaveis de ambiente DFD_* (usada em PC e Android)
struct RuntimeConfig {
    std::filesystem::path game_dir;       // DFD_GAME_DIR: pasta raiz do jogo (para redirecionar C:\...)
    std::filesystem::path save_dir;       // DFD_SAVE_DIR: pasta de saves/Documents
    uint32_t width = 960;                 // DFD_WIDTH (ex.: 960x540 = 540p fixo para Mi A3)
    uint32_t height = 540;                // DFD_HEIGHT
    uint32_t fps_limit = 60;              // DFD_FPS_LIMIT (0 = ilimitado)
    bool dynamic_res = false;             // DFD_DYNAMIC_RES (desligado por padrao: resolucao fixa)
    bool fullscreen = true;               // DFD_FULLSCREEN (normaliza CreateDevice/Reset no Android)
    bool fps_overlay = true;              // DFD_FPS_OVERLAY
    bool use_turnip = true;               // DFD_USE_TURNIP
    uint32_t worker_threads = 4;          // DFD_THREADS
    uint32_t dxt_threads = 2;             // DFD_DXT_THREADS (conversao DXT->ETC2/RGBA8 em threads)
    int log_level = 1;                    // DFD_LOG_LEVEL (0=erro, 1=info, 2=debug, 3=trace)
    bool log_api_calls = false;           // DFD_LOG_API
    bool log_fallbacks = true;            // DFD_LOG_FALLBACK
    std::string log_file;                 // DFD_LOG_FILE

    static const RuntimeConfig& get();
    static void reload_from_env();
};

} // namespace dfd::rt
