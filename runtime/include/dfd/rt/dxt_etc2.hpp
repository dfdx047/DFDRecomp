#pragma once

#include <cstdint>
#include <cstddef>

namespace dfd::rt {

// Conversao paralela em threads de texturas DXT1/DXT3/DXT5 -> RGBA8 ou ETC2 (para GPUs Mali sem BCn)
enum class DxtFormat : uint32_t {
    DXT1 = 1,
    DXT3 = 3,
    DXT5 = 5,
};

// Decodifica DXT1/DXT3/DXT5 para RGBA8 em paralelo usando `num_threads` threads
void decode_dxt_to_rgba8_mt(const uint8_t* src_blocks,
                            uint8_t* dst_rgba8,
                            uint32_t width,
                            uint32_t height,
                            DxtFormat fmt,
                            uint32_t num_threads = 2);

// Transcodifica DXT1 -> ETC2 RGB8 (blocos 4x4 de 8 bytes) em paralelo para GPUs sem BCn (Mali)
void transcode_dxt1_to_etc2_mt(const uint8_t* src_dxt1,
                               uint8_t* dst_etc2,
                               uint32_t width,
                               uint32_t height,
                               uint32_t num_threads = 2);

} // namespace dfd::rt
