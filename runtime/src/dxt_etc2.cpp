#include "dfd/rt/dxt_etc2.hpp"

#include <algorithm>
#include <cstring>
#include <thread>
#include <vector>

namespace dfd::rt {

namespace {

inline void unpack_rgb565(uint16_t c, uint8_t& r, uint8_t& g, uint8_t& b) {
    r = static_cast<uint8_t>(((c >> 11) & 31u) * 255u / 31u);
    g = static_cast<uint8_t>(((c >> 5)  & 63u) * 255u / 63u);
    b = static_cast<uint8_t>(( c        & 31u) * 255u / 31u);
}

void decode_dxt1_block(const uint8_t* blk, uint8_t out[16][4], bool allow_alpha) {
    const uint16_t c0 = static_cast<uint16_t>(blk[0] | (blk[1] << 8));
    const uint16_t c1 = static_cast<uint16_t>(blk[2] | (blk[3] << 8));
    uint8_t pal[4][4]{};
    unpack_rgb565(c0, pal[0][0], pal[0][1], pal[0][2]); pal[0][3] = 255;
    unpack_rgb565(c1, pal[1][0], pal[1][1], pal[1][2]); pal[1][3] = 255;

    if (!allow_alpha || c0 > c1) {
        for (int ch = 0; ch < 3; ++ch) {
            pal[2][ch] = static_cast<uint8_t>((2 * pal[0][ch] + pal[1][ch]) / 3);
            pal[3][ch] = static_cast<uint8_t>((pal[0][ch] + 2 * pal[1][ch]) / 3);
        }
        pal[2][3] = 255; pal[3][3] = 255;
    } else {
        for (int ch = 0; ch < 3; ++ch) {
            pal[2][ch] = static_cast<uint8_t>((pal[0][ch] + pal[1][ch]) / 2);
            pal[3][ch] = 0;
        }
        pal[2][3] = 255; pal[3][3] = 0;
    }

    uint32_t idx = 0;
    std::memcpy(&idx, blk + 4, 4);
    for (int i = 0; i < 16; ++i) {
        const uint32_t k = (idx >> (i * 2)) & 3u;
        std::memcpy(out[i], pal[k], 4);
    }
}

void decode_dxt5_alpha(const uint8_t* blk, uint8_t alpha[16]) {
    const uint8_t a0 = blk[0];
    const uint8_t a1 = blk[1];
    uint8_t lut[8];
    lut[0] = a0; lut[1] = a1;
    if (a0 > a1) {
        for (int i = 1; i <= 6; ++i) lut[i + 1] = static_cast<uint8_t>(((7 - i) * a0 + i * a1) / 7);
    } else {
        for (int i = 1; i <= 4; ++i) lut[i + 1] = static_cast<uint8_t>(((5 - i) * a0 + i * a1) / 5);
        lut[6] = 0; lut[7] = 255;
    }
    uint64_t bits = 0;
    for (int i = 0; i < 6; ++i) bits |= static_cast<uint64_t>(blk[2 + i]) << (i * 8);
    for (int i = 0; i < 16; ++i) {
        alpha[i] = lut[(bits >> (i * 3)) & 7u];
    }
}

// Empacota um bloco 4x4 RGBA em bloco ETC1/ETC2 RGB8 (modo individual rapido, 8 bytes big-endian)
void encode_etc2_block_fast(const uint8_t px[16][4], uint8_t out[8]) {
    // Calcula cor media das duas metades (flip=0: esquerda 2x4, direita 2x4)
    uint32_t r0 = 0, g0 = 0, b0 = 0, r1 = 0, g1 = 0, b1 = 0;
    for (int y = 0; y < 4; ++y) {
        for (int x = 0; x < 2; ++x) {
            r0 += px[y * 4 + x][0]; g0 += px[y * 4 + x][1]; b0 += px[y * 4 + x][2];
            r1 += px[y * 4 + (x + 2)][0]; g1 += px[y * 4 + (x + 2)][1]; b1 += px[y * 4 + (x + 2)][2];
        }
    }
    const uint8_t br0 = static_cast<uint8_t>((r0 / 8) >> 4);
    const uint8_t bg0 = static_cast<uint8_t>((g0 / 8) >> 4);
    const uint8_t bb0 = static_cast<uint8_t>((b0 / 8) >> 4);
    const uint8_t br1 = static_cast<uint8_t>((r1 / 8) >> 4);
    const uint8_t bg1 = static_cast<uint8_t>((g1 / 8) >> 4);
    const uint8_t bb1 = static_cast<uint8_t>((b1 / 8) >> 4);

    // Cabecalho ETC1/ETC2 individual (diff=0, flip=0, tabela 2 -> modificadores {-29, -9, +9, +29})
    out[0] = static_cast<uint8_t>((br0 << 4) | br1);
    out[1] = static_cast<uint8_t>((bg0 << 4) | bg1);
    out[2] = static_cast<uint8_t>((bb0 << 4) | bb1);
    out[3] = static_cast<uint8_t>((2u << 5) | (2u << 2));

    static constexpr int kMod[4] = { 9, 29, -9, -29 };
    static constexpr uint8_t kCodeMsb[4] = { 0, 0, 1, 1 };
    static constexpr uint8_t kCodeLsb[4] = { 0, 1, 0, 1 };

    const int base0[3] = { (br0 << 4) | br0, (bg0 << 4) | bg0, (bb0 << 4) | bb0 };
    const int base1[3] = { (br1 << 4) | br1, (bg1 << 4) | bg1, (bb1 << 4) | bb1 };

    uint16_t msb_bits = 0, lsb_bits = 0;
    for (int x = 0; x < 4; ++x) {
        const int* base = (x < 2) ? base0 : base1;
        for (int y = 0; y < 4; ++y) {
            const int bit_pos = x * 4 + y;
            const uint8_t* p = px[y * 4 + x];
            int best_k = 0;
            int best_err = 0x7FFFFFFF;
            for (int k = 0; k < 4; ++k) {
                const int cr = std::clamp(base[0] + kMod[k], 0, 255);
                const int cg = std::clamp(base[1] + kMod[k], 0, 255);
                const int cb = std::clamp(base[2] + kMod[k], 0, 255);
                const int dr = cr - p[0], dg = cg - p[1], db = cb - p[2];
                const int err = dr * dr + dg * dg + db * db;
                if (err < best_err) { best_err = err; best_k = k; }
            }
            if (kCodeMsb[best_k]) msb_bits |= static_cast<uint16_t>(1u << bit_pos);
            if (kCodeLsb[best_k]) lsb_bits |= static_cast<uint16_t>(1u << bit_pos);
        }
    }
    out[4] = static_cast<uint8_t>(msb_bits >> 8);
    out[5] = static_cast<uint8_t>(msb_bits & 0xFFu);
    out[6] = static_cast<uint8_t>(lsb_bits >> 8);
    out[7] = static_cast<uint8_t>(lsb_bits & 0xFFu);
}

} // namespace

void decode_dxt_to_rgba8_mt(const uint8_t* src_blocks,
                            uint8_t* dst_rgba8,
                            uint32_t width,
                            uint32_t height,
                            DxtFormat fmt,
                            uint32_t num_threads) {
    const uint32_t bx_cnt = (width + 3u) / 4u;
    const uint32_t by_cnt = (height + 3u) / 4u;
    const uint32_t block_stride = (fmt == DxtFormat::DXT1) ? 8u : 16u;
    const uint32_t threads = std::clamp<uint32_t>(num_threads, 1u, std::max(1u, by_cnt));

    auto worker = [&](uint32_t y0, uint32_t y1) {
        uint8_t rgba[16][4];
        uint8_t alpha[16];
        for (uint32_t by = y0; by < y1; ++by) {
            for (uint32_t bx = 0; bx < bx_cnt; ++bx) {
                const uint8_t* blk = src_blocks + (by * bx_cnt + bx) * block_stride;
                if (fmt == DxtFormat::DXT1) {
                    decode_dxt1_block(blk, rgba, true);
                } else if (fmt == DxtFormat::DXT3) {
                    decode_dxt1_block(blk + 8, rgba, false);
                    for (int i = 0; i < 16; ++i) {
                        const uint8_t nibble = (i & 1) ? (blk[i / 2] >> 4) : (blk[i / 2] & 0xFu);
                        rgba[i][3] = static_cast<uint8_t>(nibble * 17u);
                    }
                } else {
                    decode_dxt5_alpha(blk, alpha);
                    decode_dxt1_block(blk + 8, rgba, false);
                    for (int i = 0; i < 16; ++i) rgba[i][3] = alpha[i];
                }
                for (uint32_t py = 0; py < 4; ++py) {
                    const uint32_t y = by * 4 + py;
                    if (y >= height) break;
                    for (uint32_t px = 0; px < 4; ++px) {
                        const uint32_t x = bx * 4 + px;
                        if (x >= width) break;
                        std::memcpy(dst_rgba8 + (y * width + x) * 4u, rgba[py * 4 + px], 4);
                    }
                }
            }
        }
    };

    if (threads == 1 || by_cnt < 16) {
        worker(0, by_cnt);
        return;
    }

    std::vector<std::thread> pool;
    pool.reserve(threads);
    const uint32_t rows_per = (by_cnt + threads - 1) / threads;
    for (uint32_t t = 0; t < threads; ++t) {
        const uint32_t y0 = t * rows_per;
        const uint32_t y1 = std::min(by_cnt, y0 + rows_per);
        if (y0 < y1) pool.emplace_back(worker, y0, y1);
    }
    for (auto& th : pool) th.join();
}

void transcode_dxt1_to_etc2_mt(const uint8_t* src_dxt1,
                               uint8_t* dst_etc2,
                               uint32_t width,
                               uint32_t height,
                               uint32_t num_threads) {
    const uint32_t bx_cnt = (width + 3u) / 4u;
    const uint32_t by_cnt = (height + 3u) / 4u;
    const uint32_t total = bx_cnt * by_cnt;
    const uint32_t threads = std::clamp<uint32_t>(num_threads, 1u, std::max(1u, by_cnt));

    auto worker = [&](uint32_t b0, uint32_t b1) {
        uint8_t px[16][4];
        for (uint32_t i = b0; i < b1; ++i) {
            decode_dxt1_block(src_dxt1 + i * 8u, px, false);
            encode_etc2_block_fast(px, dst_etc2 + i * 8u);
        }
    };

    if (threads == 1 || total < 256) {
        worker(0, total);
        return;
    }

    std::vector<std::thread> pool;
    pool.reserve(threads);
    const uint32_t per = (total + threads - 1) / threads;
    for (uint32_t t = 0; t < threads; ++t) {
        const uint32_t b0 = t * per;
        const uint32_t b1 = std::min(total, b0 + per);
        if (b0 < b1) pool.emplace_back(worker, b0, b1);
    }
    for (auto& th : pool) th.join();
}

} // namespace dfd::rt
