#pragma once

#include "dfd/rt/runtime.hpp"

#include <cstdint>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace dfd::rt {

// Alocador de heap guest thread-safe com listas livres segregadas por potencia de 2 (O(1) no caminho quente)
class GuestHeap {
public:
    bool init(GuestMemory& mem, uint32_t heap_va, uint32_t max_bytes);

    uint32_t alloc(uint32_t size, bool zero_init);
    uint32_t realloc(uint32_t ptr, uint32_t new_size, bool zero_init);
    bool free(uint32_t ptr);
    uint32_t block_size(uint32_t ptr) const;

    uint32_t base_va() const { return base_va_; }
    uint32_t used_bytes() const { return bump_va_ - base_va_; }

private:
    static constexpr uint32_t kNumBuckets = 24; // 16 B .. 128 MB

    GuestMemory* mem_ = nullptr;
    uint32_t base_va_ = 0;
    uint32_t end_va_ = 0;
    uint32_t committed_end_va_ = 0;
    uint32_t bump_va_ = 0;

    mutable std::mutex mtx_;
    std::vector<uint32_t> free_lists_[kNumBuckets];
    std::unordered_map<uint32_t, uint32_t> alloc_sizes_; // ptr -> tamanho reservado (bucket ou exato)
};

} // namespace dfd::rt
