#include "dfd/rt/heap.hpp"

#include <algorithm>
#include <bit>
#include <cstring>

namespace dfd::rt {

namespace {

uint32_t size_to_bucket(uint32_t sz, uint32_t& out_bucket_bytes) {
    uint32_t clamped = std::max<uint32_t>(sz, 16u);
    uint32_t pow2 = std::bit_ceil(clamped);
    uint32_t idx = static_cast<uint32_t>(std::countr_zero(pow2)) - 4u; // 16 -> 0
    out_bucket_bytes = pow2;
    return idx;
}

} // namespace

bool GuestHeap::init(GuestMemory& mem, uint32_t heap_va, uint32_t max_bytes) {
    std::lock_guard<std::mutex> lk(mtx_);
    mem_ = &mem;
    base_va_ = heap_va;
    end_va_ = heap_va + max_bytes;
    bump_va_ = heap_va;
    committed_end_va_ = heap_va;
    for (auto& fl : free_lists_) fl.clear();
    alloc_sizes_.clear();

    // Commita bloco inicial de 4 MB
    std::string erro;
    const uint32_t init_commit = std::min<uint32_t>(max_bytes, 4u * 1024u * 1024u);
    if (!mem_->commit_range(base_va_, init_commit, erro)) {
        return false;
    }
    committed_end_va_ = base_va_ + init_commit;
    return true;
}

uint32_t GuestHeap::alloc(uint32_t size, bool zero_init) {
    std::lock_guard<std::mutex> lk(mtx_);
    if (!mem_ || !mem_->base()) return 0;

    uint32_t bucket_bytes = 0;
    const uint32_t bidx = size_to_bucket(size, bucket_bytes);

    if (bidx < kNumBuckets && !free_lists_[bidx].empty()) {
        const uint32_t ptr = free_lists_[bidx].back();
        free_lists_[bidx].pop_back();
        alloc_sizes_[ptr] = bucket_bytes;
        if (zero_init && size > 0) {
            std::memset(mem_->base() + ptr, 0, size);
        }
        return ptr;
    }

    const uint32_t alloc_bytes = (bidx < kNumBuckets) ? bucket_bytes : ((size + 15u) & ~15u);
    const uint32_t aligned = (bump_va_ + 15u) & ~15u;
    if (static_cast<uint64_t>(aligned) + alloc_bytes > end_va_) {
        return 0;
    }

    if (aligned + alloc_bytes > committed_end_va_) {
        const uint32_t need = (aligned + alloc_bytes) - committed_end_va_;
        const uint32_t grow = std::max<uint32_t>(need, 4u * 1024u * 1024u);
        const uint32_t capped = std::min<uint32_t>(grow, end_va_ - committed_end_va_);
        std::string erro;
        if (!mem_->commit_range(committed_end_va_, capped, erro)) {
            return 0;
        }
        committed_end_va_ += capped;
    }

    bump_va_ = aligned + alloc_bytes;
    alloc_sizes_[aligned] = alloc_bytes;
    if (zero_init && size > 0) {
        std::memset(mem_->base() + aligned, 0, size);
    }
    return aligned;
}

uint32_t GuestHeap::realloc(uint32_t ptr, uint32_t new_size, bool zero_init) {
    if (ptr == 0) return alloc(new_size, zero_init);
    uint32_t old_sz = block_size(ptr);
    if (old_sz == 0) return 0;
    if (new_size <= old_sz) return ptr;

    const uint32_t np = alloc(new_size, zero_init);
    if (!np) return 0;
    std::memcpy(mem_->base() + np, mem_->base() + ptr, old_sz);
    free(ptr);
    return np;
}

bool GuestHeap::free(uint32_t ptr) {
    if (ptr == 0) return true;
    std::lock_guard<std::mutex> lk(mtx_);
    auto it = alloc_sizes_.find(ptr);
    if (it == alloc_sizes_.end()) return false;
    const uint32_t sz = it->second;
    alloc_sizes_.erase(it);

    uint32_t bucket_bytes = 0;
    const uint32_t bidx = size_to_bucket(sz, bucket_bytes);
    if (bidx < kNumBuckets && sz == bucket_bytes) {
        free_lists_[bidx].push_back(ptr);
    }
    return true;
}

uint32_t GuestHeap::block_size(uint32_t ptr) const {
    std::lock_guard<std::mutex> lk(mtx_);
    auto it = alloc_sizes_.find(ptr);
    return (it != alloc_sizes_.end()) ? it->second : 0u;
}

} // namespace dfd::rt
