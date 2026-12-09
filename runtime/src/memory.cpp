#include "dfd/rt/runtime.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <iostream>

#if defined(_WIN32)
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace dfd::rt {

namespace {

constexpr uint64_t kFourGiB = 0x100000000ULL;

uint16_t rd_u16(const std::vector<uint8_t>& b, size_t off) {
    return static_cast<uint16_t>(b[off]) | (static_cast<uint16_t>(b[off + 1]) << 8);
}

uint32_t rd_u32(const std::vector<uint8_t>& b, size_t off) {
    return static_cast<uint32_t>(b[off]) |
           (static_cast<uint32_t>(b[off + 1]) << 8) |
           (static_cast<uint32_t>(b[off + 2]) << 16) |
           (static_cast<uint32_t>(b[off + 3]) << 24);
}

uint32_t align_down_page(uint32_t v) { return v & ~0xFFFu; }
uint32_t align_up_page(uint32_t v)   { return (v + 0xFFFu) & ~0xFFFu; }

} // namespace

GuestMemory::~GuestMemory() {
    release();
}

bool GuestMemory::reserve_4gb(std::string& erro_msg) {
    if (base_) return true;

#if defined(_WIN32)
    void* ptr = VirtualAlloc(nullptr, static_cast<SIZE_T>(kFourGiB), MEM_RESERVE, PAGE_NOACCESS);
    if (!ptr) {
        erro_msg = "Falha em VirtualAlloc ao reservar 4 GB para memoria guest.";
        return false;
    }
    base_ = static_cast<uint8_t*>(ptr);
    reserved_size_ = kFourGiB;
#else
    // Reserva 4 GB sem consumir RAM fisica ate que as paginas sejam efetivamente tocadas/commitadas.
    // Tenta hint alinhado a potencia de 2 (0x2000000000, como no JC2) para melhor localidade/TLB.
    void* ptr = mmap(reinterpret_cast<void*>(0x2000000000ULL), static_cast<size_t>(kFourGiB), PROT_NONE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (ptr == MAP_FAILED) {
        ptr = mmap(nullptr, static_cast<size_t>(kFourGiB), PROT_NONE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    }
    if (ptr == MAP_FAILED) {
        erro_msg = "Falha em mmap ao reservar 4 GB de espaco virtual para memoria guest.";
        return false;
    }
    base_ = static_cast<uint8_t*>(ptr);
    reserved_size_ = kFourGiB;
#endif
    return true;
}

void GuestMemory::release() {
    if (!base_) return;
#if defined(_WIN32)
    VirtualFree(base_, 0, MEM_RELEASE);
#else
    munmap(base_, static_cast<size_t>(reserved_size_));
#endif
    base_ = nullptr;
    reserved_size_ = 0;
    committed_regions_.clear();
}

bool GuestMemory::commit_range(uint32_t va, uint32_t size, std::string& erro_msg) {
    if (!base_ && !reserve_4gb(erro_msg)) {
        return false;
    }
    if (size == 0) return true;
    const uint32_t start = align_down_page(va);
    const uint64_t end64 = align_up_page(static_cast<uint32_t>(std::min<uint64_t>(0xFFFFF000ULL, static_cast<uint64_t>(va) + size)));
    const size_t len = static_cast<size_t>(end64 - start);

#if defined(_WIN32)
    if (!VirtualAlloc(base_ + start, len, MEM_COMMIT, PAGE_READWRITE)) {
        erro_msg = "Falha em VirtualAlloc(MEM_COMMIT) na memoria guest.";
        return false;
    }
#else
    if (mprotect(base_ + start, len, PROT_READ | PROT_WRITE) != 0) {
        erro_msg = "Falha em mprotect(PROT_READ|PROT_WRITE) na memoria guest.";
        return false;
    }
#endif
    committed_regions_.push_back(MappedRegion{start, static_cast<uint32_t>(len)});
    return true;
}

uint32_t GuestMemory::alloc_virtual(uint32_t preferred_va, uint32_t size) {
    const uint32_t aligned_size = align_up_page(std::max<uint32_t>(size, 4096u));
    uint32_t va = preferred_va ? align_down_page(preferred_va) : next_alloc_va_;
    if (!preferred_va) {
        next_alloc_va_ += aligned_size + 0x10000u; // guarda de 64 KB entre alocacoes
    }
    std::string erro;
    if (!commit_range(va, aligned_size, erro)) {
        std::cerr << "[DFD-MEM] ERRO ao alocar faixa virtual: " << erro << "\n";
        return 0;
    }
    return va;
}

bool GuestMemory::load_pe32_image(const std::filesystem::path& pe_path,
                                  uint32_t& out_entry_va,
                                  uint32_t& out_image_base,
                                  std::string& erro_msg) {
    if (!reserve_4gb(erro_msg)) return false;

    std::ifstream f(pe_path, std::ios::binary | std::ios::ate);
    if (!f) {
        erro_msg = "Nao foi possivel abrir PE para carregamento no runtime: " + pe_path.string();
        return false;
    }
    const std::streamsize sz = f.tellg();
    if (sz < 0x100) {
        erro_msg = "Arquivo PE invalido/muito pequeno.";
        return false;
    }
    f.seekg(0, std::ios::beg);
    std::vector<uint8_t> raw(static_cast<size_t>(sz));
    if (!f.read(reinterpret_cast<char*>(raw.data()), sz)) {
        erro_msg = "Erro ao ler arquivo PE.";
        return false;
    }

    if (rd_u16(raw, 0) != 0x5A4Du) {
        erro_msg = "Assinatura MZ invalida.";
        return false;
    }
    const uint32_t pe_off = rd_u32(raw, 0x3C);
    if (pe_off + 24 > raw.size() || rd_u32(raw, pe_off) != 0x00004550u) {
        erro_msg = "Assinatura PE invalida.";
        return false;
    }

    const uint16_t num_secs     = rd_u16(raw, pe_off + 6);
    const uint16_t opt_hdr_size = rd_u16(raw, pe_off + 20);
    const size_t   opt_off      = pe_off + 24;
    const uint32_t entry_rva    = rd_u32(raw, opt_off + 16);
    const uint32_t image_base   = rd_u32(raw, opt_off + 28);
    const uint32_t size_image   = rd_u32(raw, opt_off + 56);
    const uint32_t size_headers = rd_u32(raw, opt_off + 60);

    if (!commit_range(image_base, size_image, erro_msg)) return false;

    // Copia cabecalhos PE
    const size_t hdr_copy = std::min<size_t>(size_headers, raw.size());
    std::memcpy(base_ + image_base, raw.data(), hdr_copy);

    // Copia todas as secoes para seus enderecos virtuais originais
    const size_t sec_off = opt_off + opt_hdr_size;
    for (uint16_t i = 0; i < num_secs; ++i) {
        const size_t s = sec_off + static_cast<size_t>(i) * 40;
        const uint32_t vsize = rd_u32(raw, s + 8);
        const uint32_t rva   = rd_u32(raw, s + 12);
        const uint32_t rsize = rd_u32(raw, s + 16);
        const uint32_t roff  = rd_u32(raw, s + 20);
        const uint32_t span  = std::max(vsize, rsize);
        if (span > 0) {
            std::memset(base_ + image_base + rva, 0, span);
        }
        if (rsize > 0 && roff < raw.size()) {
            const size_t to_copy = std::min<size_t>(rsize, raw.size() - roff);
            std::memcpy(base_ + image_base + rva, raw.data() + roff, to_copy);
        }
    }

    // Garante que proximas alocacoes virtuais nao colidam com a imagem
    const uint32_t img_end = align_up_page(image_base + size_image) + 0x100000u;
    if (next_alloc_va_ < img_end) {
        next_alloc_va_ = img_end;
    }

    out_image_base = image_base;
    out_entry_va   = image_base + entry_rva;
    return true;
}

} // namespace dfd::rt
