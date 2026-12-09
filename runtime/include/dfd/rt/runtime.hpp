#pragma once

#include "dfd/rt/context.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <unordered_map>
#include <vector>

namespace dfd::rt {

// Assinatura de um handler HLE de API Win32/kernel
using KernelApiFn = void (*)(X86Context& ctx, uint8_t* base);

// Descritor de um import gerado pelo recompilador
struct ImportDescriptor {
    uint32_t id = 0;
    const char* dll_name = "";
    const char* func_name = "";
    uint16_t ordinal = 0;
    bool by_ordinal = false;
    uint32_t iat_va = 0;
};

// Assinatura de callback de fallback (ex.: Unicorn Engine na Fase 3/5)
using FallbackHandler = bool (*)(X86Context& ctx, uint8_t* base, uint32_t target_va);

// Assinatura de dispatcher COM/vtable sintetico (faixa 0x7E000000..0x7EFFFFFF)
using ComDispatchHandler = bool (*)(X86Context& ctx, uint8_t* base, uint32_t target_va);

// Assinatura de callback de trap (instrucao nao suportada)
using TrapHandler = void (*)(X86Context& ctx, uint32_t eip, const char* text);

// Gerenciador de memoria virtual de 4 GB para o guest x86-32
class GuestMemory {
public:
    GuestMemory() = default;
    ~GuestMemory();

    GuestMemory(const GuestMemory&) = delete;
    GuestMemory& operator=(const GuestMemory&) = delete;

    // Reserva espaco virtual (4 GB em 64-bit, commit sob demanda)
    bool reserve_4gb(std::string& erro_msg);
    void release();

    // Mapeia uma faixa [va, va + size) como legivel/gravavel (alinhada em pagina)
    bool commit_range(uint32_t va, uint32_t size, std::string& erro_msg);

    // Carrega um executavel PE32 diretamente no ImageBase original e retorna EntryPoint VA
    bool load_pe32_image(const std::filesystem::path& pe_path, uint32_t& out_entry_va, uint32_t& out_image_base, std::string& erro_msg);

    // Alocador simples de pilha/heap na memoria virtual
    uint32_t alloc_virtual(uint32_t preferred_va, uint32_t size);

    uint8_t* base() const { return base_; }
    bool is_reserved() const { return base_ != nullptr; }

    struct MappedRegion {
        uint32_t va = 0;
        uint32_t size = 0;
    };
    const std::vector<MappedRegion>& committed_regions() const { return committed_regions_; }

private:
    uint8_t* base_ = nullptr;
    uint64_t reserved_size_ = 0;
    uint32_t next_alloc_va_ = 0x10000000u;
    std::vector<MappedRegion> committed_regions_;
};

// Runtime principal do DFDRecomp (tabela O(1) de dispatch, registro de APIs HLE, traps e fallback)
class Runtime {
public:
    static Runtime& instance();

    // Configura a faixa de codigo para a tabela plana O(1) de dispatch
    void init_dispatch_table(uint32_t code_start_va, uint32_t code_size);

    // Registra uma funcao recompilada na tabela plana O(1)
    void register_function(uint32_t va, GuestFunc fn);

    // Consulta O(1) de funcao recompilada por VA
    GuestFunc lookup_function(uint32_t va) const {
        const uint32_t off = va - code_start_va_;
        if (off < code_size_) {
            const uint32_t idx = flat_index_[off];
            if (idx != 0) {
                return func_ptrs_[idx];
            }
        }
        auto it = overflow_funcs_.find(va);
        return (it != overflow_funcs_.end()) ? it->second : nullptr;
    }

    // Registra descritores de imports gerados pelo recompilador (mapeia ID -> nome DLL/funcao)
    void register_imports(const ImportDescriptor* list, size_t count);

    // Preenche cada slot da IAT na memoria guest com um endereco sintetico de thunk (0x7F000000 + id*4),
    // garantindo que `mov esi, [IAT]; call esi` resolva em O(1) para x86_kernel!
    void patch_iat_thunks(uint8_t* base);

    // Registra implementacao HLE de API Win32 por nome (ex.: RegisterApi("kernel32.dll", "ExitProcess", fn))
    void register_api(const std::string& dll_name, const std::string& func_name, KernelApiFn fn);
    void register_api_ordinal(const std::string& dll_name, uint16_t ordinal, KernelApiFn fn);

    // Despacho chamado pelo codigo gerado
    void dispatch_icall(X86Context& ctx, uint8_t* base, uint32_t target_va);
    void dispatch_kernel(X86Context& ctx, uint8_t* base, uint32_t import_id);
    void handle_trap(X86Context& ctx, uint32_t eip, const char* text);

    void set_fallback_handler(FallbackHandler fn) { fallback_handler_ = fn; }
    void set_com_dispatch_handler(ComDispatchHandler fn) { com_dispatch_handler_ = fn; }
    void set_trap_handler(TrapHandler fn) { trap_handler_ = fn; }

    // Estatisticas de diagnostico
    uint64_t trap_count() const { return trap_count_; }
    uint64_t missing_api_count() const { return missing_api_count_; }
    uint64_t fallback_count() const { return fallback_count_; }
    void reset_stats() { trap_count_ = 0; missing_api_count_ = 0; fallback_count_ = 0; }

    GuestMemory& memory() { return memory_; }

private:
    Runtime();
    static std::string canonical_api_key(const std::string& dll_name, const std::string& func_name);
    static std::string canonical_ordinal_key(const std::string& dll_name, uint16_t ordinal);

    GuestMemory memory_{};

    // Tabela plana O(1): flat_index_[va - code_start_va_] -> indice em func_ptrs_ (0 = nao mapeado)
    uint32_t code_start_va_ = 0;
    uint32_t code_size_ = 0;
    std::vector<uint32_t> flat_index_;
    std::vector<GuestFunc> func_ptrs_;
    std::unordered_map<uint32_t, GuestFunc> overflow_funcs_;

    // Registro de APIs HLE por nome/ordinal e cache O(1) por import_id
    std::unordered_map<std::string, KernelApiFn> api_registry_;
    std::vector<ImportDescriptor> import_descs_;
    std::vector<KernelApiFn> import_resolved_;
    std::unordered_map<uint32_t, uint32_t> iat_va_to_import_id_;

    FallbackHandler fallback_handler_ = nullptr;
    ComDispatchHandler com_dispatch_handler_ = nullptr;
    TrapHandler trap_handler_ = nullptr;

    uint64_t trap_count_ = 0;
    uint64_t missing_api_count_ = 0;
    uint64_t fallback_count_ = 0;
};

// Atalho ergonomico no estilo especificado
inline void RegisterApi(const std::string& dll_name, const std::string& func_name, KernelApiFn fn) {
    Runtime::instance().register_api(dll_name, func_name, fn);
}

} // namespace dfd::rt

// Funcoes C chamadas diretamente pelo codigo C++ gerado pelo recompilador.
// Em Clang AArch64 com DFD_USE_PRESERVE_ALL, evita spills de registradores GPR/NEON nos pontos de icall/kernel.
#if defined(__clang__) && defined(__aarch64__) && defined(DFD_USE_PRESERVE_ALL)
#define DFD_PRESERVE_ALL __attribute__((preserve_all))
#else
#define DFD_PRESERVE_ALL
#endif

extern "C" {
DFD_PRESERVE_ALL void x86_icall(dfd::rt::X86Context& ctx, uint8_t* base, uint32_t target);
DFD_PRESERVE_ALL void x86_kernel(dfd::rt::X86Context& ctx, uint8_t* base, uint32_t id);
void x86_trap(dfd::rt::X86Context& ctx, uint32_t eip, const char* text);
}

// Fast-path inline de ICALL com cache L1 de 256 entradas por thread (evita chamada ao Runtime em >98% dos vtables)
__attribute__((always_inline)) inline void x86_icall_fast(dfd::rt::X86Context& ctx, uint8_t* base, uint32_t target) {
    const uint32_t slot = (target ^ (target >> 9)) & 0xFFu;
    const auto& entry = ctx.icall_cache[slot];
    if (__builtin_expect(entry.va == target && entry.fn != nullptr, 1)) {
        entry.fn(ctx, base);
        return;
    }
    x86_icall(ctx, base, target);
}
