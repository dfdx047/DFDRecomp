#include "dfd/rt/runtime.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <iostream>

namespace dfd::rt {

Runtime::Runtime() {
    // Indice 0 e reservado para "funcao nao mapeada"
    func_ptrs_.push_back(nullptr);
}

Runtime& Runtime::instance() {
    static Runtime rt;
    return rt;
}

std::string Runtime::canonical_api_key(const std::string& dll_name, const std::string& func_name) {
    std::string dll = dll_name;
    std::transform(dll.begin(), dll.end(), dll.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return dll + "!" + func_name;
}

std::string Runtime::canonical_ordinal_key(const std::string& dll_name, uint16_t ordinal) {
    std::string dll = dll_name;
    std::transform(dll.begin(), dll.end(), dll.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return dll + "!#" + std::to_string(ordinal);
}

void Runtime::init_dispatch_table(uint32_t code_start_va, uint32_t code_size) {
    code_start_va_ = code_start_va;
    code_size_     = code_size;
    flat_index_.assign(code_size, 0u);
    func_ptrs_.clear();
    func_ptrs_.push_back(nullptr);
    overflow_funcs_.clear();
}

void Runtime::register_function(uint32_t va, GuestFunc fn) {
    if (!fn) return;
    const uint32_t off = va - code_start_va_;
    if (off < code_size_) {
        const uint32_t idx = static_cast<uint32_t>(func_ptrs_.size());
        func_ptrs_.push_back(fn);
        flat_index_[off] = idx;
    } else {
        overflow_funcs_[va] = fn;
    }
}

void Runtime::register_imports(const ImportDescriptor* list, size_t count) {
    import_descs_.assign(list, list + count);
    import_resolved_.assign(count, nullptr);
    iat_va_to_import_id_.clear();

    for (size_t i = 0; i < count; ++i) {
        const auto& d = import_descs_[i];
        iat_va_to_import_id_[d.iat_va] = d.id;
        const std::string key = d.by_ordinal
            ? canonical_ordinal_key(d.dll_name, d.ordinal)
            : canonical_api_key(d.dll_name, d.func_name);
        if (auto it = api_registry_.find(key); it != api_registry_.end()) {
            import_resolved_[i] = it->second;
        }
    }
}

void Runtime::register_api(const std::string& dll_name, const std::string& func_name, KernelApiFn fn) {
    const std::string key = canonical_api_key(dll_name, func_name);
    api_registry_[key] = fn;
    // Atualiza tabela ja registrada se aplicavel
    for (size_t i = 0; i < import_descs_.size(); ++i) {
        if (!import_descs_[i].by_ordinal &&
            canonical_api_key(import_descs_[i].dll_name, import_descs_[i].func_name) == key) {
            import_resolved_[i] = fn;
        }
    }
}

void Runtime::register_api_ordinal(const std::string& dll_name, uint16_t ordinal, KernelApiFn fn) {
    const std::string key = canonical_ordinal_key(dll_name, ordinal);
    api_registry_[key] = fn;
    for (size_t i = 0; i < import_descs_.size(); ++i) {
        if (import_descs_[i].by_ordinal &&
            canonical_ordinal_key(import_descs_[i].dll_name, import_descs_[i].ordinal) == key) {
            import_resolved_[i] = fn;
        }
    }
}

void Runtime::patch_iat_thunks(uint8_t* base) {
    if (!base) return;
    for (const auto& d : import_descs_) {
        if (d.iat_va != 0) {
            const uint32_t thunk_va = 0x7F000000u + d.id * 4u;
            std::memcpy(base + d.iat_va, &thunk_va, 4);
        }
    }
}

void Runtime::dispatch_icall(X86Context& ctx, uint8_t* base, uint32_t target_va) {
    const uint32_t slot = (target_va ^ (target_va >> 9)) & 0xFFu;

    // Caminho rapido O(1) para thunks COM sinteticos (0x7E000000..0x7EFFFFFF, ex.: D3D9/Steam/FMOD)
    if ((target_va & 0xFF000000u) == 0x7E000000u && com_dispatch_handler_) {
        if (com_dispatch_handler_(ctx, base, target_va)) {
            return;
        }
    }

    // Caminho rapido O(1) para thunks sinteticos da IAT (ex.: mov esi, [IAT]; call esi)
    if ((target_va & 0xFF000000u) == 0x7F000000u) {
        const uint32_t imp_id = (target_va - 0x7F000000u) >> 2;
        if (imp_id < import_resolved_.size() && import_resolved_[imp_id] != nullptr) {
            KernelApiFn fn = import_resolved_[imp_id];
            ctx.icall_cache[slot] = {target_va, 0, fn};
            fn(ctx, base);
            return;
        }
        dispatch_kernel(ctx, base, imp_id);
        return;
    }

    if (GuestFunc fn = lookup_function(target_va)) {
        ctx.icall_cache[slot] = {target_va, 0, fn};
        fn(ctx, base);
        return;
    }

    // Verifica se o alvo indireto e um thunk sintetico de IAT (ex.: ponteiro obtido via GetProcAddress ou tabela)
    if (auto it = iat_va_to_import_id_.find(target_va); it != iat_va_to_import_id_.end()) {
        dispatch_kernel(ctx, base, it->second);
        return;
    }

    // Fallback Unicorn (se configurado)
    if (fallback_handler_) {
        ++fallback_count_;
        std::fprintf(stderr, "[DFD-FALLBACK] Alvo nao recompilado 0x%08X (chamado de 0x%08X) -> executando via Unicorn; adicione ao TOML!\n",
                     target_va, ctx.eip_atual);
        if (fallback_handler_(ctx, base, target_va)) {
            return;
        }
    }

    ++trap_count_;
    std::fprintf(stderr, "[DFD-ICALL] ERRO: alvo indireto nao mapeado 0x%08X (origem EIP=0x%08X, ESP=0x%08X)\n",
                 target_va, ctx.eip_atual, ctx.esp);
    if (trap_handler_) {
        trap_handler_(ctx, target_va, "x86_icall: destino nao recompilado");
    }
}

void Runtime::dispatch_kernel(X86Context& ctx, uint8_t* base, uint32_t import_id) {
    if (import_id < import_resolved_.size() && import_resolved_[import_id] != nullptr) {
        import_resolved_[import_id](ctx, base);
        return;
    }

    ++missing_api_count_;
    if (import_id < import_descs_.size()) {
        const auto& d = import_descs_[import_id];
        if (d.by_ordinal) {
            std::fprintf(stderr, "[DFD-API] API NAO IMPLEMENTADA: %s!#%u (id=%u, EIP=0x%08X)\n",
                         d.dll_name, d.ordinal, import_id, ctx.eip_atual);
        } else {
            std::fprintf(stderr, "[DFD-API] API NAO IMPLEMENTADA: %s!%s (id=%u, EIP=0x%08X)\n",
                         d.dll_name, d.func_name, import_id, ctx.eip_atual);
        }
    } else {
        std::fprintf(stderr, "[DFD-API] API NAO IMPLEMENTADA: id invalido %u (EIP=0x%08X)\n",
                     import_id, ctx.eip_atual);
    }

    // Nada de stub silencioso: avisa o trap handler se configurado e consome endereco de retorno
    if (trap_handler_) {
        trap_handler_(ctx, ctx.eip_atual, "x86_kernel: API nao implementada");
    }
}

void Runtime::handle_trap(X86Context& ctx, uint32_t eip, const char* text) {
    ++trap_count_;
    std::fprintf(stderr, "[DFD-TRAP] Instrucao nao suportada em 0x%08X: %s\n", eip, text ? text : "<desconhecida>");
    if (trap_handler_) {
        trap_handler_(ctx, eip, text);
    }
}

} // namespace dfd::rt

extern "C" {

DFD_PRESERVE_ALL void x86_icall(dfd::rt::X86Context& ctx, uint8_t* base, uint32_t target) {
    dfd::rt::Runtime::instance().dispatch_icall(ctx, base, target);
}

DFD_PRESERVE_ALL void x86_kernel(dfd::rt::X86Context& ctx, uint8_t* base, uint32_t id) {
    dfd::rt::Runtime::instance().dispatch_kernel(ctx, base, id);
}

void x86_trap(dfd::rt::X86Context& ctx, uint32_t eip, const char* text) {
    dfd::rt::Runtime::instance().handle_trap(ctx, eip, text);
}

} // extern "C"
