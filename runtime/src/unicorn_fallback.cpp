#include "dfd/rt/unicorn_fallback.hpp"
#include "dfd/rt/ops.hpp"

#include <unicorn/unicorn.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <sstream>
#include <unordered_set>

namespace dfd::rt {

namespace {

std::mutex g_uni_mutex;
std::vector<GuestMemRegion> g_fallback_regions;
std::unordered_set<uint32_t> g_fallback_vas_set;

// Converte IEEE-754 double (64-bit) para x87 80-bit extended (10 bytes little-endian) para gravar no Unicorn
void double_to_fp80(double d, uint8_t out[10]) {
    std::memset(out, 0, 10);
    uint64_t bits = 0;
    std::memcpy(&bits, &d, 8);
    const uint16_t sign = static_cast<uint16_t>((bits >> 63) & 1u);
    const uint32_t exp64 = static_cast<uint32_t>((bits >> 52) & 0x7FFu);
    const uint64_t frac64 = bits & 0x000FFFFFFFFFFFFFULL;

    uint16_t exp80 = 0;
    uint64_t mant80 = 0;
    if (exp64 == 0) {
        if (frac64 == 0) {
            exp80 = 0;
            mant80 = 0;
        } else {
            // Subnormal double -> normalizado em 80-bit
            int shift = 0;
            uint64_t f = frac64;
            while ((f & (1ULL << 52)) == 0) {
                f <<= 1;
                ++shift;
            }
            exp80 = static_cast<uint16_t>(16383 - 1022 - shift);
            mant80 = f << 11;
        }
    } else if (exp64 == 0x7FFu) {
        exp80 = 0x7FFFu;
        mant80 = (1ULL << 63) | (frac64 << 11);
    } else {
        exp80 = static_cast<uint16_t>(exp64 - 1023 + 16383);
        mant80 = (1ULL << 63) | (frac64 << 11);
    }
    const uint16_t sign_exp = static_cast<uint16_t>((sign << 15) | (exp80 & 0x7FFFu));
    std::memcpy(out + 0, &mant80, 8);
    std::memcpy(out + 8, &sign_exp, 2);
}

// Converte x87 80-bit extended (10 bytes little-endian) lido do Unicorn para IEEE-754 double
double fp80_to_double(const uint8_t in[10]) {
    uint64_t mant80 = 0;
    uint16_t sign_exp = 0;
    std::memcpy(&mant80, in + 0, 8);
    std::memcpy(&sign_exp, in + 8, 2);

    const uint64_t sign = static_cast<uint64_t>((sign_exp >> 15) & 1u);
    const int32_t exp80 = static_cast<int32_t>(sign_exp & 0x7FFFu);

    if (exp80 == 0 && mant80 == 0) {
        uint64_t z = sign << 63;
        double d = 0.0;
        std::memcpy(&d, &z, 8);
        return d;
    }
    if (exp80 == 0x7FFF) {
        const uint64_t frac = (mant80 & 0x7FFFFFFFFFFFFFFFULL) >> 11;
        uint64_t bits = (sign << 63) | (0x7FFULL << 52) | frac;
        if ((mant80 & 0x7FFFFFFFFFFFFFFFULL) != 0 && frac == 0) bits |= 1ULL; // preserva NaN
        double d = 0.0;
        std::memcpy(&d, &bits, 8);
        return d;
    }

    const int32_t unbiased = exp80 - 16383;
    const double val = std::ldexp(static_cast<double>(mant80), unbiased - 63);
    return sign ? -val : val;
}

void write_ctx_to_unicorn(uc_engine* uc, const X86Context& ctx) {
    uc_reg_write(uc, UC_X86_REG_EAX, &ctx.eax);
    uc_reg_write(uc, UC_X86_REG_ECX, &ctx.ecx);
    uc_reg_write(uc, UC_X86_REG_EDX, &ctx.edx);
    uc_reg_write(uc, UC_X86_REG_EBX, &ctx.ebx);
    uc_reg_write(uc, UC_X86_REG_ESP, &ctx.esp);
    uc_reg_write(uc, UC_X86_REG_EBP, &ctx.ebp);
    uc_reg_write(uc, UC_X86_REG_ESI, &ctx.esi);
    uc_reg_write(uc, UC_X86_REG_EDI, &ctx.edi);

    uint32_t eflags = pack_eflags(ctx.cf, ctx.pf, ctx.af, ctx.zf, ctx.sf, ctx.of, ctx.df);
    uc_reg_write(uc, UC_X86_REG_EFLAGS, &eflags);
    uc_reg_write(uc, UC_X86_REG_MXCSR, &ctx.mxcsr);

    if (ctx.fs_base != 0) {
        // Em Unicorn x86-32, configurar GDTR exige descritores flat validos para CS/DS/ES/SS + FS
        constexpr uint32_t kGdtVa = 0xFFFF0000u;
        uint64_t gdt[8]{};
        auto make_desc = [](uint32_t base, uint8_t access) {
            uint64_t d = 0x00CF00000000FFFFULL | (static_cast<uint64_t>(access) << 40);
            d |= (static_cast<uint64_t>(base) & 0x00FFFFFFULL) << 16;
            d |= (static_cast<uint64_t>(base) & 0xFF000000ULL) << 32;
            return d;
        };
        gdt[1] = make_desc(0u, 0x9Au);          // CS flat (0x08)
        gdt[2] = make_desc(0u, 0x92u);          // DS/ES/SS flat (0x10)
        gdt[7] = make_desc(ctx.fs_base, 0x92u); // FS -> TIB/TEB (0x38)
        uc_mem_map(uc, kGdtVa, 0x1000u, UC_PROT_READ | UC_PROT_WRITE);
        uc_mem_write(uc, kGdtVa, gdt, sizeof(gdt));
        uc_x86_mmr gdtr{};
        gdtr.base  = kGdtVa;
        gdtr.limit = sizeof(gdt) - 1;
        uc_reg_write(uc, UC_X86_REG_GDTR, &gdtr);
        uint16_t cs_sel = 0x08u, ds_sel = 0x10u, fs_sel = 0x38u;
        uc_reg_write(uc, UC_X86_REG_CS, &cs_sel);
        uc_reg_write(uc, UC_X86_REG_DS, &ds_sel);
        uc_reg_write(uc, UC_X86_REG_ES, &ds_sel);
        uc_reg_write(uc, UC_X86_REG_SS, &ds_sel);
        uc_reg_write(uc, UC_X86_REG_FS, &fs_sel);
    }

    static const int kXmmRegs[8] = {
        UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3,
        UC_X86_REG_XMM4, UC_X86_REG_XMM5, UC_X86_REG_XMM6, UC_X86_REG_XMM7
    };
    for (int i = 0; i < 8; ++i) {
        uc_reg_write(uc, kXmmRegs[i], ctx.xmm[i].u8);
    }

    uint16_t fpcw = ctx.x87.cw;
    uint16_t fpsw = static_cast<uint16_t>((ctx.x87.sw & ~0x3800u) | ((static_cast<uint16_t>(ctx.x87.top) & 7u) << 11));
    uint16_t fptw = ctx.x87.tw;
    uc_reg_write(uc, UC_X86_REG_FPCW, &fpcw);
    uc_reg_write(uc, UC_X86_REG_FPSW, &fpsw);
    uc_reg_write(uc, UC_X86_REG_FPTAG, &fptw);

    static const int kFpRegs[8] = {
        UC_X86_REG_FP0, UC_X86_REG_FP1, UC_X86_REG_FP2, UC_X86_REG_FP3,
        UC_X86_REG_FP4, UC_X86_REG_FP5, UC_X86_REG_FP6, UC_X86_REG_FP7
    };
    for (int i = 0; i < 8; ++i) {
        uint8_t fp80[10];
        double_to_fp80(ctx.x87.st[i], fp80);
        uc_reg_write(uc, kFpRegs[i], fp80);
    }
}

void read_ctx_from_unicorn(uc_engine* uc, X86Context& ctx) {
    uc_reg_read(uc, UC_X86_REG_EAX, &ctx.eax);
    uc_reg_read(uc, UC_X86_REG_ECX, &ctx.ecx);
    uc_reg_read(uc, UC_X86_REG_EDX, &ctx.edx);
    uc_reg_read(uc, UC_X86_REG_EBX, &ctx.ebx);
    uc_reg_read(uc, UC_X86_REG_ESP, &ctx.esp);
    uc_reg_read(uc, UC_X86_REG_EBP, &ctx.ebp);
    uc_reg_read(uc, UC_X86_REG_ESI, &ctx.esi);
    uc_reg_read(uc, UC_X86_REG_EDI, &ctx.edi);
    uc_reg_read(uc, UC_X86_REG_EIP, &ctx.eip_atual);

    uint32_t eflags = 0;
    uc_reg_read(uc, UC_X86_REG_EFLAGS, &eflags);
    unpack_eflags(eflags, ctx.cf, ctx.pf, ctx.af, ctx.zf, ctx.sf, ctx.of, ctx.df);
    uc_reg_read(uc, UC_X86_REG_MXCSR, &ctx.mxcsr);

    static const int kXmmRegs[8] = {
        UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3,
        UC_X86_REG_XMM4, UC_X86_REG_XMM5, UC_X86_REG_XMM6, UC_X86_REG_XMM7
    };
    for (int i = 0; i < 8; ++i) {
        uc_reg_read(uc, kXmmRegs[i], ctx.xmm[i].u8);
    }

    uint16_t fpcw = 0, fpsw = 0, fptw = 0;
    uc_reg_read(uc, UC_X86_REG_FPCW, &fpcw);
    uc_reg_read(uc, UC_X86_REG_FPSW, &fpsw);
    uc_reg_read(uc, UC_X86_REG_FPTAG, &fptw);
    ctx.x87.cw  = fpcw;
    ctx.x87.sw  = fpsw;
    ctx.x87.tw  = fptw;
    ctx.x87.top = static_cast<uint8_t>((fpsw >> 11) & 7u);

    static const int kFpRegs[8] = {
        UC_X86_REG_FP0, UC_X86_REG_FP1, UC_X86_REG_FP2, UC_X86_REG_FP3,
        UC_X86_REG_FP4, UC_X86_REG_FP5, UC_X86_REG_FP6, UC_X86_REG_FP7
    };
    for (int i = 0; i < 8; ++i) {
        uint8_t fp80[10]{};
        uc_reg_read(uc, kFpRegs[i], fp80);
        ctx.x87.st[i] = fp80_to_double(fp80);
    }
}

struct FallbackHookState {
    uint32_t start_va = 0;
    uint32_t ret_sentinel = 0;
    bool hit_recompiled = false;
    uint32_t recompiled_target = 0;
};

void hook_code_stop_on_recompiled(uc_engine* uc, uint64_t address, uint32_t /*size*/, void* user_data) {
    auto* st = static_cast<FallbackHookState*>(user_data);
    const uint32_t va = static_cast<uint32_t>(address);
    if (va == st->start_va) return;
    if (va == st->ret_sentinel) {
        uc_emu_stop(uc);
        return;
    }
    if (Runtime::instance().lookup_function(va) != nullptr) {
        st->hit_recompiled = true;
        st->recompiled_target = va;
        uc_emu_stop(uc);
    }
}

uint32_t page_down(uint32_t v) { return v & ~0xFFFu; }
uint32_t page_up(uint32_t v)   { return (v + 0xFFFu) & ~0xFFFu; }

} // namespace

void UnicornEngineBridge::register_mapped_region(uint32_t va, uint32_t size) {
    std::lock_guard<std::mutex> lk(g_uni_mutex);
    g_fallback_regions.push_back(GuestMemRegion{page_down(va), page_up(size + (va - page_down(va)))});
}

void UnicornEngineBridge::clear_mapped_regions() {
    std::lock_guard<std::mutex> lk(g_uni_mutex);
    g_fallback_regions.clear();
}

void UnicornEngineBridge::install_as_runtime_fallback() {
    Runtime::instance().set_fallback_handler(&UnicornEngineBridge::fallback_entry);
}

std::vector<uint32_t> UnicornEngineBridge::recorded_fallback_vas() {
    std::lock_guard<std::mutex> lk(g_uni_mutex);
    std::vector<uint32_t> out(g_fallback_vas_set.begin(), g_fallback_vas_set.end());
    std::sort(out.begin(), out.end());
    return out;
}

bool UnicornEngineBridge::run_x86_range(X86Context& ctx,
                                        uint8_t* base,
                                        uint32_t start_va,
                                        uint32_t ret_sentinel,
                                        const std::vector<GuestMemRegion>& regions,
                                        bool stop_on_recompiled,
                                        uint64_t max_insns,
                                        std::string& erro_msg) {
    uc_engine* uc = nullptr;
    uc_err err = uc_open(UC_ARCH_X86, UC_MODE_32, &uc);
    if (err != UC_ERR_OK) {
        erro_msg = std::string("Falha em uc_open(X86_32): ") + uc_strerror(err);
        return false;
    }

    // Mapeia as regioes diretamente sobre o buffer guest (zero copia)
    // Mescla regioes sobrepostas para evitar UC_ERR_MAP
    std::vector<GuestMemRegion> merged = regions;
    std::sort(merged.begin(), merged.end(), [](const auto& a, const auto& b) { return a.va < b.va; });
    std::vector<GuestMemRegion> uniq;
    for (const auto& r : merged) {
        const uint32_t s = page_down(r.va);
        const uint32_t e = page_up(r.va + r.size);
        if (e <= s) continue;
        if (!uniq.empty() && s <= uniq.back().va + uniq.back().size) {
            const uint32_t prev_end = uniq.back().va + uniq.back().size;
            if (e > prev_end) uniq.back().size = e - uniq.back().va;
        } else {
            uniq.push_back(GuestMemRegion{s, e - s});
        }
    }

    for (const auto& r : uniq) {
        err = uc_mem_map_ptr(uc, r.va, r.size, UC_PROT_ALL, base + r.va);
        if (err != UC_ERR_OK) {
            erro_msg = std::string("Falha em uc_mem_map_ptr: ") + uc_strerror(err);
            uc_close(uc);
            return false;
        }
    }

    write_ctx_to_unicorn(uc, ctx);

    uc_hook hh = 0;
    FallbackHookState hook_state{start_va, ret_sentinel, false, 0};
    if (stop_on_recompiled) {
        uc_hook_add(uc, &hh, UC_HOOK_CODE, reinterpret_cast<void*>(&hook_code_stop_on_recompiled), &hook_state, 1, 0);
    }

    err = uc_emu_start(uc, start_va, ret_sentinel, 0, static_cast<size_t>(max_insns));
    read_ctx_from_unicorn(uc, ctx);

    if (hh) uc_hook_del(uc, hh);
    uc_close(uc);

    if (err != UC_ERR_OK) {
        std::ostringstream oss;
        oss << "Unicorn falhou em EIP=0x" << std::hex << ctx.eip_atual << ": " << uc_strerror(err);
        erro_msg = oss.str();
        return false;
    }

    // Se o Unicorn entrou numa funcao ja recompilada, devolve a execucao para o codigo compilado!
    if (stop_on_recompiled && hook_state.hit_recompiled) {
        GuestFunc fn = Runtime::instance().lookup_function(hook_state.recompiled_target);
        if (fn) {
            fn(ctx, base);
        }
    }
    return true;
}

bool UnicornEngineBridge::fallback_entry(X86Context& ctx, uint8_t* base, uint32_t target_va) {
    std::vector<GuestMemRegion> regions;
    {
        std::lock_guard<std::mutex> lk(g_uni_mutex);
        g_fallback_vas_set.insert(target_va);
        regions = g_fallback_regions;
    }

    // O chamador ja empilhou o endereco de retorno em [esp]
    const uint32_t ret_va = mem_r32(base, ctx.esp);
    std::string erro;
    if (!run_x86_range(ctx, base, target_va, ret_va, regions, true, 1000000, erro)) {
        std::fprintf(stderr, "[DFD-FALLBACK] ERRO no Unicorn em 0x%08X: %s\n", target_va, erro.c_str());
        return false;
    }
    return true;
}

DiffCheckResult UnicornEngineBridge::diff_function(GuestFunc recompiled_fn,
                                                   uint32_t func_va,
                                                   const X86Context& initial_ctx,
                                                   const uint8_t* source_mem_base,
                                                   const std::vector<GuestMemRegion>& regions,
                                                   const DiffCheckOptions& opts) {
    DiffCheckResult res{};
    res.func_va = func_va;

    // Aloca dois espacos isolados de 4 GB (ou copia apenas as regioes para dois GuestMemory)
    GuestMemory mem_recomp, mem_unicorn;
    std::string erro;
    if (!mem_recomp.reserve_4gb(erro) || !mem_unicorn.reserve_4gb(erro)) {
        res.summary = "Falha ao reservar memoria para teste diferencial: " + erro;
        return res;
    }

    for (const auto& r : regions) {
        if (!mem_recomp.commit_range(r.va, r.size, erro) || !mem_unicorn.commit_range(r.va, r.size, erro)) {
            res.summary = "Falha ao commitar regiao diferencial: " + erro;
            return res;
        }
        std::memcpy(mem_recomp.base() + r.va, source_mem_base + r.va, r.size);
        std::memcpy(mem_unicorn.base() + r.va, source_mem_base + r.va, r.size);
    }

    // Sentinela de retorno no topo da pilha
    const uint32_t ret_sentinel = mem_r32(mem_recomp.base(), initial_ctx.esp);

    // 1. Executa funcao recompilada
    X86Context ctx_recomp = initial_ctx;
    Runtime::instance().reset_stats();
    recompiled_fn(ctx_recomp, mem_recomp.base());
    if (Runtime::instance().trap_count() > 0) {
        res.mismatches.push_back("Funcao recompilada disparou x86_trap (" + std::to_string(Runtime::instance().trap_count()) + "x)");
    }

    // 2. Executa bytes originais x86 no Unicorn Engine
    X86Context ctx_uni = initial_ctx;
    if (!run_x86_range(ctx_uni, mem_unicorn.base(), func_va, ret_sentinel, regions, false, opts.max_insns, erro)) {
        res.summary = "Erro ao executar referencia no Unicorn: " + erro;
        res.mismatches.push_back(res.summary);
        return res;
    }

    // 3. Compara GPRs
    auto cmp_u32 = [&](const char* name, uint32_t a, uint32_t b) {
        if (a != b) {
            char buf[96]{};
            std::snprintf(buf, sizeof(buf), "%s: recomp=0x%08X vs unicorn=0x%08X", name, a, b);
            res.mismatches.emplace_back(buf);
        }
    };
    cmp_u32("EAX", ctx_recomp.eax, ctx_uni.eax);
    cmp_u32("ECX", ctx_recomp.ecx, ctx_uni.ecx);
    cmp_u32("EDX", ctx_recomp.edx, ctx_uni.edx);
    cmp_u32("EBX", ctx_recomp.ebx, ctx_uni.ebx);
    cmp_u32("ESP", ctx_recomp.esp, ctx_uni.esp);
    cmp_u32("EBP", ctx_recomp.ebp, ctx_uni.ebp);
    cmp_u32("ESI", ctx_recomp.esi, ctx_uni.esi);
    cmp_u32("EDI", ctx_recomp.edi, ctx_uni.edi);

    // 4. Compara Flags
    if (opts.check_flags) {
        auto cmp_flag = [&](const char* name, uint8_t a, uint8_t b) {
            if ((a & 1u) != (b & 1u)) {
                char buf[64]{};
                std::snprintf(buf, sizeof(buf), "FLAG %s: recomp=%u vs unicorn=%u", name, a & 1u, b & 1u);
                res.mismatches.emplace_back(buf);
            }
        };
        cmp_flag("CF", ctx_recomp.cf, ctx_uni.cf);
        cmp_flag("PF", ctx_recomp.pf, ctx_uni.pf);
        if (opts.check_af) cmp_flag("AF", ctx_recomp.af, ctx_uni.af);
        cmp_flag("ZF", ctx_recomp.zf, ctx_uni.zf);
        cmp_flag("SF", ctx_recomp.sf, ctx_uni.sf);
        cmp_flag("OF", ctx_recomp.of, ctx_uni.of);
        cmp_flag("DF", ctx_recomp.df, ctx_uni.df);
    }

    // 5. Compara XMM0..7
    if (opts.check_xmm) {
        for (int i = 0; i < 8; ++i) {
            if (std::memcmp(ctx_recomp.xmm[i].u8, ctx_uni.xmm[i].u8, 16) != 0) {
                char buf[160]{};
                std::snprintf(buf, sizeof(buf), "XMM%d: recomp=%016llX_%016llX vs unicorn=%016llX_%016llX",
                              i,
                              static_cast<unsigned long long>(ctx_recomp.xmm[i].u64[1]),
                              static_cast<unsigned long long>(ctx_recomp.xmm[i].u64[0]),
                              static_cast<unsigned long long>(ctx_uni.xmm[i].u64[1]),
                              static_cast<unsigned long long>(ctx_uni.xmm[i].u64[0]));
                res.mismatches.emplace_back(buf);
            }
        }
    }

    // 6. Compara pilha x87 (ST(0)..ST(7) a partir do TOP de cada um)
    if (opts.check_x87) {
        if (ctx_recomp.x87.top != ctx_uni.x87.top) {
            char buf[80]{};
            std::snprintf(buf, sizeof(buf), "x87 TOP: recomp=%u vs unicorn=%u", ctx_recomp.x87.top, ctx_uni.x87.top);
            res.mismatches.emplace_back(buf);
        }
        for (int i = 0; i < 8; ++i) {
            const double a = ctx_recomp.x87.st[(ctx_recomp.x87.top + i) & 7];
            const double b = ctx_uni.x87.st[(ctx_uni.x87.top + i) & 7];
            const bool both_nan = std::isnan(a) && std::isnan(b);
            const bool both_inf = std::isinf(a) && std::isinf(b) && (std::signbit(a) == std::signbit(b));
            if (!both_nan && !both_inf && std::fabs(a - b) > opts.x87_abs_tol * std::max(1.0, std::fabs(b))) {
                char buf[128]{};
                std::snprintf(buf, sizeof(buf), "x87 ST(%d): recomp=%.12g vs unicorn=%.12g", i, a, b);
                res.mismatches.emplace_back(buf);
            }
        }
    }

    // 7. Compara cada byte modificado em todas as regioes de memoria
    size_t mem_diffs = 0;
    for (const auto& r : regions) {
        const uint8_t* p1 = mem_recomp.base() + r.va;
        const uint8_t* p2 = mem_unicorn.base() + r.va;
        for (uint32_t off = 0; off < r.size; ++off) {
            if (p1[off] != p2[off]) {
                if (mem_diffs < 8) {
                    char buf[96]{};
                    std::snprintf(buf, sizeof(buf), "MEM[0x%08X]: recomp=0x%02X vs unicorn=0x%02X",
                                  r.va + off, p1[off], p2[off]);
                    res.mismatches.emplace_back(buf);
                }
                ++mem_diffs;
            }
        }
    }
    if (mem_diffs > 8) {
        res.mismatches.push_back("... mais " + std::to_string(mem_diffs - 8) + " bytes divergentes na memoria");
    }

    res.passed = res.mismatches.empty();
    if (res.passed) {
        res.summary = "OK (GPRs, flags, XMM, x87 e memoria identicos ao Unicorn)";
    } else {
        res.summary = "DIVERGENCIA (" + std::to_string(res.mismatches.size()) + " diferencas)";
    }
    return res;
}

} // namespace dfd::rt
