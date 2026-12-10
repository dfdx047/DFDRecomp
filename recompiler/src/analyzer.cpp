#include "dfd/analyzer.hpp"

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
#endif
#include <Zydis/Zydis.h>
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <queue>
#include <sstream>

namespace dfd {

// Registro leve das instrucoes recentes do bloco atual para identificar limites de switch (cmp/movzx)
struct RecentInsn {
    uint32_t va = 0;
    ZydisMnemonic mnemonic = ZYDIS_MNEMONIC_INVALID;
    ZydisRegister dst_reg = ZYDIS_REGISTER_NONE;
    ZydisRegister src_reg = ZYDIS_REGISTER_NONE;
    bool has_imm = false;
    uint32_t imm = 0;
    bool has_mem = false;
    uint32_t mem_disp = 0;
    ZydisRegister mem_base = ZYDIS_REGISTER_NONE;
    ZydisRegister mem_index = ZYDIS_REGISTER_NONE;
    uint8_t mem_scale = 0;
    uint16_t mem_size_bits = 0;
    uint32_t mem_abs = 0;   // x64: endereco absoluto de [rip+disp] (lea/mov), 0 se nao for RIP-relative
};

namespace {

// Normaliza sub-registradores (AL/AX/EAX) para o registrador GPR de 32 bits equivalente
ZydisRegister normalize_gpr32(ZydisRegister reg) {
    switch (reg) {
        case ZYDIS_REGISTER_AL: case ZYDIS_REGISTER_AH: case ZYDIS_REGISTER_AX: case ZYDIS_REGISTER_EAX:
            return ZYDIS_REGISTER_EAX;
        case ZYDIS_REGISTER_CL: case ZYDIS_REGISTER_CH: case ZYDIS_REGISTER_CX: case ZYDIS_REGISTER_ECX:
            return ZYDIS_REGISTER_ECX;
        case ZYDIS_REGISTER_DL: case ZYDIS_REGISTER_DH: case ZYDIS_REGISTER_DX: case ZYDIS_REGISTER_EDX:
            return ZYDIS_REGISTER_EDX;
        case ZYDIS_REGISTER_BL: case ZYDIS_REGISTER_BH: case ZYDIS_REGISTER_BX: case ZYDIS_REGISTER_EBX:
            return ZYDIS_REGISTER_EBX;
        case ZYDIS_REGISTER_SP: case ZYDIS_REGISTER_ESP:
            return ZYDIS_REGISTER_ESP;
        case ZYDIS_REGISTER_BP: case ZYDIS_REGISTER_EBP:
            return ZYDIS_REGISTER_EBP;
        case ZYDIS_REGISTER_SI: case ZYDIS_REGISTER_ESI:
            return ZYDIS_REGISTER_ESI;
        case ZYDIS_REGISTER_DI: case ZYDIS_REGISTER_EDI:
            return ZYDIS_REGISTER_EDI;
        default:
            return reg;
    }
}

// Endereco de um operando de memoria direto: [disp32] no x86 ou [rip+disp] no x64.
bool direct_mem_va(const ZydisDecodedInstruction& insn, const ZydisDecodedOperand& op, uint32_t pc,
                   uint32_t& out_va) {
    if (op.type != ZYDIS_OPERAND_TYPE_MEMORY || op.mem.index != ZYDIS_REGISTER_NONE) return false;
    if (op.mem.base == ZYDIS_REGISTER_NONE && op.mem.disp.size > 0) {
        out_va = static_cast<uint32_t>(op.mem.disp.value);
        return true;
    }
    if (op.mem.base == ZYDIS_REGISTER_RIP) {
        ZyanU64 abs = 0;
        if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &op, pc, &abs))) {
            out_va = static_cast<uint32_t>(abs);
            return true;
        }
    }
    return false;
}

bool is_x87_transcendental(ZydisMnemonic m) {
    switch (m) {
        case ZYDIS_MNEMONIC_FSIN:
        case ZYDIS_MNEMONIC_FCOS:
        case ZYDIS_MNEMONIC_FSINCOS:
        case ZYDIS_MNEMONIC_FPTAN:
        case ZYDIS_MNEMONIC_FPATAN:
        case ZYDIS_MNEMONIC_FSQRT:
        case ZYDIS_MNEMONIC_F2XM1:
        case ZYDIS_MNEMONIC_FYL2X:
        case ZYDIS_MNEMONIC_FYL2XP1:
        case ZYDIS_MNEMONIC_FPREM:
        case ZYDIS_MNEMONIC_FPREM1:
        case ZYDIS_MNEMONIC_FSCALE:
            return true;
        default:
            return false;
    }
}

bool is_unconditional_branch_or_term(ZydisMnemonic m) {
    switch (m) {
        case ZYDIS_MNEMONIC_RET:
        case ZYDIS_MNEMONIC_IRET:
        case ZYDIS_MNEMONIC_IRETD:
        case ZYDIS_MNEMONIC_JMP:
        case ZYDIS_MNEMONIC_UD2:
        case ZYDIS_MNEMONIC_HLT:
            return true;
        default:
            return false;
    }
}

bool is_conditional_branch(const ZydisDecodedInstruction& insn) {
    return insn.meta.category == ZYDIS_CATEGORY_COND_BR;
}

// Classifica uma instrucao x86 e indica se sera suportada no pipeline planejado ou gerara x86_trap
enum class InsnClass {
    IntegerAluMem,
    ControlFlow,
    StringOp,
    AtomicOp,
    X87Basic,
    X87Transcendental,
    Mmx,
    Sse,
    Sse2,
    Sse3Plus,
    SystemMisc,
    Unsupported,
};

InsnClass classify_instruction(const ZydisDecodedInstruction& insn) {
    const auto m = insn.mnemonic;
    const auto cat = insn.meta.category;
    const auto isa = insn.meta.isa_set;

    // Instrucoes privilegiadas, I/O ou rarissimas que nao pertencem a usermode Win32 -> trap explicito
    switch (m) {
        case ZYDIS_MNEMONIC_IN:
        case ZYDIS_MNEMONIC_OUT:
        case ZYDIS_MNEMONIC_INSB:
        case ZYDIS_MNEMONIC_INSW:
        case ZYDIS_MNEMONIC_INSD:
        case ZYDIS_MNEMONIC_OUTSB:
        case ZYDIS_MNEMONIC_OUTSW:
        case ZYDIS_MNEMONIC_OUTSD:
        case ZYDIS_MNEMONIC_HLT:
        case ZYDIS_MNEMONIC_CLI:
        case ZYDIS_MNEMONIC_STI:
        case ZYDIS_MNEMONIC_ARPL:
        case ZYDIS_MNEMONIC_BOUND:
        case ZYDIS_MNEMONIC_LDS:
        case ZYDIS_MNEMONIC_LES:
        case ZYDIS_MNEMONIC_LFS:
        case ZYDIS_MNEMONIC_LGS:
        case ZYDIS_MNEMONIC_LSS:
        case ZYDIS_MNEMONIC_INT:
        case ZYDIS_MNEMONIC_INTO:
        case ZYDIS_MNEMONIC_IRET:
        case ZYDIS_MNEMONIC_IRETD:
        case ZYDIS_MNEMONIC_SYSENTER:
        case ZYDIS_MNEMONIC_SYSEXIT:
        case ZYDIS_MNEMONIC_SYSCALL:
        case ZYDIS_MNEMONIC_SYSRET:
        case ZYDIS_MNEMONIC_AAA:
        case ZYDIS_MNEMONIC_AAD:
        case ZYDIS_MNEMONIC_AAM:
        case ZYDIS_MNEMONIC_AAS:
        case ZYDIS_MNEMONIC_DAA:
        case ZYDIS_MNEMONIC_DAS:
        case ZYDIS_MNEMONIC_XLAT:
        case ZYDIS_MNEMONIC_SALC:
            return InsnClass::Unsupported;
        default:
            break;
    }

    // Atômicas e operacoes com prefixo LOCK
    if ((insn.attributes & ZYDIS_ATTRIB_HAS_LOCK) != 0 ||
        m == ZYDIS_MNEMONIC_CMPXCHG ||
        m == ZYDIS_MNEMONIC_CMPXCHG8B ||
        m == ZYDIS_MNEMONIC_XADD) {
        return InsnClass::AtomicOp;
    }

    // x87 FPU (inclui fcmov* e fisttp tratados na Fase 4)
    if (cat == ZYDIS_CATEGORY_X87_ALU || isa == ZYDIS_ISA_SET_X87 || isa == ZYDIS_ISA_SET_SSE3X87) {
        if (m == ZYDIS_MNEMONIC_FISTTP) {
            return InsnClass::X87Basic;
        }
        return is_x87_transcendental(m) ? InsnClass::X87Transcendental : InsnClass::X87Basic;
    }

    // Extensoes vetoriais
    switch (isa) {
        case ZYDIS_ISA_SET_PENTIUMMMX:
        case ZYDIS_ISA_SET_SSE2MMX:
        case ZYDIS_ISA_SET_AMD3DNOW:
            return InsnClass::Mmx;
        case ZYDIS_ISA_SET_SSE:
        case ZYDIS_ISA_SET_SSEMXCSR:
        case ZYDIS_ISA_SET_SSE_PREFETCH:
        case ZYDIS_ISA_SET_FXSAVE:
            return InsnClass::Sse;
        case ZYDIS_ISA_SET_SSE2:
        case ZYDIS_ISA_SET_CLFLUSHOPT:
            return InsnClass::Sse2;
        case ZYDIS_ISA_SET_SSE3:
        case ZYDIS_ISA_SET_SSSE3:
        case ZYDIS_ISA_SET_SSE4:
        case ZYDIS_ISA_SET_SSE42:
        case ZYDIS_ISA_SET_SSE4A:
            // SSE3+ fica marcado separadamente para visibilidade (CPUID virtual pode desabilitar,
            // mas se alcancavel precisa de implementacao ou trap explicito)
            return InsnClass::Sse3Plus;
        default:
            break;
    }

    // AVX / extensoes modernas nao esperadas em jogos 32-bit antigos -> nao suportado
    if (cat == ZYDIS_CATEGORY_AVX || cat == ZYDIS_CATEGORY_AVX2 || cat == ZYDIS_CATEGORY_AVX512) {
        return InsnClass::Unsupported;
    }

    // Categorias de controle de fluxo
    if (cat == ZYDIS_CATEGORY_CALL ||
        cat == ZYDIS_CATEGORY_RET ||
        cat == ZYDIS_CATEGORY_UNCOND_BR ||
        cat == ZYDIS_CATEGORY_COND_BR) {
        return InsnClass::ControlFlow;
    }

    // Operacoes de string (movs, stos, lods, scas, cmps)
    if (cat == ZYDIS_CATEGORY_STRINGOP) {
        return InsnClass::StringOp;
    }

    // Sistema / tempo / CPUID / debug
    if (m == ZYDIS_MNEMONIC_CPUID || m == ZYDIS_MNEMONIC_RDTSC ||
        m == ZYDIS_MNEMONIC_INT3 || m == ZYDIS_MNEMONIC_UD2 ||
        m == ZYDIS_MNEMONIC_PAUSE || m == ZYDIS_MNEMONIC_NOP ||
        m == ZYDIS_MNEMONIC_SFENCE || m == ZYDIS_MNEMONIC_LFENCE || m == ZYDIS_MNEMONIC_MFENCE) {
        return InsnClass::SystemMisc;
    }

    // Instrucoes inteiras / memoria / pilha / bitops / flags
    switch (cat) {
        case ZYDIS_CATEGORY_DATAXFER:
        case ZYDIS_CATEGORY_BINARY:
        case ZYDIS_CATEGORY_LOGICAL:
        case ZYDIS_CATEGORY_SHIFT:
        case ZYDIS_CATEGORY_ROTATE:
        case ZYDIS_CATEGORY_BITBYTE:
        case ZYDIS_CATEGORY_PUSH:
        case ZYDIS_CATEGORY_POP:
        case ZYDIS_CATEGORY_CMOV:
        case ZYDIS_CATEGORY_SETCC:
        case ZYDIS_CATEGORY_CONVERT:
        case ZYDIS_CATEGORY_FLAGOP:
        case ZYDIS_CATEGORY_MISC:
        case ZYDIS_CATEGORY_WIDENOP:
        case ZYDIS_CATEGORY_SEMAPHORE:
            return InsnClass::IntegerAluMem;
        default:
            break;
    }

    return InsnClass::Unsupported;
}

std::string format_insn_text(ZydisFormatter* fmt,
                             const ZydisDecodedInstruction& insn,
                             const ZydisDecodedOperand* operands,
                             uint32_t va) {
    char buf[192]{};
    if (ZYAN_SUCCESS(ZydisFormatterFormatInstruction(fmt, &insn, operands, insn.operand_count_visible, buf, sizeof(buf), va, ZYAN_NULL))) {
        return std::string(buf);
    }
    return ZydisMnemonicGetString(insn.mnemonic);
}

} // namespace

std::string format_va(uint32_t va) {
    char buf[16]{};
    std::snprintf(buf, sizeof(buf), "0x%08X", va);
    return std::string(buf);
}

std::string format_origins(uint32_t origins) {
    std::vector<const char*> tags;
    if (origins & kOriginEntryPoint)      tags.push_back("EntryPoint");
    if (origins & kOriginExport)          tags.push_back("Export");
    if (origins & kOriginTlsCallback)     tags.push_back("TLS");
    if (origins & kOriginSafeSeh)         tags.push_back("SafeSEH");
    if (origins & kOriginPdata)           tags.push_back("PDATA");
    if (origins & kOriginDirectCall)      tags.push_back("DirectCall");
    if (origins & kOriginTailJump)        tags.push_back("TailJump");
    if (origins & kOriginVtableRtti)      tags.push_back("VtableRTTI");
    if (origins & kOriginVtableHeuristic) tags.push_back("VtableScan");
    if (origins & kOriginRelocCodePtr)    tags.push_back("Reloc");
    if (origins & kOriginManualToml)      tags.push_back("TOML");
    std::ostringstream oss;
    for (size_t i = 0; i < tags.size(); ++i) {
        if (i > 0) oss << "|";
        oss << tags[i];
    }
    return oss.str();
}

Analyzer::Analyzer(const PeImage& pe, const GameConfig& config)
    : pe_(pe), config_(config) {
    for (const auto& ov : config_.jump_table_overrides) {
        jt_override_map_[ov.branch_va] = ov;
    }
}

bool Analyzer::is_valid_code_entry(uint32_t va) const {
    if (!pe_.is_va_in_executable_section(va)) return false;
    if (config_.excluded_functions.contains(va)) return false;

    auto bytes = pe_.slice_at_va(va, 15);
    if (bytes.empty()) return false;

    // Rejeita padding explicito (0xCC = int3; 0x00 0x00 = zeros)
    if (bytes[0] == 0xCC) return false;
    if (bytes.size() >= 2 && bytes[0] == 0x00 && bytes[1] == 0x00) return false;

    auto* dec = static_cast<ZydisDecoder*>(decoder_);
    ZydisDecodedInstruction insn{};
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(dec, bytes.data(), bytes.size(), &insn, ops))) {
        return false;
    }
    // Rejeita instrucoes invalidas ou de sistema como inicio de funcao heuristico
    if (insn.mnemonic == ZYDIS_MNEMONIC_INT3 || insn.mnemonic == ZYDIS_MNEMONIC_UD2 ||
        insn.mnemonic == ZYDIS_MNEMONIC_HLT || insn.mnemonic == ZYDIS_MNEMONIC_INVALID) {
        return false;
    }
    if (classify_instruction(insn) == InsnClass::Unsupported) {
        return false;
    }
    return true;
}

void Analyzer::add_seed(uint32_t va, FuncOrigin origin, const std::string& optional_name) {
    if (config_.excluded_functions.contains(va)) {
        ++count_excluded_skipped_;
        return;
    }
    if (!pe_.is_va_in_executable_section(va)) {
        return;
    }

    auto it = funcs_.find(va);
    if (it != funcs_.end()) {
        it->second.origins |= origin;
        if (!optional_name.empty() && it->second.name.rfind("sub_", 0) == 0) {
            it->second.name = optional_name;
        }
        return;
    }

    DiscoveredFunction fn{};
    fn.entry_va = va;
    fn.end_va   = va;
    fn.origins  = origin;

    if (auto nit = config_.function_names.find(va); nit != config_.function_names.end()) {
        fn.name = nit->second;
    } else if (!optional_name.empty()) {
        fn.name = optional_name;
    } else {
        char buf[24]{};
        std::snprintf(buf, sizeof(buf), "sub_%08X", va);
        fn.name = buf;
    }

    funcs_.emplace(va, std::move(fn));
    worklist_.push_back(va);
}

void Analyzer::collect_initial_seeds() {
    // 1. Entry point
    if (pe_.entry_va() != 0) {
        add_seed(pe_.entry_va(), kOriginEntryPoint, "entry_point");
    }

    // 2. Exports
    for (const auto& exp : pe_.exports()) {
        if (!exp.is_forwarder && pe_.is_va_in_executable_section(exp.va)) {
            add_seed(exp.va, kOriginExport, exp.name);
        }
    }

    // 3. Callbacks TLS
    for (uint32_t cb : pe_.tls_info().callback_vas) {
        add_seed(cb, kOriginTlsCallback);
    }

    // 4. SafeSEH handlers (Load Config)
    for (uint32_t h : pe_.load_config().seh_handler_vas) {
        add_seed(h, kOriginSafeSeh);
    }

    // 5. .pdata (se existir)
    for (const auto& pd : pe_.pdata_entries()) {
        if (pe_.is_va_in_executable_section(pd.begin_va)) {
            add_seed(pd.begin_va, kOriginPdata);
        }
    }

    // 6. Lista manual do TOML
    for (uint32_t va : config_.manual_functions) {
        add_seed(va, kOriginManualToml);
    }
}

void Analyzer::scan_vtables_rtti() {
    if (!config_.analysis.scan_vtables_rtti) return;
    const bool has_relocs = !pe_.relocations().empty();

    for (const auto& sec : pe_.sections()) {
        if (!sec.is_readonly_data()) continue;
        const uint32_t start_va = sec.va_start(pe_.image_base());
        const uint32_t raw_end  = start_va + sec.raw_size;

        for (uint32_t meta_va = start_va; meta_va + 8 <= raw_end; meta_va += 4) {
            if (has_relocs && !pe_.has_relocation_at(meta_va)) continue;

            uint32_t col_va = 0;
            if (!pe_.read_u32(meta_va, col_va)) continue;

            // Valida estrutura MSVC RTTICompleteObjectLocator (32-bit, 20 bytes)
            const auto* col_sec = pe_.find_section_by_va(col_va);
            if (!col_sec || !col_sec->is_readonly_data()) continue;

            uint32_t sig = 0, offset = 0, cd_offset = 0, td_va = 0, chd_va = 0;
            if (!pe_.read_u32(col_va + 0, sig) || sig != 0) continue;
            if (!pe_.read_u32(col_va + 4, offset) || offset > 0x100000u) continue;
            if (!pe_.read_u32(col_va + 8, cd_offset) || cd_offset > 0x100000u) continue;
            if (!pe_.read_u32(col_va + 12, td_va) || !pe_.is_va_in_image(td_va)) continue;
            if (!pe_.read_u32(col_va + 16, chd_va) || !pe_.is_va_in_image(chd_va)) continue;

            // Valida TypeDescriptor: spare == 0 e nome comeca com ".?"
            uint32_t td_spare = 1;
            if (!pe_.read_u32(td_va + 4, td_spare) || td_spare != 0) continue;
            auto td_name = pe_.read_cstring_va(td_va + 8, 256);
            if (!td_name || td_name->size() < 4 || (*td_name)[0] != '.' || (*td_name)[1] != '?') continue;

            // Vtable comeca imediatamente apos o ponteiro COL (meta_va + 4)
            const uint32_t vt_va = meta_va + 4;
            DetectedVtable vt{};
            vt.vtable_va  = vt_va;
            vt.from_rtti  = true;
            vt.class_name = *td_name;

            for (uint32_t slot = 0; slot < config_.analysis.max_vtable_slots; ++slot) {
                const uint32_t slot_va = vt_va + slot * 4;
                if (slot_va + 4 > raw_end) break;
                if (has_relocs && !pe_.has_relocation_at(slot_va)) break;

                uint32_t fn_va = 0;
                if (!pe_.read_u32(slot_va, fn_va)) break;
                if (!is_valid_code_entry(fn_va)) break;

                vt.methods.push_back(fn_va);
                rtti_vtable_slot_vas_.insert(slot_va);
                add_seed(fn_va, kOriginVtableRtti);
            }

            if (!vt.methods.empty()) {
                vtables_.push_back(std::move(vt));
                meta_va += static_cast<uint32_t>(vtables_.back().methods.size()) * 4;
            }
        }
    }
}

void Analyzer::scan_vtables_heuristic() {
    if (!config_.analysis.scan_vtables_heuristic) return;
    const bool has_relocs = !pe_.relocations().empty();

    for (const auto& sec : pe_.sections()) {
        if (!sec.is_readonly_data()) continue;
        const uint32_t start_va = sec.va_start(pe_.image_base());
        const uint32_t raw_end  = start_va + sec.raw_size;

        uint32_t cursor = start_va;
        while (cursor + 4 <= raw_end) {
            if (rtti_vtable_slot_vas_.contains(cursor) || jump_table_slot_vas_.contains(cursor)) {
                cursor += 4;
                continue;
            }
            if (has_relocs && !pe_.has_relocation_at(cursor)) {
                cursor += 4;
                continue;
            }

            // Coleta sequencia consecutiva de ponteiros para codigo valido
            std::vector<uint32_t> candidates;
            uint32_t probe = cursor;
            while (probe + 4 <= raw_end && candidates.size() < config_.analysis.max_vtable_slots) {
                if (rtti_vtable_slot_vas_.contains(probe) || jump_table_slot_vas_.contains(probe)) break;
                if (has_relocs && !pe_.has_relocation_at(probe)) break;

                uint32_t fn_va = 0;
                if (!pe_.read_u32(probe, fn_va)) break;
                if (!is_valid_code_entry(fn_va)) break;
                // Evita promover alvos internos de jump tables ja conhecidos como metodos virtuais
                if (known_internal_vas_.contains(fn_va) && !funcs_.contains(fn_va)) break;

                candidates.push_back(fn_va);
                probe += 4;
            }

            if (candidates.size() >= config_.analysis.min_vtable_slots) {
                DetectedVtable vt{};
                vt.vtable_va = cursor;
                vt.from_rtti = false;
                vt.methods   = candidates;
                for (uint32_t fn_va : candidates) {
                    add_seed(fn_va, kOriginVtableHeuristic);
                }
                vtables_.push_back(std::move(vt));
                cursor = probe;
            } else {
                cursor += 4;
            }
        }
    }
}

void Analyzer::scan_relocations_for_code_ptrs() {
    if (!config_.analysis.scan_relocations) return;

    for (const auto& rel : pe_.relocations()) {
        // Ignora slots ja identificados como jump tables ou vtables RTTI
        if (jump_table_slot_vas_.contains(rel.site_va)) continue;
        if (rtti_vtable_slot_vas_.contains(rel.site_va)) continue;

        const uint32_t target = rel.target_va;
        if (!pe_.is_va_in_executable_section(target)) continue;
        if (funcs_.contains(target)) {
            funcs_[target].origins |= kOriginRelocCodePtr;
            continue;
        }
        // Se o endereco ja foi visto no interior de uma funcao (ex.: label de switch), nao e inicio de funcao
        if (known_internal_vas_.contains(target)) continue;
        if (!is_valid_code_entry(target)) continue;

        // Se a relocacao esta em secao de dados (.rdata/.data), ou em .text como imediato de instrucao
        // (ex.: push callback / mov [obj+off], func), aceita se parecer entrada valida de funcao.
        const auto* site_sec = pe_.find_section_by_va(rel.site_va);
        if (!site_sec) continue;

        // Para relocacoes em .text, verifica se o alvo comeca com padrao tipico de entrada ou nao esta logo apos instrucao
        // de codigo contiguo que ja cobrimos; para .rdata/.data, aceita direto (callbacks/tabelas de ponteiros).
        if (!site_sec->is_executable()) {
            add_seed(target, kOriginRelocCodePtr);
        } else {
            // Relocacao em .text: so aceita se o byte imediatamente anterior indicar imediato de push/mov callback
            // (0x68 = push imm32, 0xB8..0xBF = mov reg, imm32, 0xC7 = mov [mem], imm32), evitando constantes/jump tables!
            uint8_t prev_op = 0;
            bool is_imm_callback = false;
            if (pe_.read_u8(rel.site_va - 1, prev_op)) {
                if (prev_op == 0x68 || (prev_op >= 0xB8 && prev_op <= 0xBF)) {
                    is_imm_callback = true;
                }
            }
            if (!is_imm_callback && pe_.read_u8(rel.site_va - 2, prev_op) && prev_op == 0xC7) {
                is_imm_callback = true;
            }
            if (is_imm_callback) {
                add_seed(target, kOriginRelocCodePtr);
            }
        }
    }
}

bool Analyzer::try_detect_jump_table(
    uint32_t func_va,
    uint32_t branch_va,
    const ZydisDecodedInstruction& insn,
    const ZydisDecodedOperand* operands,
    const std::vector<RecentInsn>& recent,
    DetectedJumpTable& out_jt) {

    // 1. Verifica override manual no TOML primeiro
    if (auto it = jt_override_map_.find(branch_va); it != jt_override_map_.end()) {
        const auto& ov = it->second;
        out_jt = DetectedJumpTable{};
        out_jt.branch_va    = branch_va;
        out_jt.func_va      = func_va;
        out_jt.table_va     = ov.table_va;
        out_jt.from_toml    = true;
        out_jt.bound_proven = true;
        if (!ov.targets.empty()) {
            out_jt.targets = ov.targets;
        } else if (ov.table_va != 0 && ov.entry_count > 0) {
            for (uint32_t i = 0; i < ov.entry_count; ++i) {
                uint32_t t = 0;
                if (pe_.read_u32(ov.table_va + i * ov.entry_size, t) && pe_.is_va_in_executable_section(t)) {
                    out_jt.targets.push_back(t);
                    jump_table_slot_vas_.insert(ov.table_va + i * ov.entry_size);
                }
            }
        }
        return !out_jt.targets.empty();
    }

    if (!config_.analysis.scan_jump_tables) return false;
    if (insn.operand_count_visible < 1) return false;
    const auto& op0 = operands[0];
    if (pe_.is_pe32_plus() && op0.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        return try_detect_jump_table_x64(func_va, branch_va, static_cast<uint32_t>(op0.reg.value), recent, out_jt);
    }
    if (op0.type != ZYDIS_OPERAND_TYPE_MEMORY) return false;

    // Padrao classico x86 MSVC: jmp dword ptr [reg*4 + disp32]
    // (ou escala 4 com base == NONE e deslocamento dentro da imagem)
    if (op0.mem.scale != 4 || op0.mem.index == ZYDIS_REGISTER_NONE || op0.mem.disp.size == 0) {
        return false;
    }
    if (op0.mem.base != ZYDIS_REGISTER_NONE) {
        return false; // Ex.: jmp [eax + ecx*4 + 0x10] costuma ser dispatch de vtable/struct, nao switch estatico
    }

    const uint32_t table_va = static_cast<uint32_t>(op0.mem.disp.value);
    if (!pe_.is_va_in_image(table_va)) return false;

    const ZydisRegister idx_reg = normalize_gpr32(op0.mem.index);
    uint32_t proven_count = 0;
    uint32_t index_table_va = 0;

    // Procura para tras no bloco atual por tabela de compressao (movzx idx_reg, byte ptr [reg2 + idx_tab])
    // ou limite direto (cmp idx_reg, max_val)
    ZydisRegister search_reg = idx_reg;
    for (auto it = recent.rbegin(); it != recent.rend(); ++it) {
        const auto& r = *it;
        if (index_table_va == 0 &&
            r.mnemonic == ZYDIS_MNEMONIC_MOVZX &&
            normalize_gpr32(r.dst_reg) == search_reg &&
            r.has_mem && r.mem_size_bits == 8 && r.mem_disp != 0 &&
            pe_.is_va_in_image(r.mem_disp)) {
            index_table_va = r.mem_disp;
            // Agora o limite (cmp) estara no registrador de indice/base dessa leitura de byte
            if (r.mem_index != ZYDIS_REGISTER_NONE) {
                search_reg = normalize_gpr32(r.mem_index);
            } else if (r.mem_base != ZYDIS_REGISTER_NONE) {
                search_reg = normalize_gpr32(r.mem_base);
            }
            continue;
        }
        if (r.mnemonic == ZYDIS_MNEMONIC_CMP && r.has_imm &&
            normalize_gpr32(r.dst_reg) == search_reg &&
            r.imm < config_.analysis.max_jump_table_entries) {
            // cmp reg, N seguido de ja -> N+1 casos (0..N)
            const uint32_t raw_bound = r.imm + 1;
            if (index_table_va != 0) {
                // Calcula maior indice na tabela de bytes [0..raw_bound-1]
                uint8_t max_idx = 0;
                bool ok = true;
                for (uint32_t i = 0; i < raw_bound; ++i) {
                    uint8_t b = 0;
                    if (!pe_.read_u8(index_table_va + i, b)) {
                        ok = false;
                        break;
                    }
                    if (b > max_idx) max_idx = b;
                }
                if (ok && static_cast<uint32_t>(max_idx) + 1 <= config_.analysis.max_jump_table_entries) {
                    proven_count = static_cast<uint32_t>(max_idx) + 1;
                }
            } else {
                proven_count = raw_bound;
            }
            break;
        }
    }

    const bool has_relocs = !pe_.relocations().empty();
    const uint32_t max_scan = proven_count > 0
        ? std::min(proven_count, config_.analysis.max_jump_table_entries)
        : config_.analysis.max_jump_table_entries;

    std::vector<uint32_t> targets;
    targets.reserve(max_scan);
    auto* dec = static_cast<ZydisDecoder*>(decoder_);

    for (uint32_t i = 0; i < max_scan; ++i) {
        const uint32_t slot_va = table_va + i * 4;
        if (proven_count == 0 && has_relocs && !pe_.has_relocation_at(slot_va)) {
            break;
        }
        uint32_t target_va = 0;
        if (!pe_.read_u32(slot_va, target_va)) break;
        if (!pe_.is_va_in_executable_section(target_va)) break;

        // Heuristica de distancia quando o limite nao foi provado pelo cmp: destinos de switch ficam perto da funcao
        if (proven_count == 0) {
            const int64_t diff = static_cast<int64_t>(target_va) - static_cast<int64_t>(branch_va);
            if (diff < -0x20000 || diff > 0x40000) break;
        }

        // Verifica se Zydis decodifica instrucao valida no destino
        auto slice = pe_.slice_at_va(target_va, 15);
        ZydisDecodedInstruction tmp_insn{};
        ZydisDecodedOperand tmp_ops[ZYDIS_MAX_OPERAND_COUNT]{};
        if (slice.empty() || !ZYAN_SUCCESS(ZydisDecoderDecodeFull(dec, slice.data(), slice.size(), &tmp_insn, tmp_ops))) {
            break;
        }

        targets.push_back(target_va);
        jump_table_slot_vas_.insert(slot_va);
    }

    if (targets.empty()) return false;

    out_jt = DetectedJumpTable{};
    out_jt.branch_va      = branch_va;
    out_jt.func_va        = func_va;
    out_jt.table_va       = table_va;
    out_jt.index_table_va = index_table_va;
    out_jt.from_toml      = false;
    out_jt.bound_proven   = (proven_count > 0);
    out_jt.targets        = std::move(targets);
    return true;
}

// Switch do x64 (MSVC e clang): a tabela guarda deslocamentos de 32 bits relativos a uma base carregada por
// lea base, [rip+X] (X = a propria tabela no clang, __ImageBase no MSVC):
//   lea B, [rip+X] ; mov(sxd) R, [B + idx*4 + disp] ; add R, B ; jmp R   =>   alvo = X + (int32)[X + disp + i*4]
bool Analyzer::try_detect_jump_table_x64(uint32_t func_va, uint32_t branch_va, uint32_t jmp_reg,
                                         const std::vector<RecentInsn>& recent, DetectedJumpTable& out_jt) {
    auto big = [](ZydisRegister r) {
        return r == ZYDIS_REGISTER_NONE ? r : ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r);
    };
    const ZydisRegister target_reg = big(static_cast<ZydisRegister>(jmp_reg));
    ZydisRegister base_reg = ZYDIS_REGISTER_NONE;
    ZydisRegister idx_reg = ZYDIS_REGISTER_NONE;
    uint32_t table_disp = 0;
    uint32_t base_va = 0;
    uint32_t proven_count = 0;
    int state = 0;
    for (auto it = recent.rbegin(); it != recent.rend(); ++it) {
        const auto& r = *it;
        if (r.va == branch_va) continue;  // o proprio jmp ja esta no historico
        const ZydisRegister dst = big(r.dst_reg);
        if (state == 0) {
            if (r.mnemonic == ZYDIS_MNEMONIC_ADD && dst == target_reg && r.src_reg != ZYDIS_REGISTER_NONE) {
                base_reg = big(r.src_reg);
                state = 1;
            } else if (dst == target_reg) {
                return false;  // o registrador do salto veio de outra coisa
            }
        } else if (state == 1) {
            if ((r.mnemonic == ZYDIS_MNEMONIC_MOVSXD || r.mnemonic == ZYDIS_MNEMONIC_MOV) && dst == target_reg &&
                r.has_mem && r.mem_scale == 4 && big(r.mem_base) == base_reg && r.mem_index != ZYDIS_REGISTER_NONE) {
                idx_reg = big(r.mem_index);
                table_disp = r.mem_disp;
                state = 2;
            } else if (dst == target_reg || dst == base_reg) {
                return false;
            }
        } else if (state == 2) {
            if (r.mnemonic == ZYDIS_MNEMONIC_LEA && dst == base_reg && r.mem_abs != 0) {
                base_va = r.mem_abs;
                state = 3;
            } else if (dst == base_reg) {
                return false;
            } else if (r.mnemonic == ZYDIS_MNEMONIC_MOV && dst == idx_reg && r.src_reg != ZYDIS_REGISTER_NONE) {
                idx_reg = big(r.src_reg);
            }
        } else {
            if (r.mnemonic == ZYDIS_MNEMONIC_CMP && r.has_imm && dst == idx_reg &&
                r.imm < config_.analysis.max_jump_table_entries) {
                proven_count = r.imm + 1;  // cmp idx, N ; ja default -> casos 0..N
                break;
            }
            if (r.mnemonic == ZYDIS_MNEMONIC_AND && r.has_imm && dst == idx_reg && r.imm != 0 &&
                ((r.imm + 1) & r.imm) == 0 && r.imm < config_.analysis.max_jump_table_entries) {
                proven_count = r.imm + 1;  // and idx, 2^k-1 -> casos 0..2^k-1
                break;
            }
            if (r.mnemonic == ZYDIS_MNEMONIC_MOV && dst == idx_reg && r.src_reg != ZYDIS_REGISTER_NONE) {
                idx_reg = big(r.src_reg);
            } else if (dst == idx_reg && r.mnemonic != ZYDIS_MNEMONIC_MOVSXD && r.mnemonic != ZYDIS_MNEMONIC_MOVZX) {
                break;  // o indice foi recalculado: sem limite provado
            }
        }
    }
    if (state < 3) return false;

    const uint32_t table_va = base_va + table_disp;
    if (!pe_.is_va_in_image(table_va)) return false;
    const uint32_t max_scan = proven_count > 0 ? std::min(proven_count, config_.analysis.max_jump_table_entries)
                                               : config_.analysis.max_jump_table_entries;
    auto* dec = static_cast<ZydisDecoder*>(decoder_);
    std::vector<uint32_t> targets;
    for (uint32_t i = 0; i < max_scan; ++i) {
        const uint32_t slot_va = table_va + i * 4;
        uint32_t raw = 0;
        if (!pe_.read_u32(slot_va, raw)) break;
        const uint32_t target_va = base_va + raw;  // soma modular = base + (int32)raw
        if (!pe_.is_va_in_executable_section(target_va)) break;
        if (proven_count == 0) {
            const int64_t diff = static_cast<int64_t>(target_va) - static_cast<int64_t>(branch_va);
            if (diff < -0x20000 || diff > 0x40000) break;
        }
        auto slice = pe_.slice_at_va(target_va, 15);
        ZydisDecodedInstruction tmp_insn{};
        ZydisDecodedOperand tmp_ops[ZYDIS_MAX_OPERAND_COUNT]{};
        if (slice.empty() ||
            !ZYAN_SUCCESS(ZydisDecoderDecodeFull(dec, slice.data(), slice.size(), &tmp_insn, tmp_ops))) {
            break;
        }
        targets.push_back(target_va);
        jump_table_slot_vas_.insert(slot_va);
    }
    if (targets.empty()) return false;

    out_jt = DetectedJumpTable{};
    out_jt.branch_va    = branch_va;
    out_jt.func_va      = func_va;
    out_jt.table_va     = table_va;
    out_jt.from_toml    = false;
    out_jt.bound_proven = proven_count > 0;
    out_jt.targets      = std::move(targets);
    return true;
}

void Analyzer::explore_function(uint32_t entry_va) {
    if (explored_funcs_.contains(entry_va)) return;
    explored_funcs_.insert(entry_va);

    auto* dec = static_cast<ZydisDecoder*>(decoder_);
    auto* fmt = static_cast<ZydisFormatter*>(formatter_);
    auto& fn  = funcs_.at(entry_va);

    struct BbWorkItem {
        uint32_t va = 0;
        std::vector<RecentInsn> inherited_recent; // Historico do bloco fallthrough (preserva cmp/movzx antes de ja)
    };
    std::queue<BbWorkItem> bb_queue;
    std::unordered_set<uint32_t> visited_insns;
    std::unordered_set<uint32_t> bb_starts;
    bb_queue.push(BbWorkItem{entry_va, {}});
    bb_starts.insert(entry_va);

    const uint32_t security_cookie_va = pe_.load_config().security_cookie_va;
    constexpr uint32_t kMaxInsnsPerFunc = 65536;

    while (!bb_queue.empty() && fn.instruction_count < kMaxInsnsPerFunc) {
        auto item = std::move(bb_queue.front());
        bb_queue.pop();
        uint32_t pc = item.va;

        std::vector<RecentInsn> recent = std::move(item.inherited_recent);
        recent.reserve(16);

        while (fn.instruction_count < kMaxInsnsPerFunc) {
            if (visited_insns.contains(pc)) break;
            if (!pe_.is_va_in_executable_section(pc)) break;

            auto slice = pe_.slice_at_va(pc, 15);
            if (slice.empty()) break;

            ZydisDecodedInstruction insn{};
            ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(dec, slice.data(), slice.size(), &insn, ops))) {
                if (globally_decoded_vas_.insert(pc).second) {
                    ++insn_stats_.decode_errors;
                }
                break;
            }

            visited_insns.insert(pc);
            if (pc != entry_va) {
                known_internal_vas_.insert(pc);
            }
            ++fn.instruction_count;
            const uint32_t next_pc = pc + insn.length;
            if (next_pc > fn.end_va) {
                fn.end_va = next_pc;
            }

            // Checa uso de SEH (fs:[0]) e Cookie /GS
            for (uint8_t i = 0; i < insn.operand_count_visible; ++i) {
                if (ops[i].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                    if (ops[i].mem.segment == ZYDIS_REGISTER_FS &&
                        ops[i].mem.base == ZYDIS_REGISTER_NONE &&
                        ops[i].mem.index == ZYDIS_REGISTER_NONE &&
                        ops[i].mem.disp.value == 0) {
                        fn.uses_seh = true;
                    }
                    if (security_cookie_va != 0 &&
                        ops[i].mem.disp.size > 0 &&
                        static_cast<uint32_t>(ops[i].mem.disp.value) == security_cookie_va) {
                        fn.uses_gs_cookie = true;
                    }
                }
            }

            // Contabilizacao global (unica por VA para nao duplicar em funcoes com cauda compartilhada)
            const InsnClass cls = classify_instruction(insn);
            if (cls == InsnClass::X87Basic || cls == InsnClass::X87Transcendental) fn.uses_x87 = true;
            if (cls == InsnClass::Sse || cls == InsnClass::Sse2 || cls == InsnClass::Sse3Plus) fn.uses_sse = true;
            if (cls == InsnClass::Unsupported) ++fn.unsupported_insn_count;

            if (globally_decoded_vas_.insert(pc).second) {
                ++insn_stats_.total_decoded;
                total_code_bytes_covered_ += insn.length;
                const char* mstr = ZydisMnemonicGetString(insn.mnemonic);
                ++top_mnemonics_[mstr ? mstr : "invalid"];

                switch (cls) {
                    case InsnClass::IntegerAluMem:     ++insn_stats_.integer_alu_mem; break;
                    case InsnClass::ControlFlow:       ++insn_stats_.control_flow; break;
                    case InsnClass::StringOp:          ++insn_stats_.string_ops; break;
                    case InsnClass::AtomicOp:          ++insn_stats_.atomic_ops; break;
                    case InsnClass::X87Basic:          ++insn_stats_.x87_basic; break;
                    case InsnClass::X87Transcendental: ++insn_stats_.x87_transcendental; break;
                    case InsnClass::Mmx:               ++insn_stats_.mmx; break;
                    case InsnClass::Sse:               ++insn_stats_.sse; break;
                    case InsnClass::Sse2:              ++insn_stats_.sse2; break;
                    case InsnClass::Sse3Plus:          ++insn_stats_.sse3_plus; break;
                    case InsnClass::SystemMisc:        ++insn_stats_.system_misc; break;
                    case InsnClass::Unsupported: {
                        ++insn_stats_.unsupported_total;
                        std::string mname = mstr ? mstr : "invalid";
                        auto& st = unsupported_insns_[mname];
                        if (st.count == 0) {
                            st.mnemonic   = mname;
                            st.first_va   = pc;
                            st.first_text = format_insn_text(fmt, insn, ops, pc);
                        }
                        ++st.count;
                        break;
                    }
                }
            }

            // Registra instrucao recente para heuristica de jump tables
            {
                RecentInsn ri{};
                ri.va       = pc;
                ri.mnemonic = insn.mnemonic;
                if (insn.operand_count_visible >= 1) {
                    if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) ri.dst_reg = ops[0].reg.value;
                }
                if (insn.operand_count_visible >= 2) {
                    if (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                        ri.src_reg = ops[1].reg.value;
                    } else if (ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                        ri.has_imm = true;
                        ri.imm     = static_cast<uint32_t>(ops[1].imm.value.u);
                    } else if (ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                        ri.has_mem       = true;
                        ri.mem_base      = ops[1].mem.base;
                        ri.mem_index     = ops[1].mem.index;
                        ri.mem_scale     = ops[1].mem.scale;
                        ri.mem_size_bits = ops[1].size;
                        if (ops[1].mem.disp.size > 0) {
                            ri.mem_disp = static_cast<uint32_t>(ops[1].mem.disp.value);
                        }
                        if (ops[1].mem.base == ZYDIS_REGISTER_RIP) {
                            ZyanU64 abs = 0;
                            if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[1], pc, &abs))) {
                                ri.mem_abs = static_cast<uint32_t>(abs);
                            }
                        }
                    }
                }
                if (recent.size() >= 16) recent.erase(recent.begin());
                recent.push_back(ri);
            }

            // Trata chamadas (CALL)
            if (insn.mnemonic == ZYDIS_MNEMONIC_CALL && insn.operand_count_visible >= 1) {
                const auto& op0 = ops[0];
                if (op0.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    ZyanU64 target64 = 0;
                    if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &op0, pc, &target64))) {
                        const uint32_t target = static_cast<uint32_t>(target64);
                        ++fn.direct_call_count;
                        // Ignora `call $+5` (padrao PIC/get_eip que nao e chamada de funcao)
                        if (target != next_pc && pe_.is_va_in_executable_section(target)) {
                            add_seed(target, kOriginDirectCall);
                        }
                    }
                } else if (uint32_t mem_va = 0; direct_mem_va(insn, op0, pc, mem_va)) {
                    if (pe_.find_import_by_iat_va(mem_va) != nullptr) {
                        ++fn.import_call_count;
                    } else {
                        ++fn.indirect_call_count;
                        unresolved_icalls_.push_back(IndirectTransferSite{
                            pc, entry_va, true, format_insn_text(fmt, insn, ops, pc)
                        });
                    }
                } else {
                    ++fn.indirect_call_count;
                    unresolved_icalls_.push_back(IndirectTransferSite{
                        pc, entry_va, true, format_insn_text(fmt, insn, ops, pc)
                    });
                }
                pc = next_pc;
                continue;
            }

            // Trata saltos condicionais (Jcc / loop / jecxz)
            if (is_conditional_branch(insn) && insn.operand_count_visible >= 1 &&
                ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                ZyanU64 target64 = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pc, &target64))) {
                    const uint32_t target = static_cast<uint32_t>(target64);
                    if (pe_.is_va_in_executable_section(target) && !visited_insns.contains(target)) {
                        if (bb_starts.insert(target).second) {
                            bb_queue.push(BbWorkItem{target, recent});
                        }
                    }
                }
                if (bb_starts.insert(next_pc).second) {
                    bb_queue.push(BbWorkItem{next_pc, recent});
                }
                break; // Fim do bloco basico
            }

            // Trata JMP incondicional (direto, thunk IAT, jump table de switch ou indireto)
            if (insn.mnemonic == ZYDIS_MNEMONIC_JMP && insn.operand_count_visible >= 1) {
                const auto& op0 = ops[0];
                if (op0.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    ZyanU64 target64 = 0;
                    if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pc, &target64))) {
                        const uint32_t target = static_cast<uint32_t>(target64);
                        if (pe_.is_va_in_executable_section(target)) {
                            // Decide se e tail-call para outra funcao ou salto interno de bloco
                            const bool target_is_known_func = (target != entry_va && funcs_.contains(target));
                            const int64_t dist = static_cast<int64_t>(target) - static_cast<int64_t>(entry_va);
                            const bool far_jump = (dist < -0x1000 || dist > 0x20000);
                            if (config_.analysis.follow_tail_jumps && (target_is_known_func || far_jump)) {
                                ++fn.direct_call_count;
                                add_seed(target, kOriginTailJump);
                            } else if (!visited_insns.contains(target)) {
                                if (bb_starts.insert(target).second) {
                                    bb_queue.push(BbWorkItem{target, recent});
                                }
                            }
                        }
                    }
                } else if (uint32_t mem_va = 0; direct_mem_va(insn, op0, pc, mem_va)) {
                    if (const auto* imp = pe_.find_import_by_iat_va(mem_va)) {
                        ++fn.import_call_count;
                        if (pc == entry_va) {
                            fn.is_import_thunk   = true;
                            fn.thunk_import_name = imp->display_name();
                        }
                    } else {
                        unresolved_ijumps_.push_back(IndirectTransferSite{
                            pc, entry_va, false, format_insn_text(fmt, insn, ops, pc)
                        });
                    }
                } else {
                    DetectedJumpTable jt{};
                    if (try_detect_jump_table(entry_va, pc, insn, ops, recent, jt)) {
                        for (uint32_t t : jt.targets) {
                            if (t != entry_va) known_internal_vas_.insert(t);
                            if (!visited_insns.contains(t) && bb_starts.insert(t).second) {
                                bb_queue.push(BbWorkItem{t, {}});
                            }
                        }
                        if (recorded_jt_branches_.insert(pc).second) {
                            jump_tables_.push_back(std::move(jt));
                        }
                    } else {
                        unresolved_ijumps_.push_back(IndirectTransferSite{
                            pc, entry_va, false, format_insn_text(fmt, insn, ops, pc)
                        });
                    }
                }
                break; // Fim do bloco basico
            }

            // Outros terminadores (RET, UD2, HLT, IRET)
            if (is_unconditional_branch_or_term(insn.mnemonic)) {
                break;
            }

            pc = next_pc;
        }
    }

    fn.basic_block_count = static_cast<uint32_t>(bb_starts.size());
}

void Analyzer::process_worklist() {
    while (!worklist_.empty()) {
        const uint32_t va = worklist_.back();
        worklist_.pop_back();
        explore_function(va);
    }
}

AnalysisResult Analyzer::run() {
    const auto t0 = std::chrono::steady_clock::now();

    ZydisDecoder dec{};
    if (pe_.is_pe32_plus()) {
        ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    } else {
        ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
    }
    ZydisFormatter fmt{};
    ZydisFormatterInit(&fmt, ZYDIS_FORMATTER_STYLE_INTEL);
    decoder_   = &dec;
    formatter_ = &fmt;

    // Etapa 1: Sementes exatas (entry, exports, TLS, SafeSEH, .pdata, TOML) e propagacao de CALLs/switches
    collect_initial_seeds();
    process_worklist();

    // Etapa 2: Vtables com RTTI MSVC em .rdata + propagacao
    scan_vtables_rtti();
    process_worklist();

    // Etapa 3: Vtables heuristicas sem RTTI em .rdata (ja evitando slots de jump tables!) + propagacao
    scan_vtables_heuristic();
    process_worklist();

    // Etapa 4: Ponteiros de codigo descobertos pela tabela .reloc (ignorando alvos internos ja mapeados) + propagacao
    scan_relocations_for_code_ptrs();
    process_worklist();

    const auto t1 = std::chrono::steady_clock::now();

    AnalysisResult res{};
    res.elapsed_seconds             = std::chrono::duration<double>(t1 - t0).count();
    res.vtables                     = std::move(vtables_);
    res.jump_tables                 = std::move(jump_tables_);
    res.unresolved_indirect_calls   = std::move(unresolved_icalls_);
    res.unresolved_indirect_jumps   = std::move(unresolved_ijumps_);
    res.insn_stats                  = insn_stats_;
    res.unsupported_insns           = std::move(unsupported_insns_);
    res.top_mnemonics               = std::move(top_mnemonics_);
    res.unique_instructions_decoded = globally_decoded_vas_.size();
    res.total_code_bytes_covered    = total_code_bytes_covered_;
    res.count_excluded_skipped      = count_excluded_skipped_;

    for (const auto& sec : pe_.sections()) {
        if (sec.is_executable()) {
            res.executable_section_bytes += sec.raw_size;
        }
    }
    for (const auto& imp : pe_.imports()) {
        ++res.imports_by_dll[imp.dll_name];
    }

    res.functions.reserve(funcs_.size());
    for (auto& [va, fn] : funcs_) {
        if (fn.origins & kOriginEntryPoint)      ++res.count_entry_point;
        if (fn.origins & kOriginExport)          ++res.count_exports;
        if (fn.origins & kOriginTlsCallback)     ++res.count_tls_callbacks;
        if (fn.origins & kOriginSafeSeh)         ++res.count_safe_seh;
        if (fn.origins & kOriginPdata)           ++res.count_pdata;
        if (fn.origins & kOriginDirectCall)      ++res.count_direct_calls;
        if (fn.origins & kOriginTailJump)        ++res.count_tail_jumps;
        if (fn.origins & kOriginVtableRtti)      ++res.count_vtable_rtti;
        if (fn.origins & kOriginVtableHeuristic) ++res.count_vtable_heuristic;
        if (fn.origins & kOriginRelocCodePtr)    ++res.count_reloc_code_ptr;
        if (fn.origins & kOriginManualToml)      ++res.count_manual_toml;
        if (fn.is_import_thunk)                  ++res.count_import_thunks;
        if (fn.uses_x87)                         ++res.funcs_using_x87;
        if (fn.uses_sse)                         ++res.funcs_using_sse;
        if (fn.uses_seh)                         ++res.funcs_using_seh;
        if (fn.uses_gs_cookie)                   ++res.funcs_using_gs_cookie;
        res.functions.push_back(std::move(fn));
    }

    std::sort(res.functions.begin(), res.functions.end(),
              [](const DiscoveredFunction& a, const DiscoveredFunction& b) {
                  return a.entry_va < b.entry_va;
              });
    std::sort(res.jump_tables.begin(), res.jump_tables.end(),
              [](const DetectedJumpTable& a, const DetectedJumpTable& b) {
                  return a.branch_va < b.branch_va;
              });

    decoder_   = nullptr;
    formatter_ = nullptr;
    return res;
}

} // namespace dfd
