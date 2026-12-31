#include "dfd/codegen.hpp"
#include "dfd/codegen_fp_simd.hpp"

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
#include <fstream>
#include <iomanip>
#include <queue>
#include <sstream>
#include <unordered_set>

namespace dfd {

namespace {

std::string hex32(uint32_t v) {
    char buf[16]{};
    std::snprintf(buf, sizeof(buf), "0x%08Xu", v);
    return std::string(buf);
}

std::string func_symbol(uint32_t va) {
    char buf[24]{};
    std::snprintf(buf, sizeof(buf), "sub_%08X", va);
    return std::string(buf);
}

std::string label_name(uint32_t va) {
    char buf[24]{};
    std::snprintf(buf, sizeof(buf), "L_%08X", va);
    return std::string(buf);
}

std::string escape_c_str(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 4);
    for (char c : s) {
        if (c == '\\' || c == '\"') out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

std::string reg_expr_read(ZydisRegister reg) {
    switch (reg) {
        case ZYDIS_REGISTER_EAX: return "eax";
        case ZYDIS_REGISTER_ECX: return "ecx";
        case ZYDIS_REGISTER_EDX: return "edx";
        case ZYDIS_REGISTER_EBX: return "ebx";
        case ZYDIS_REGISTER_ESP: return "esp";
        case ZYDIS_REGISTER_EBP: return "ebp";
        case ZYDIS_REGISTER_ESI: return "esi";
        case ZYDIS_REGISTER_EDI: return "edi";
        case ZYDIS_REGISTER_AX:  return "dfd::rt::lo16(eax)";
        case ZYDIS_REGISTER_CX:  return "dfd::rt::lo16(ecx)";
        case ZYDIS_REGISTER_DX:  return "dfd::rt::lo16(edx)";
        case ZYDIS_REGISTER_BX:  return "dfd::rt::lo16(ebx)";
        case ZYDIS_REGISTER_SP:  return "dfd::rt::lo16(esp)";
        case ZYDIS_REGISTER_BP:  return "dfd::rt::lo16(ebp)";
        case ZYDIS_REGISTER_SI:  return "dfd::rt::lo16(esi)";
        case ZYDIS_REGISTER_DI:  return "dfd::rt::lo16(edi)";
        case ZYDIS_REGISTER_AL:  return "dfd::rt::lo8(eax)";
        case ZYDIS_REGISTER_CL:  return "dfd::rt::lo8(ecx)";
        case ZYDIS_REGISTER_DL:  return "dfd::rt::lo8(edx)";
        case ZYDIS_REGISTER_BL:  return "dfd::rt::lo8(ebx)";
        case ZYDIS_REGISTER_AH:  return "dfd::rt::hi8(eax)";
        case ZYDIS_REGISTER_CH:  return "dfd::rt::hi8(ecx)";
        case ZYDIS_REGISTER_DH:  return "dfd::rt::hi8(edx)";
        case ZYDIS_REGISTER_BH:  return "dfd::rt::hi8(ebx)";
        default: return "";
    }
}

std::string reg_write_stmt(ZydisRegister reg, const std::string& val_expr) {
    switch (reg) {
        case ZYDIS_REGISTER_EAX: return "eax = static_cast<uint32_t>(" + val_expr + ");";
        case ZYDIS_REGISTER_ECX: return "ecx = static_cast<uint32_t>(" + val_expr + ");";
        case ZYDIS_REGISTER_EDX: return "edx = static_cast<uint32_t>(" + val_expr + ");";
        case ZYDIS_REGISTER_EBX: return "ebx = static_cast<uint32_t>(" + val_expr + ");";
        case ZYDIS_REGISTER_ESP: return "esp = static_cast<uint32_t>(" + val_expr + ");";
        case ZYDIS_REGISTER_EBP: return "ebp = static_cast<uint32_t>(" + val_expr + ");";
        case ZYDIS_REGISTER_ESI: return "esi = static_cast<uint32_t>(" + val_expr + ");";
        case ZYDIS_REGISTER_EDI: return "edi = static_cast<uint32_t>(" + val_expr + ");";
        case ZYDIS_REGISTER_AX:  return "dfd::rt::set_lo16(eax, static_cast<uint16_t>(" + val_expr + "));";
        case ZYDIS_REGISTER_CX:  return "dfd::rt::set_lo16(ecx, static_cast<uint16_t>(" + val_expr + "));";
        case ZYDIS_REGISTER_DX:  return "dfd::rt::set_lo16(edx, static_cast<uint16_t>(" + val_expr + "));";
        case ZYDIS_REGISTER_BX:  return "dfd::rt::set_lo16(ebx, static_cast<uint16_t>(" + val_expr + "));";
        case ZYDIS_REGISTER_SP:  return "dfd::rt::set_lo16(esp, static_cast<uint16_t>(" + val_expr + "));";
        case ZYDIS_REGISTER_BP:  return "dfd::rt::set_lo16(ebp, static_cast<uint16_t>(" + val_expr + "));";
        case ZYDIS_REGISTER_SI:  return "dfd::rt::set_lo16(esi, static_cast<uint16_t>(" + val_expr + "));";
        case ZYDIS_REGISTER_DI:  return "dfd::rt::set_lo16(edi, static_cast<uint16_t>(" + val_expr + "));";
        case ZYDIS_REGISTER_AL:  return "dfd::rt::set_lo8(eax, static_cast<uint8_t>(" + val_expr + "));";
        case ZYDIS_REGISTER_CL:  return "dfd::rt::set_lo8(ecx, static_cast<uint8_t>(" + val_expr + "));";
        case ZYDIS_REGISTER_DL:  return "dfd::rt::set_lo8(edx, static_cast<uint8_t>(" + val_expr + "));";
        case ZYDIS_REGISTER_BL:  return "dfd::rt::set_lo8(ebx, static_cast<uint8_t>(" + val_expr + "));";
        case ZYDIS_REGISTER_AH:  return "dfd::rt::set_hi8(eax, static_cast<uint8_t>(" + val_expr + "));";
        case ZYDIS_REGISTER_CH:  return "dfd::rt::set_hi8(ecx, static_cast<uint8_t>(" + val_expr + "));";
        case ZYDIS_REGISTER_DH:  return "dfd::rt::set_hi8(edx, static_cast<uint8_t>(" + val_expr + "));";
        case ZYDIS_REGISTER_BH:  return "dfd::rt::set_hi8(ebx, static_cast<uint8_t>(" + val_expr + "));";
        default: return "";
    }
}

std::string mem_ea_expr(const ZydisDecodedOperand& op, bool include_segment = true) {
    std::string expr = "0u";
    if (include_segment && op.mem.segment == ZYDIS_REGISTER_FS) {
        expr = "ctx.fs_base";
    }
    if (op.mem.base != ZYDIS_REGISTER_NONE) {
        std::string b = reg_expr_read(op.mem.base);
        if (b.empty()) return "";
        expr = (expr == "0u") ? b : ("(" + expr + " + " + b + ")");
    }
    if (op.mem.index != ZYDIS_REGISTER_NONE) {
        std::string idx = reg_expr_read(op.mem.index);
        if (idx.empty()) return "";
        std::string term = (op.mem.scale > 1)
            ? ("(" + idx + " * " + std::to_string(op.mem.scale) + "u)")
            : idx;
        expr = (expr == "0u") ? term : ("(" + expr + " + " + term + ")");
    }
    if (op.mem.disp.size > 0 && op.mem.disp.value != 0) {
        const uint32_t d = static_cast<uint32_t>(op.mem.disp.value);
        expr = (expr == "0u") ? hex32(d) : ("(" + expr + " + " + hex32(d) + ")");
    }
    return "static_cast<uint32_t>(" + expr + ")";
}

const char* uint_type_for_bits(uint16_t bits) {
    switch (bits) {
        case 8:  return "uint8_t";
        case 16: return "uint16_t";
        case 32: return "uint32_t";
        case 64: return "uint64_t";
        default: return "";
    }
}

const char* sint_type_for_bits(uint16_t bits) {
    switch (bits) {
        case 8:  return "int8_t";
        case 16: return "int16_t";
        case 32: return "int32_t";
        case 64: return "int64_t";
        default: return "";
    }
}

std::string mem_read_call(uint16_t bits, const std::string& ea) {
    switch (bits) {
        case 8:  return "dfd::rt::mem_r8(base, " + ea + ")";
        case 16: return "dfd::rt::mem_r16(base, " + ea + ")";
        case 32: return "dfd::rt::mem_r32(base, " + ea + ")";
        case 64: return "dfd::rt::mem_r64(base, " + ea + ")";
        default: return "";
    }
}

std::string mem_write_call(uint16_t bits, const std::string& ea, const std::string& val) {
    switch (bits) {
        case 8:  return "dfd::rt::mem_w8(base, " + ea + ", static_cast<uint8_t>(" + val + "));";
        case 16: return "dfd::rt::mem_w16(base, " + ea + ", static_cast<uint16_t>(" + val + "));";
        case 32: return "dfd::rt::mem_w32(base, " + ea + ", static_cast<uint32_t>(" + val + "));";
        case 64: return "dfd::rt::mem_w64(base, " + ea + ", static_cast<uint64_t>(" + val + "));";
        default: return "";
    }
}

std::string op_read_expr(const ZydisDecodedOperand& op, uint16_t width_bits, const std::string& cached_ea = "") {
    if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        return reg_expr_read(op.reg.value);
    }
    if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        const uint32_t v = static_cast<uint32_t>(op.imm.value.u);
        if (width_bits == 8)  return "static_cast<uint8_t>(" + hex32(v & 0xFFu) + ")";
        if (width_bits == 16) return "static_cast<uint16_t>(" + hex32(v & 0xFFFFu) + ")";
        return hex32(v);
    }
    if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        const std::string ea = cached_ea.empty() ? mem_ea_expr(op) : cached_ea;
        if (ea.empty()) return "";
        return mem_read_call(width_bits, ea);
    }
    return "";
}

std::string op_write_stmt(const ZydisDecodedOperand& op, const std::string& val_expr, uint16_t width_bits, const std::string& cached_ea = "") {
    if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        return reg_write_stmt(op.reg.value, val_expr);
    }
    if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        const std::string ea = cached_ea.empty() ? mem_ea_expr(op) : cached_ea;
        if (ea.empty()) return "";
        return mem_write_call(width_bits, ea, val_expr);
    }
    return "";
}

// Expressao booleana C++ para condicoes Jcc / CMOVcc / SETcc
std::string cond_expr_for_suffix(ZydisMnemonic m) {
    switch (m) {
        case ZYDIS_MNEMONIC_JO:    case ZYDIS_MNEMONIC_CMOVO:   case ZYDIS_MNEMONIC_SETO:   return "(of != 0)";
        case ZYDIS_MNEMONIC_JNO:   case ZYDIS_MNEMONIC_CMOVNO:  case ZYDIS_MNEMONIC_SETNO:  return "(of == 0)";
        case ZYDIS_MNEMONIC_JB:    case ZYDIS_MNEMONIC_CMOVB:   case ZYDIS_MNEMONIC_SETB:   return "(cf != 0)";
        case ZYDIS_MNEMONIC_JNB:   case ZYDIS_MNEMONIC_CMOVNB:  case ZYDIS_MNEMONIC_SETNB:  return "(cf == 0)";
        case ZYDIS_MNEMONIC_JZ:    case ZYDIS_MNEMONIC_CMOVZ:   case ZYDIS_MNEMONIC_SETZ:   return "(zf != 0)";
        case ZYDIS_MNEMONIC_JNZ:   case ZYDIS_MNEMONIC_CMOVNZ:  case ZYDIS_MNEMONIC_SETNZ:  return "(zf == 0)";
        case ZYDIS_MNEMONIC_JBE:   case ZYDIS_MNEMONIC_CMOVBE:  case ZYDIS_MNEMONIC_SETBE:  return "(cf != 0 || zf != 0)";
        case ZYDIS_MNEMONIC_JNBE:  case ZYDIS_MNEMONIC_CMOVNBE: case ZYDIS_MNEMONIC_SETNBE: return "(cf == 0 && zf == 0)";
        case ZYDIS_MNEMONIC_JS:    case ZYDIS_MNEMONIC_CMOVS:   case ZYDIS_MNEMONIC_SETS:   return "(sf != 0)";
        case ZYDIS_MNEMONIC_JNS:   case ZYDIS_MNEMONIC_CMOVNS:  case ZYDIS_MNEMONIC_SETNS:  return "(sf == 0)";
        case ZYDIS_MNEMONIC_JP:    case ZYDIS_MNEMONIC_CMOVP:   case ZYDIS_MNEMONIC_SETP:   return "(pf != 0)";
        case ZYDIS_MNEMONIC_JNP:   case ZYDIS_MNEMONIC_CMOVNP:  case ZYDIS_MNEMONIC_SETNP:  return "(pf == 0)";
        case ZYDIS_MNEMONIC_JL:    case ZYDIS_MNEMONIC_CMOVL:   case ZYDIS_MNEMONIC_SETL:   return "(sf != of)";
        case ZYDIS_MNEMONIC_JNL:   case ZYDIS_MNEMONIC_CMOVNL:  case ZYDIS_MNEMONIC_SETNL:  return "(sf == of)";
        case ZYDIS_MNEMONIC_JLE:   case ZYDIS_MNEMONIC_CMOVLE:  case ZYDIS_MNEMONIC_SETLE:  return "(zf != 0 || sf != of)";
        case ZYDIS_MNEMONIC_JNLE:  case ZYDIS_MNEMONIC_CMOVNLE: case ZYDIS_MNEMONIC_SETNLE: return "(zf == 0 && sf == of)";
        default: return "";
    }
}

struct DecodedSite {
    uint32_t va = 0;
    ZydisDecodedInstruction insn{};
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
    std::string text;
};

// Mascara de flags x86 para analise de vivacidade intra-funcao (Fase 7)
enum FlagBits : uint8_t {
    kF_None = 0,
    kF_CF   = 1u << 0,
    kF_PF   = 1u << 1,
    kF_AF   = 1u << 2,
    kF_ZF   = 1u << 3,
    kF_SF   = 1u << 4,
    kF_OF   = 1u << 5,
    kF_DF   = 1u << 6,
    kF_OSZAPC = kF_CF | kF_PF | kF_AF | kF_ZF | kF_SF | kF_OF,
    kF_ALL  = kF_OSZAPC | kF_DF,
};

uint8_t flags_used_by_cond(ZydisMnemonic m) {
    switch (m) {
        case ZYDIS_MNEMONIC_JO:    case ZYDIS_MNEMONIC_JNO:
        case ZYDIS_MNEMONIC_CMOVO: case ZYDIS_MNEMONIC_CMOVNO:
        case ZYDIS_MNEMONIC_SETO:  case ZYDIS_MNEMONIC_SETNO:   return kF_OF;
        case ZYDIS_MNEMONIC_JB:    case ZYDIS_MNEMONIC_JNB:
        case ZYDIS_MNEMONIC_CMOVB: case ZYDIS_MNEMONIC_CMOVNB:
        case ZYDIS_MNEMONIC_SETB:  case ZYDIS_MNEMONIC_SETNB:
        case ZYDIS_MNEMONIC_FCMOVB:case ZYDIS_MNEMONIC_FCMOVNB: return kF_CF;
        case ZYDIS_MNEMONIC_JZ:    case ZYDIS_MNEMONIC_JNZ:
        case ZYDIS_MNEMONIC_CMOVZ: case ZYDIS_MNEMONIC_CMOVNZ:
        case ZYDIS_MNEMONIC_SETZ:  case ZYDIS_MNEMONIC_SETNZ:
        case ZYDIS_MNEMONIC_FCMOVE:case ZYDIS_MNEMONIC_FCMOVNE:return kF_ZF;
        case ZYDIS_MNEMONIC_JBE:   case ZYDIS_MNEMONIC_JNBE:
        case ZYDIS_MNEMONIC_CMOVBE:case ZYDIS_MNEMONIC_CMOVNBE:
        case ZYDIS_MNEMONIC_SETBE: case ZYDIS_MNEMONIC_SETNBE:
        case ZYDIS_MNEMONIC_FCMOVBE:case ZYDIS_MNEMONIC_FCMOVNBE:return kF_CF | kF_ZF;
        case ZYDIS_MNEMONIC_JS:    case ZYDIS_MNEMONIC_JNS:
        case ZYDIS_MNEMONIC_CMOVS: case ZYDIS_MNEMONIC_CMOVNS:
        case ZYDIS_MNEMONIC_SETS:  case ZYDIS_MNEMONIC_SETNS:   return kF_SF;
        case ZYDIS_MNEMONIC_JP:    case ZYDIS_MNEMONIC_JNP:
        case ZYDIS_MNEMONIC_CMOVP: case ZYDIS_MNEMONIC_CMOVNP:
        case ZYDIS_MNEMONIC_SETP:  case ZYDIS_MNEMONIC_SETNP:
        case ZYDIS_MNEMONIC_FCMOVU:case ZYDIS_MNEMONIC_FCMOVNU: return kF_PF;
        case ZYDIS_MNEMONIC_JL:    case ZYDIS_MNEMONIC_JNL:
        case ZYDIS_MNEMONIC_CMOVL: case ZYDIS_MNEMONIC_CMOVNL:
        case ZYDIS_MNEMONIC_SETL:  case ZYDIS_MNEMONIC_SETNL:   return kF_SF | kF_OF;
        case ZYDIS_MNEMONIC_JLE:   case ZYDIS_MNEMONIC_JNLE:
        case ZYDIS_MNEMONIC_CMOVLE:case ZYDIS_MNEMONIC_CMOVNLE:
        case ZYDIS_MNEMONIC_SETLE: case ZYDIS_MNEMONIC_SETNLE:  return kF_ZF | kF_SF | kF_OF;
        default: return kF_None;
    }
}

void compute_insn_flag_use_def(const ZydisDecodedInstruction& insn, uint8_t& use, uint8_t& def) {
    use = kF_None;
    def = kF_None;
    const auto m = insn.mnemonic;

    if (uint8_t cu = flags_used_by_cond(m); cu != kF_None) {
        use = cu;
        return;
    }

    switch (m) {
        case ZYDIS_MNEMONIC_ADD: case ZYDIS_MNEMONIC_SUB: case ZYDIS_MNEMONIC_CMP:
        case ZYDIS_MNEMONIC_NEG: case ZYDIS_MNEMONIC_AND: case ZYDIS_MNEMONIC_OR:
        case ZYDIS_MNEMONIC_XOR: case ZYDIS_MNEMONIC_TEST:
        case ZYDIS_MNEMONIC_XADD: case ZYDIS_MNEMONIC_CMPXCHG:
        case ZYDIS_MNEMONIC_COMISS: case ZYDIS_MNEMONIC_UCOMISS:
        case ZYDIS_MNEMONIC_COMISD: case ZYDIS_MNEMONIC_UCOMISD:
        case ZYDIS_MNEMONIC_FCOMI: case ZYDIS_MNEMONIC_FCOMIP:
        case ZYDIS_MNEMONIC_FUCOMI: case ZYDIS_MNEMONIC_FUCOMIP:
            def = kF_OSZAPC;
            break;
        case ZYDIS_MNEMONIC_ADC: case ZYDIS_MNEMONIC_SBB:
            use = kF_CF;
            def = kF_OSZAPC;
            break;
        case ZYDIS_MNEMONIC_INC: case ZYDIS_MNEMONIC_DEC:
            def = kF_PF | kF_AF | kF_ZF | kF_SF | kF_OF; // INC/DEC preservam CF!
            break;
        case ZYDIS_MNEMONIC_RCL: case ZYDIS_MNEMONIC_RCR:
            use = kF_CF;
            break;
        case ZYDIS_MNEMONIC_CMC:
            use = kF_CF; def = kF_CF;
            break;
        case ZYDIS_MNEMONIC_CLC: case ZYDIS_MNEMONIC_STC:
            def = kF_CF;
            break;
        case ZYDIS_MNEMONIC_CLD: case ZYDIS_MNEMONIC_STD:
            def = kF_DF;
            break;
        case ZYDIS_MNEMONIC_LAHF:
            use = kF_CF | kF_PF | kF_AF | kF_ZF | kF_SF;
            break;
        case ZYDIS_MNEMONIC_SAHF:
            def = kF_CF | kF_PF | kF_AF | kF_ZF | kF_SF;
            break;
        case ZYDIS_MNEMONIC_PUSHFD:
        case ZYDIS_MNEMONIC_CALL:
        case ZYDIS_MNEMONIC_RET:
            // Limites de funcao/chamadas preservam todos os flags no contexto
            use = kF_ALL;
            break;
        case ZYDIS_MNEMONIC_POPFD:
            def = kF_ALL;
            break;
        case ZYDIS_MNEMONIC_LOOPE: case ZYDIS_MNEMONIC_LOOPNE:
            use = kF_ZF;
            break;
        case ZYDIS_MNEMONIC_MOVSB: case ZYDIS_MNEMONIC_MOVSW: case ZYDIS_MNEMONIC_MOVSD:
        case ZYDIS_MNEMONIC_STOSB: case ZYDIS_MNEMONIC_STOSW: case ZYDIS_MNEMONIC_STOSD:
        case ZYDIS_MNEMONIC_LODSB: case ZYDIS_MNEMONIC_LODSW: case ZYDIS_MNEMONIC_LODSD:
            use = kF_DF;
            break;
        case ZYDIS_MNEMONIC_SCASB: case ZYDIS_MNEMONIC_SCASW: case ZYDIS_MNEMONIC_SCASD:
        case ZYDIS_MNEMONIC_CMPSB: case ZYDIS_MNEMONIC_CMPSW: case ZYDIS_MNEMONIC_CMPSD:
            use = kF_DF | kF_ZF; // com REP e ecx==0 pode manter zf
            break;
        default:
            // Conservador para shifts com count possivelmente 0 (que nao alteram flags) ou instrucoes raras
            break;
    }
}

} // namespace

CodeGenerator::CodeGenerator(const PeImage& pe, const GameConfig& config, const AnalysisResult& analysis)
    : pe_(pe), config_(config), analysis_(analysis) {
    for (const auto& fn : analysis_.functions) {
        func_by_va_[fn.entry_va] = &fn;
    }
    for (const auto& jt : analysis_.jump_tables) {
        jt_by_branch_va_[jt.branch_va] = &jt;
    }
    for (uint32_t i = 0; i < pe_.imports().size(); ++i) {
        iat_va_to_import_id_[pe_.imports()[i].iat_va] = i;
    }
}

std::string CodeGenerator::generate_single_function_cpp(
    const DiscoveredFunction& fn,
    bool emit_comments,
    bool enable_flag_liveness,
    CodegenStats* accum_stats,
    bool abi_dead_flags,
    FlagSummary* summary_only) {

    ZydisDecoder dec{};
    ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
    ZydisFormatter fmt{};
    ZydisFormatterInit(&fmt, ZYDIS_FORMATTER_STYLE_INTEL);

    // 1. Coleta todas as instrucoes alcancaveis desta funcao (BFS de blocos)
    std::map<uint32_t, DecodedSite> sites;
    std::unordered_set<uint32_t> label_vas;
    std::queue<uint32_t> q;
    std::unordered_set<uint32_t> queued;
    q.push(fn.entry_va);
    queued.insert(fn.entry_va);

    constexpr size_t kMaxInsns = 65536;
    while (!q.empty() && sites.size() < kMaxInsns) {
        uint32_t pc = q.front();
        q.pop();

        while (sites.size() < kMaxInsns) {
            if (sites.contains(pc)) break;
            if (!pe_.is_va_in_executable_section(pc)) break;
            auto slice = pe_.slice_at_va(pc, 15);
            if (slice.empty()) break;

            DecodedSite ds{};
            ds.va = pc;
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, slice.data(), slice.size(), &ds.insn, ds.ops))) {
                break;
            }
            char buf[192]{};
            if (summary_only) {
                // So a analise de flags: o texto nao e usado
            } else if (ZYAN_SUCCESS(ZydisFormatterFormatInstruction(&fmt, &ds.insn, ds.ops, ds.insn.operand_count_visible, buf, sizeof(buf), pc, ZYAN_NULL))) {
                ds.text = buf;
            } else {
                const char* m = ZydisMnemonicGetString(ds.insn.mnemonic);
                ds.text = m ? m : "invalid";
            }

            const uint32_t next_pc = pc + ds.insn.length;
            const auto insn = ds.insn;
            const auto op0  = ds.ops[0];
            sites.emplace(pc, std::move(ds));

            if (insn.meta.category == ZYDIS_CATEGORY_COND_BR && insn.operand_count_visible >= 1 &&
                op0.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                ZyanU64 t64 = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &op0, pc, &t64))) {
                    const uint32_t t = static_cast<uint32_t>(t64);
                    const bool is_other_func = (t != fn.entry_va && func_by_va_.contains(t));
                    if (!is_other_func && pe_.is_va_in_executable_section(t)) {
                        label_vas.insert(t);
                        if (queued.insert(t).second) q.push(t);
                    }
                }
                if (queued.insert(next_pc).second) q.push(next_pc);
                break;
            }

            if (insn.mnemonic == ZYDIS_MNEMONIC_JMP) {
                if (insn.operand_count_visible >= 1 && op0.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    ZyanU64 t64 = 0;
                    if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &op0, pc, &t64))) {
                        const uint32_t t = static_cast<uint32_t>(t64);
                        const bool is_other_func = (t != fn.entry_va && func_by_va_.contains(t));
                        const int64_t dist = static_cast<int64_t>(t) - static_cast<int64_t>(fn.entry_va);
                        const bool far_jump = (dist < -0x1000 || dist > 0x20000);
                        if (!is_other_func && !(config_.analysis.follow_tail_jumps && far_jump) &&
                            pe_.is_va_in_executable_section(t)) {
                            label_vas.insert(t);
                            if (queued.insert(t).second) q.push(t);
                        }
                    }
                } else if (auto it = jt_by_branch_va_.find(pc); it != jt_by_branch_va_.end()) {
                    for (uint32_t t : it->second->targets) {
                        if (pe_.is_va_in_executable_section(t)) {
                            label_vas.insert(t);
                            if (queued.insert(t).second) q.push(t);
                        }
                    }
                }
                break;
            }

            if (insn.mnemonic == ZYDIS_MNEMONIC_RET ||
                insn.mnemonic == ZYDIS_MNEMONIC_UD2 ||
                insn.mnemonic == ZYDIS_MNEMONIC_HLT ||
                insn.mnemonic == ZYDIS_MNEMONIC_IRET ||
                insn.mnemonic == ZYDIS_MNEMONIC_IRETD) {
                break;
            }

            // Se a proxima instrucao e inicio de outra funcao conhecida, para aqui (fallthrough tail-call)
            if (next_pc != fn.entry_va && func_by_va_.contains(next_pc)) {
                break;
            }
            pc = next_pc;
        }
    }

    // 1.5 Analise de vivacidade de flags intra-funcao (backward dataflow fixpoint)
    auto flags_of = [](const std::unordered_map<uint32_t, uint8_t>& map, uint32_t va) -> uint8_t {
        auto it = map.find(va);
        return it == map.end() ? uint8_t(kF_None) : it->second;
    };
    auto direct_target = [&](const DecodedSite& ds) -> uint32_t {
        ZyanU64 t64 = 0;
        if (ds.insn.operand_count_visible >= 1 && ds.ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
            ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ds.insn, &ds.ops[0], ds.va, &t64)) &&
            func_by_va_.contains(static_cast<uint32_t>(t64))) {
            return static_cast<uint32_t>(t64);
        }
        return 0;
    };
    const uint8_t flags_returned = flags_of(flags_at_return_, fn.entry_va);
    std::unordered_map<uint32_t, uint8_t> live_out_flags;
    if (enable_flag_liveness && !sites.empty()) {
        std::unordered_map<uint32_t, std::vector<uint32_t>> succs;
        std::unordered_map<uint32_t, uint8_t> exit_live_mask;
        std::unordered_map<uint32_t, uint8_t> use_map, def_map, live_in;
        const uint8_t ret_exit_mask = abi_dead_flags ? static_cast<uint8_t>(kF_DF | flags_returned) : uint8_t(kF_ALL);
        // Saida da funcao para um destino: se ele e conhecido vale o que ele le; se nao, tudo fica vivo.
        auto exit_to = [&](uint32_t t) -> uint8_t {
            if (!abi_dead_flags) return kF_ALL;
            if (t != 0 && func_by_va_.contains(t)) {
                if (summary_only) summary_only->tail_targets.push_back(t);
                return static_cast<uint8_t>(kF_DF | flags_of(flags_at_entry_, t));
            }
            return summary_only ? kF_DF : kF_ALL;
        };

        for (const auto& [va, ds] : sites) {
            uint8_t u = 0, d = 0;
            compute_insn_flag_use_def(ds.insn, u, d);
            if (abi_dead_flags && (ds.insn.mnemonic == ZYDIS_MNEMONIC_CALL || ds.insn.mnemonic == ZYDIS_MNEMONIC_RET)) {
                // Na ABI Win32 C/C++ (cdecl/stdcall/thiscall), CF..OF sao caller-clobbered; apenas DF e preservado
                u = kF_DF;
                if (const uint32_t t = direct_target(ds); t != 0 && ds.insn.mnemonic == ZYDIS_MNEMONIC_CALL) {
                    u |= flags_of(flags_at_entry_, t);
                }
                if (ds.insn.mnemonic == ZYDIS_MNEMONIC_CALL) d = kF_OSZAPC;
            }
            use_map[va] = u;
            def_map[va] = d;
            live_in[va] = 0;
            live_out_flags[va] = 0;

            const uint32_t next_pc = va + ds.insn.length;
            const auto m = ds.insn.mnemonic;
            auto& sc = succs[va];

            if (ds.insn.meta.category == ZYDIS_CATEGORY_COND_BR && ds.insn.operand_count_visible >= 1 &&
                ds.ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                ZyanU64 t64 = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ds.insn, &ds.ops[0], va, &t64))) {
                    const uint32_t t = static_cast<uint32_t>(t64);
                    if (sites.contains(t)) sc.push_back(t);
                    else exit_live_mask[va] |= exit_to(t);
                }
                if (sites.contains(next_pc)) sc.push_back(next_pc);
                else exit_live_mask[va] |= exit_to(next_pc);
            } else if (m == ZYDIS_MNEMONIC_JMP) {
                if (ds.insn.operand_count_visible >= 1 && ds.ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    ZyanU64 t64 = 0;
                    if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ds.insn, &ds.ops[0], va, &t64))) {
                        const uint32_t t = static_cast<uint32_t>(t64);
                        if (sites.contains(t)) sc.push_back(t);
                        else exit_live_mask[va] |= exit_to(t);
                    }
                } else if (auto jtit = jt_by_branch_va_.find(va); jtit != jt_by_branch_va_.end()) {
                    for (uint32_t t : jtit->second->targets) {
                        if (sites.contains(t)) sc.push_back(t);
                    }
                    exit_live_mask[va] |= exit_to(0); // default -> x86_icall
                } else {
                    exit_live_mask[va] |= exit_to(0);
                }
            } else if (m == ZYDIS_MNEMONIC_RET || m == ZYDIS_MNEMONIC_UD2 || m == ZYDIS_MNEMONIC_HLT ||
                       m == ZYDIS_MNEMONIC_IRET || m == ZYDIS_MNEMONIC_IRETD) {
                exit_live_mask[va] |= ret_exit_mask;
            } else {
                if (sites.contains(next_pc)) sc.push_back(next_pc);
                else exit_live_mask[va] |= exit_to(next_pc); // fallthrough para chunk/split externo
            }
        }

        bool changed = true;
        for (int iter = 0; iter < 64 && changed; ++iter) {
            changed = false;
            for (auto it = sites.rbegin(); it != sites.rend(); ++it) {
                const uint32_t va = it->first;
                uint8_t out_f = exit_live_mask[va];
                for (uint32_t s : succs[va]) out_f |= live_in[s];
                const uint8_t in_f = static_cast<uint8_t>(use_map[va] | (out_f & ~def_map[va]));
                if (out_f != live_out_flags[va] || in_f != live_in[va]) {
                    live_out_flags[va] = out_f;
                    live_in[va] = in_f;
                    changed = true;
                }
            }
        }
    }

    if (summary_only) {
        for (const auto& [va, ds] : sites) {
            if (ds.insn.mnemonic != ZYDIS_MNEMONIC_CALL) continue;
            const uint8_t after = live_out_flags[va] & kF_OSZAPC;
            if (const uint32_t t = direct_target(ds); t != 0) {
                summary_only->calls.emplace_back(t, after);
            } else if (after != 0) {
                ++summary_only->indirect_live;
            }
        }
        // Um bloco com VA menor nao muda a entrada: a vivacidade e a do proprio entry_va.
        if (auto it = sites.find(fn.entry_va); it != sites.end()) {
            uint8_t u = 0, d = 0;
            compute_insn_flag_use_def(it->second.insn, u, d);
            if (it->second.insn.mnemonic == ZYDIS_MNEMONIC_CALL) {
                const uint32_t t = direct_target(it->second);
                u = t ? flags_of(flags_at_entry_, t) : uint8_t(kF_None);
                d = kF_OSZAPC;
            } else if (it->second.insn.mnemonic == ZYDIS_MNEMONIC_RET) {
                u = flags_returned;
            }
            summary_only->live_at_entry = static_cast<uint8_t>((u | (live_out_flags[fn.entry_va] & ~d)) & kF_OSZAPC);
        }
        return {};
    }

    // Garante que todo fallthrough nao-adjacente e todo destino interno de branch tenha label declarado
    for (auto it = sites.begin(); it != sites.end(); ++it) {
        const auto& ds = it->second;
        const uint32_t pc = it->first;
        const uint32_t next_pc = pc + ds.insn.length;
        auto next_it = std::next(it);
        if (sites.contains(next_pc) && (next_it == sites.end() || next_it->first != next_pc)) {
            label_vas.insert(next_pc);
        }
        if ((ds.insn.meta.category == ZYDIS_CATEGORY_COND_BR || ds.insn.mnemonic == ZYDIS_MNEMONIC_JMP) &&
            ds.insn.operand_count_visible >= 1 && ds.ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            ZyanU64 t64 = 0;
            if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ds.insn, &ds.ops[0], pc, &t64))) {
                const uint32_t t = static_cast<uint32_t>(t64);
                if (sites.contains(t)) {
                    label_vas.insert(t);
                }
            }
        }
    }

    // CALL e RET so salvam e recarregam as flags onde a analise entre funcoes achou quem as leia. O DF vale 0 nas chamadas
    // pela ABI; a funcao que o muda mantem o caminho completo. Saltos para fora da funcao continuam salvando tudo.
    bool gpr_only_calls = abi_dead_flags && enable_flag_liveness;
    for (const auto& [va, ds] : sites) {
        const auto mn = ds.insn.mnemonic;
        if (mn == ZYDIS_MNEMONIC_STD || mn == ZYDIS_MNEMONIC_CLD || mn == ZYDIS_MNEMONIC_POPF || mn == ZYDIS_MNEMONIC_POPFD) {
            gpr_only_calls = false;
            break;
        }
    }
    auto flush_text = [&](uint8_t needed) { return gpr_only_calls && needed == 0 ? "DFD_FLUSH_GPR();" : "DFD_FLUSH_CTX();"; };
    auto reload_text = [&](uint8_t needed) { return gpr_only_calls && needed == 0 ? "DFD_RELOAD_GPR();" : "DFD_RELOAD_CTX();"; };

    // 2. Emite assinatura + alias fraco
    const std::string sym = func_symbol(fn.entry_va);
    std::ostringstream o;
    o << "// Funcao " << fn.name << " @ " << format_va(fn.entry_va)
      << " (origens: " << format_origins(fn.origins) << ", insns: " << sites.size() << ")\n";
    // O contexto fica fora da memoria do guest. Sem o __restrict, cada escrita do jogo (uint8_t*) obrigava o compilador a
    // recarregar a pilha x87, as flags e os XMM do contexto.
    o << "extern \"C\" void __imp__" << sym
      << "(dfd::rt::X86Context& __restrict ctx, uint8_t* __restrict base) {\n";
    o << "    (void)base;\n";
    if (config_.codegen.longjmp_address != 0 && fn.entry_va == config_.codegen.longjmp_address) {
        o << "    dfd::rt::guest_longjmp(ctx, base); // so volta se nao houver ponto do host para este jmp_buf\n";
    }
    o << "    DFD_LOAD_CTX();\n";
    o << "    uint8_t cf = ctx.cf, pf = ctx.pf, af = ctx.af, zf = ctx.zf, sf = ctx.sf, of = ctx.of, df = ctx.df;\n";
    o << "    (void)eax; (void)ecx; (void)edx; (void)ebx; (void)esp; (void)ebp; (void)esi; (void)edi;\n";
    o << "    (void)cf; (void)pf; (void)af; (void)zf; (void)sf; (void)of; (void)df;\n";
    if (!sites.empty() && sites.begin()->first != fn.entry_va && sites.contains(fn.entry_va)) {
        // Caso raro: bloco com VA menor que entry_va; garante entrada no entry_va!
        label_vas.insert(fn.entry_va);
        o << "    goto " << label_name(fn.entry_va) << ";\n";
    }

    auto emit_trap = [&](const DecodedSite& ds, const std::string& reason = "") {
        const std::string msg = reason.empty() ? ds.text : (ds.text + " [" + reason + "]");
        o << "    ctx.eip_atual = " << hex32(ds.va) << "; DFD_FLUSH_CTX(); "
          << "x86_trap(ctx, " << hex32(ds.va) << ", \"" << escape_c_str(msg) << "\"); DFD_RELOAD_CTX();\n";
        if (accum_stats) {
            ++accum_stats->traps_emitted;
            const char* ms = ZydisMnemonicGetString(ds.insn.mnemonic);
            ++accum_stats->trap_mnemonics[ms ? ms : "invalid"];
        }
    };

    // 3. Emite cada instrucao na ordem de endereco
    for (auto it = sites.begin(); it != sites.end(); ++it) {
        const auto& ds = it->second;
        const uint32_t pc = ds.va;
        const uint32_t next_pc = pc + ds.insn.length;
        const auto& insn = ds.insn;
        const auto* ops  = ds.ops;

        if (accum_stats) ++accum_stats->instructions_emitted;

        if (label_vas.contains(pc)) {
            o << label_name(pc) << ":\n";
        }
        if (emit_comments) {
            o << "    // " << format_va(pc) << ": " << ds.text << "\n";
        }

        const auto m = insn.mnemonic;
        const uint8_t live_flags = enable_flag_liveness
            ? (live_out_flags.contains(pc) ? live_out_flags.at(pc) : static_cast<uint8_t>(kF_ALL))
            : static_cast<uint8_t>(kF_ALL);
        bool handled = false;

        // --- NOP / PAUSE / FENCES / INT3 ---
        if (m == ZYDIS_MNEMONIC_PAUSE) {
            o << "    dfd::rt::cpu_pause_hint();\n";
            handled = true;
        } else if (m == ZYDIS_MNEMONIC_NOP ||
            m == ZYDIS_MNEMONIC_LFENCE || m == ZYDIS_MNEMONIC_SFENCE || m == ZYDIS_MNEMONIC_MFENCE) {
            handled = true;
        } else if (m == ZYDIS_MNEMONIC_INT3) {
            o << "    ctx.eip_atual = " << hex32(pc) << ";\n";
            handled = true;
        }
        // --- FLAGS SIMPLES ---
        else if (m == ZYDIS_MNEMONIC_CLC) { o << "    cf = 0;\n"; handled = true; }
        else if (m == ZYDIS_MNEMONIC_STC) { o << "    cf = 1;\n"; handled = true; }
        else if (m == ZYDIS_MNEMONIC_CMC) { o << "    cf ^= 1u;\n"; handled = true; }
        else if (m == ZYDIS_MNEMONIC_CLD) { o << "    df = 0;\n"; handled = true; }
        else if (m == ZYDIS_MNEMONIC_STD) { o << "    df = 1;\n"; handled = true; }
        else if (m == ZYDIS_MNEMONIC_LAHF) {
            o << "    dfd::rt::set_hi8(eax, static_cast<uint8_t>(dfd::rt::pack_eflags(cf, pf, af, zf, sf, of, df) & 0xFFu));\n";
            handled = true;
        } else if (m == ZYDIS_MNEMONIC_SAHF) {
            o << "    { uint8_t ah = dfd::rt::hi8(eax); cf = ah & 1u; pf = (ah >> 2) & 1u; af = (ah >> 4) & 1u; zf = (ah >> 6) & 1u; sf = (ah >> 7) & 1u; }\n";
            handled = true;
        }
        // --- CONVERSOES DE SINAL / BSWAP ---
        else if (m == ZYDIS_MNEMONIC_CBW) {
            o << "    dfd::rt::set_lo16(eax, static_cast<uint16_t>(static_cast<int16_t>(static_cast<int8_t>(dfd::rt::lo8(eax)))));\n";
            handled = true;
        } else if (m == ZYDIS_MNEMONIC_CWDE) {
            o << "    eax = static_cast<uint32_t>(static_cast<int32_t>(static_cast<int16_t>(dfd::rt::lo16(eax))));\n";
            handled = true;
        } else if (m == ZYDIS_MNEMONIC_CWD) {
            o << "    dfd::rt::set_lo16(edx, (static_cast<int16_t>(dfd::rt::lo16(eax)) < 0) ? 0xFFFFu : 0u);\n";
            handled = true;
        } else if (m == ZYDIS_MNEMONIC_CDQ) {
            o << "    edx = (static_cast<int32_t>(eax) < 0) ? 0xFFFFFFFFu : 0u;\n";
            handled = true;
        } else if (m == ZYDIS_MNEMONIC_BSWAP && insn.operand_count_visible >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[0].size == 32) {
            std::string r = reg_expr_read(ops[0].reg.value);
            if (!r.empty()) {
                o << "    " << r << " = dfd::rt::op_bswap32(" << r << ");\n";
                handled = true;
            }
        }
        // --- MOV / MOVZX / MOVSX / LEA / XLAT ---
        else if (m == ZYDIS_MNEMONIC_XLAT) {
            o << "    dfd::rt::set_lo8(eax, dfd::rt::mem_r8(base, static_cast<uint32_t>(ebx + dfd::rt::lo8(eax))));\n";
            handled = true;
        } else if (m == ZYDIS_MNEMONIC_MOV && insn.operand_count_visible >= 2 &&
                   ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                   ops[1].reg.value >= ZYDIS_REGISTER_ES && ops[1].reg.value <= ZYDIS_REGISTER_GS) {
            // Leitura de seletor de segmento (ex.: CRT __report_gsfailure): valores padrao Win32
            uint16_t sel = 0x23u;
            if (ops[1].reg.value == ZYDIS_REGISTER_CS) sel = 0x1Bu;
            else if (ops[1].reg.value == ZYDIS_REGISTER_FS) sel = 0x3Bu;
            else if (ops[1].reg.value == ZYDIS_REGISTER_GS) sel = 0x00u;
            std::string stmt = op_write_stmt(ops[0], std::to_string(sel) + "u", ops[0].size);
            if (!stmt.empty()) { o << "    " << stmt << "\n"; handled = true; }
        } else if (m == ZYDIS_MNEMONIC_MOV && insn.operand_count_visible >= 2) {
            const uint16_t w = ops[0].size;
            if (w == 8 || w == 16 || w == 32) {
                std::string rhs = op_read_expr(ops[1], w);
                std::string stmt = op_write_stmt(ops[0], rhs, w);
                if (!rhs.empty() && !stmt.empty()) {
                    o << "    " << stmt << "\n";
                    handled = true;
                }
            }
        } else if (m == ZYDIS_MNEMONIC_MOVZX && insn.operand_count_visible >= 2) {
            const uint16_t dw = ops[0].size;
            const uint16_t sw = ops[1].size;
            std::string rhs = op_read_expr(ops[1], sw);
            std::string stmt = op_write_stmt(ops[0], "static_cast<" + std::string(uint_type_for_bits(dw)) + ">(" + rhs + ")", dw);
            if (!rhs.empty() && !stmt.empty()) {
                o << "    " << stmt << "\n";
                handled = true;
            }
        } else if (m == ZYDIS_MNEMONIC_MOVSX && insn.operand_count_visible >= 2) {
            const uint16_t dw = ops[0].size;
            const uint16_t sw = ops[1].size;
            std::string rhs = op_read_expr(ops[1], sw);
            std::string sext = "static_cast<" + std::string(uint_type_for_bits(dw)) + ">(static_cast<" +
                               std::string(sint_type_for_bits(dw)) + ">(static_cast<" +
                               std::string(sint_type_for_bits(sw)) + ">(" + rhs + ")))";
            std::string stmt = op_write_stmt(ops[0], sext, dw);
            if (!rhs.empty() && !stmt.empty()) {
                o << "    " << stmt << "\n";
                handled = true;
            }
        } else if (m == ZYDIS_MNEMONIC_LEA && insn.operand_count_visible >= 2 && ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            std::string ea = mem_ea_expr(ops[1], false);
            std::string stmt = op_write_stmt(ops[0], ea, ops[0].size);
            if (!ea.empty() && !stmt.empty()) {
                o << "    " << stmt << "\n";
                handled = true;
            }
        }
        // --- XCHG ---
        else if (m == ZYDIS_MNEMONIC_XCHG && insn.operand_count_visible >= 2) {
            const uint16_t w = ops[0].size;
            if (w == 8 || w == 16 || w == 32) {
                const char* ut = uint_type_for_bits(w);
                std::string ea0 = ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY ? mem_ea_expr(ops[0]) : "";
                std::string ea1 = ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY ? mem_ea_expr(ops[1]) : "";
                std::string r0 = op_read_expr(ops[0], w, ea0.empty() ? "" : "ea0");
                std::string r1 = op_read_expr(ops[1], w, ea1.empty() ? "" : "ea1");
                std::string w0 = op_write_stmt(ops[0], "v1", w, ea0.empty() ? "" : "ea0");
                std::string w1 = op_write_stmt(ops[1], "v0", w, ea1.empty() ? "" : "ea1");
                if (!r0.empty() && !r1.empty() && !w0.empty() && !w1.empty()) {
                    o << "    { ";
                    if (!ea0.empty()) o << "uint32_t ea0 = " << ea0 << "; ";
                    if (!ea1.empty()) o << "uint32_t ea1 = " << ea1 << "; ";
                    o << ut << " v0 = " << r0 << "; " << ut << " v1 = " << r1 << "; " << w0 << " " << w1 << " }\n";
                    handled = true;
                }
            }
        }
        // --- CMOVcc / SETcc ---
        else if (insn.meta.category == ZYDIS_CATEGORY_CMOV && insn.operand_count_visible >= 2) {
            std::string cond = cond_expr_for_suffix(m);
            const uint16_t w = ops[0].size;
            std::string rhs = op_read_expr(ops[1], w);
            std::string stmt = op_write_stmt(ops[0], rhs, w);
            if (!cond.empty() && !rhs.empty() && !stmt.empty()) {
                o << "    if " << cond << " { " << stmt << " }\n";
                handled = true;
            }
        } else if (insn.meta.category == ZYDIS_CATEGORY_SETCC && insn.operand_count_visible >= 1) {
            std::string cond = cond_expr_for_suffix(m);
            std::string stmt = op_write_stmt(ops[0], "(" + cond + " ? 1u : 0u)", 8);
            if (!cond.empty() && !stmt.empty()) {
                o << "    " << stmt << "\n";
                handled = true;
            }
        }
        // --- PILHA (PUSH / POP / PUSHAD / POPAD / PUSHFD / POPFD / LEAVE) ---
        else if (m == ZYDIS_MNEMONIC_PUSH && insn.operand_count_visible >= 1) {
            const uint16_t w = ops[0].size;
            if (w == 32) {
                std::string v = op_read_expr(ops[0], 32);
                if (!v.empty()) {
                    o << "    { uint32_t pv = " << v << "; DFD_PUSH32(pv); }\n";
                    handled = true;
                }
            } else if (w == 16) {
                std::string v = op_read_expr(ops[0], 16);
                if (!v.empty()) {
                    o << "    { uint16_t pv = " << v << "; esp -= 2u; dfd::rt::mem_w16(base, esp, pv); }\n";
                    handled = true;
                }
            } else if (w == 8 && ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                const uint32_t sv = static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(ops[0].imm.value.u & 0xFFu)));
                o << "    DFD_PUSH32(" << hex32(sv) << ");\n";
                handled = true;
            }
        } else if (m == ZYDIS_MNEMONIC_POP && insn.operand_count_visible >= 1) {
            const uint16_t w = ops[0].size;
            if (w == 32) {
                // Em x86, pop [esp+...] usa o ESP ja incrementado de +4 antes de calcular o EA!
                o << "    { uint32_t pv = dfd::rt::mem_r32(base, esp); esp += 4u; ";
                std::string stmt = op_write_stmt(ops[0], "pv", 32);
                if (!stmt.empty()) {
                    o << stmt << " }\n";
                    handled = true;
                }
            } else if (w == 16) {
                std::string stmt = op_write_stmt(ops[0], "pv", 16);
                if (!stmt.empty()) {
                    o << "    { uint16_t pv = dfd::rt::mem_r16(base, esp); esp += 2u; " << stmt << " }\n";
                    handled = true;
                }
            }
        } else if (m == ZYDIS_MNEMONIC_PUSHAD) {
            o << "    { uint32_t tmp_esp = esp; DFD_PUSH32(eax); DFD_PUSH32(ecx); DFD_PUSH32(edx); DFD_PUSH32(ebx); "
              << "DFD_PUSH32(tmp_esp); DFD_PUSH32(ebp); DFD_PUSH32(esi); DFD_PUSH32(edi); }\n";
            handled = true;
        } else if (m == ZYDIS_MNEMONIC_POPAD) {
            o << "    { uint32_t dummy_esp = 0; DFD_POP32(edi); DFD_POP32(esi); DFD_POP32(ebp); DFD_POP32(dummy_esp); "
              << "DFD_POP32(ebx); DFD_POP32(edx); DFD_POP32(ecx); DFD_POP32(eax); (void)dummy_esp; }\n";
            handled = true;
        } else if (m == ZYDIS_MNEMONIC_PUSHFD) {
            o << "    DFD_PUSH32(dfd::rt::pack_eflags(cf, pf, af, zf, sf, of, df));\n";
            handled = true;
        } else if (m == ZYDIS_MNEMONIC_POPFD) {
            o << "    { uint32_t fl = 0; DFD_POP32(fl); dfd::rt::unpack_eflags(fl, cf, pf, af, zf, sf, of, df); }\n";
            handled = true;
        } else if (m == ZYDIS_MNEMONIC_LEAVE) {
            o << "    esp = ebp; DFD_POP32(ebp);\n";
            handled = true;
        }
        // --- ALU BINARIA (ADD, ADC, SUB, SBB, CMP, AND, OR, XOR, TEST) ---
        else if ((m == ZYDIS_MNEMONIC_ADD || m == ZYDIS_MNEMONIC_ADC ||
                  m == ZYDIS_MNEMONIC_SUB || m == ZYDIS_MNEMONIC_SBB ||
                  m == ZYDIS_MNEMONIC_CMP || m == ZYDIS_MNEMONIC_AND ||
                  m == ZYDIS_MNEMONIC_OR  || m == ZYDIS_MNEMONIC_XOR ||
                  m == ZYDIS_MNEMONIC_TEST) && insn.operand_count_visible >= 2) {
            const uint16_t w = ops[0].size;
            if (w == 8 || w == 16 || w == 32) {
                const char* ut = uint_type_for_bits(w);
                const bool is_mem0 = (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY);
                std::string ea0 = is_mem0 ? mem_ea_expr(ops[0]) : "";
                std::string a = op_read_expr(ops[0], w, is_mem0 ? "ea" : "");
                std::string b = op_read_expr(ops[1], w);
                // Imediato de 8 bits em instrucoes de 16/32 bits tem sign-extension em x86!
                if (ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ops[1].size < w) {
                    const uint32_t sext = static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(ops[1].imm.value.u & 0xFFu)));
                    b = "static_cast<" + std::string(ut) + ">(" + hex32(sext) + ")";
                }
                if (!a.empty() && !b.empty()) {
                    o << "    { ";
                    if (is_mem0) o << "uint32_t ea = " << ea0 << "; ";
                    o << ut << " va = " << a << "; " << ut << " vb = " << b << "; ";
                    if (m == ZYDIS_MNEMONIC_ADD) {
                        if ((live_flags & kF_OSZAPC) == 0) {
                            o << ut << " vr = static_cast<" << ut << ">(va + vb); " << op_write_stmt(ops[0], "vr", w, is_mem0 ? "ea" : "");
                        } else {
                            o << ut << " vr = dfd::rt::op_add<" << ut << ">(va, vb, cf, pf, af, zf, sf, of); "
                              << op_write_stmt(ops[0], "vr", w, is_mem0 ? "ea" : "");
                        }
                    } else if (m == ZYDIS_MNEMONIC_ADC) {
                        o << ut << " vr = dfd::rt::op_adc<" << ut << ">(va, vb, cf, pf, af, zf, sf, of); "
                          << op_write_stmt(ops[0], "vr", w, is_mem0 ? "ea" : "");
                    } else if (m == ZYDIS_MNEMONIC_SUB) {
                        if ((live_flags & kF_OSZAPC) == 0) {
                            o << ut << " vr = static_cast<" << ut << ">(va - vb); " << op_write_stmt(ops[0], "vr", w, is_mem0 ? "ea" : "");
                        } else {
                            o << ut << " vr = dfd::rt::op_sub<" << ut << ">(va, vb, cf, pf, af, zf, sf, of); "
                              << op_write_stmt(ops[0], "vr", w, is_mem0 ? "ea" : "");
                        }
                    } else if (m == ZYDIS_MNEMONIC_SBB) {
                        o << ut << " vr = dfd::rt::op_sbb<" << ut << ">(va, vb, cf, pf, af, zf, sf, of); "
                          << op_write_stmt(ops[0], "vr", w, is_mem0 ? "ea" : "");
                    } else if (m == ZYDIS_MNEMONIC_CMP) {
                        if ((live_flags & kF_OSZAPC) != 0) {
                            o << "(void)dfd::rt::op_sub<" << ut << ">(va, vb, cf, pf, af, zf, sf, of);";
                        }
                    } else if (m == ZYDIS_MNEMONIC_AND || m == ZYDIS_MNEMONIC_OR || m == ZYDIS_MNEMONIC_XOR) {
                        const char* op_sym = (m == ZYDIS_MNEMONIC_AND) ? "&" : (m == ZYDIS_MNEMONIC_OR ? "|" : "^");
                        o << ut << " vr = static_cast<" << ut << ">(va " << op_sym << " vb); ";
                        if ((live_flags & (kF_CF | kF_OF | kF_AF | kF_PF)) != 0) {
                            o << "(void)dfd::rt::op_logic<" << ut << ">(vr, cf, pf, af, zf, sf, of); ";
                        } else {
                            if (live_flags & kF_ZF) o << "zf = (vr == 0) ? 1 : 0; ";
                            if (live_flags & kF_SF) o << "sf = static_cast<uint8_t>((vr >> " << (w - 1) << ") & 1u); ";
                        }
                        o << op_write_stmt(ops[0], "vr", w, is_mem0 ? "ea" : "");
                    } else if (m == ZYDIS_MNEMONIC_TEST) {
                        o << ut << " vr = static_cast<" << ut << ">(va & vb); ";
                        if ((live_flags & (kF_CF | kF_OF | kF_AF | kF_PF)) != 0) {
                            o << "(void)dfd::rt::op_logic<" << ut << ">(vr, cf, pf, af, zf, sf, of);";
                        } else {
                            if (live_flags & kF_ZF) o << "zf = (vr == 0) ? 1 : 0; ";
                            if (live_flags & kF_SF) o << "sf = static_cast<uint8_t>((vr >> " << (w - 1) << ") & 1u); ";
                            o << "(void)vr;";
                        }
                    }
                    o << " }\n";
                    handled = true;
                }
            }
        }
        // --- ALU UNARIA (INC, DEC, NEG, NOT) ---
        else if ((m == ZYDIS_MNEMONIC_INC || m == ZYDIS_MNEMONIC_DEC ||
                  m == ZYDIS_MNEMONIC_NEG || m == ZYDIS_MNEMONIC_NOT) && insn.operand_count_visible >= 1) {
            const uint16_t w = ops[0].size;
            if (w == 8 || w == 16 || w == 32) {
                const char* ut = uint_type_for_bits(w);
                const bool is_mem0 = (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY);
                std::string ea0 = is_mem0 ? mem_ea_expr(ops[0]) : "";
                std::string a = op_read_expr(ops[0], w, is_mem0 ? "ea" : "");
                if (!a.empty()) {
                    o << "    { ";
                    if (is_mem0) o << "uint32_t ea = " << ea0 << "; ";
                    o << ut << " va = " << a << "; ";
                    if (m == ZYDIS_MNEMONIC_INC) {
                        if ((live_flags & (kF_PF | kF_AF | kF_ZF | kF_SF | kF_OF)) == 0) {
                            o << ut << " vr = static_cast<" << ut << ">(va + 1); ";
                        } else {
                            o << ut << " vr = dfd::rt::op_inc<" << ut << ">(va, pf, af, zf, sf, of); ";
                        }
                    } else if (m == ZYDIS_MNEMONIC_DEC) {
                        if ((live_flags & (kF_PF | kF_AF | kF_ZF | kF_SF | kF_OF)) == 0) {
                            o << ut << " vr = static_cast<" << ut << ">(va - 1); ";
                        } else {
                            o << ut << " vr = dfd::rt::op_dec<" << ut << ">(va, pf, af, zf, sf, of); ";
                        }
                    } else if (m == ZYDIS_MNEMONIC_NEG) {
                        o << ut << " vr = dfd::rt::op_neg<" << ut << ">(va, cf, pf, af, zf, sf, of); ";
                    } else {
                        o << ut << " vr = static_cast<" << ut << ">(~va); ";
                    }
                    o << op_write_stmt(ops[0], "vr", w, is_mem0 ? "ea" : "") << " }\n";
                    handled = true;
                }
            }
        }
        // --- SHIFTS & ROTATES ---
        else if ((m == ZYDIS_MNEMONIC_SHL || m == ZYDIS_MNEMONIC_SHR || m == ZYDIS_MNEMONIC_SAR ||
                  m == ZYDIS_MNEMONIC_ROL || m == ZYDIS_MNEMONIC_ROR ||
                  m == ZYDIS_MNEMONIC_RCL || m == ZYDIS_MNEMONIC_RCR) && insn.operand_count_visible >= 2) {
            const uint16_t w = ops[0].size;
            if (w == 8 || w == 16 || w == 32) {
                const char* ut = uint_type_for_bits(w);
                const bool is_mem0 = (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY);
                std::string ea0 = is_mem0 ? mem_ea_expr(ops[0]) : "";
                std::string a = op_read_expr(ops[0], w, is_mem0 ? "ea" : "");
                std::string cnt = op_read_expr(ops[1], 8);
                if (!a.empty() && !cnt.empty()) {
                    o << "    { ";
                    if (is_mem0) o << "uint32_t ea = " << ea0 << "; ";
                    o << ut << " va = " << a << "; uint8_t vc = static_cast<uint8_t>(" << cnt << "); ";
                    if (m == ZYDIS_MNEMONIC_SHL)      o << ut << " vr = dfd::rt::op_shl<" << ut << ">(va, vc, cf, pf, af, zf, sf, of); ";
                    else if (m == ZYDIS_MNEMONIC_SHR) o << ut << " vr = dfd::rt::op_shr<" << ut << ">(va, vc, cf, pf, af, zf, sf, of); ";
                    else if (m == ZYDIS_MNEMONIC_SAR) o << ut << " vr = dfd::rt::op_sar<" << ut << ">(va, vc, cf, pf, af, zf, sf, of); ";
                    else if (m == ZYDIS_MNEMONIC_ROL) o << ut << " vr = dfd::rt::op_rol<" << ut << ">(va, vc, cf, of); ";
                    else if (m == ZYDIS_MNEMONIC_ROR) o << ut << " vr = dfd::rt::op_ror<" << ut << ">(va, vc, cf, of); ";
                    else if (m == ZYDIS_MNEMONIC_RCL) o << ut << " vr = dfd::rt::op_rcl<" << ut << ">(va, vc, cf, of); ";
                    else                              o << ut << " vr = dfd::rt::op_rcr<" << ut << ">(va, vc, cf, of); ";
                    o << op_write_stmt(ops[0], "vr", w, is_mem0 ? "ea" : "") << " }\n";
                    handled = true;
                }
            }
        } else if ((m == ZYDIS_MNEMONIC_SHLD || m == ZYDIS_MNEMONIC_SHRD) && insn.operand_count_visible >= 3) {
            const uint16_t w = ops[0].size;
            if (w == 16 || w == 32) {
                const char* ut = uint_type_for_bits(w);
                const bool is_mem0 = (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY);
                std::string ea0 = is_mem0 ? mem_ea_expr(ops[0]) : "";
                std::string a = op_read_expr(ops[0], w, is_mem0 ? "ea" : "");
                std::string b = op_read_expr(ops[1], w);
                std::string cnt = op_read_expr(ops[2], 8);
                if (!a.empty() && !b.empty() && !cnt.empty()) {
                    const char* fn_name = (m == ZYDIS_MNEMONIC_SHLD) ? "op_shld" : "op_shrd";
                    o << "    { ";
                    if (is_mem0) o << "uint32_t ea = " << ea0 << "; ";
                    o << ut << " vr = dfd::rt::" << fn_name << "<" << ut << ">(" << a << ", " << b
                      << ", static_cast<uint8_t>(" << cnt << "), cf, pf, af, zf, sf, of); "
                      << op_write_stmt(ops[0], "vr", w, is_mem0 ? "ea" : "") << " }\n";
                    handled = true;
                }
            }
        }
        // --- MUL / IMUL ---
        else if (m == ZYDIS_MNEMONIC_MUL && insn.operand_count_visible >= 1) {
            const uint16_t w = ops[0].size;
            std::string rhs = op_read_expr(ops[0], w);
            if (!rhs.empty()) {
                if (w == 8) {
                    o << "    { uint16_t prod = static_cast<uint16_t>(dfd::rt::lo8(eax)) * static_cast<uint16_t>(" << rhs << "); "
                      << "dfd::rt::set_lo16(eax, prod); cf = of = ((prod >> 8) != 0) ? 1 : 0; }\n";
                    handled = true;
                } else if (w == 16) {
                    o << "    { uint32_t prod = static_cast<uint32_t>(dfd::rt::lo16(eax)) * static_cast<uint32_t>(" << rhs << "); "
                      << "dfd::rt::set_lo16(eax, static_cast<uint16_t>(prod)); dfd::rt::set_lo16(edx, static_cast<uint16_t>(prod >> 16)); "
                      << "cf = of = ((prod >> 16) != 0) ? 1 : 0; }\n";
                    handled = true;
                } else if (w == 32) {
                    o << "    { uint64_t prod = static_cast<uint64_t>(eax) * static_cast<uint64_t>(" << rhs << "); "
                      << "eax = static_cast<uint32_t>(prod); edx = static_cast<uint32_t>(prod >> 32); "
                      << "cf = of = (edx != 0) ? 1 : 0; }\n";
                    handled = true;
                }
            }
        } else if (m == ZYDIS_MNEMONIC_IMUL) {
            if (insn.operand_count_visible == 1) {
                const uint16_t w = ops[0].size;
                std::string rhs = op_read_expr(ops[0], w);
                if (!rhs.empty()) {
                    if (w == 8) {
                        o << "    { int16_t prod = static_cast<int16_t>(static_cast<int8_t>(dfd::rt::lo8(eax))) * static_cast<int16_t>(static_cast<int8_t>(" << rhs << ")); "
                          << "dfd::rt::set_lo16(eax, static_cast<uint16_t>(prod)); cf = of = (prod != static_cast<int16_t>(static_cast<int8_t>(prod))) ? 1 : 0; }\n";
                        handled = true;
                    } else if (w == 16) {
                        o << "    { int32_t prod = static_cast<int32_t>(static_cast<int16_t>(dfd::rt::lo16(eax))) * static_cast<int32_t>(static_cast<int16_t>(" << rhs << ")); "
                          << "dfd::rt::set_lo16(eax, static_cast<uint16_t>(prod)); dfd::rt::set_lo16(edx, static_cast<uint16_t>(static_cast<uint32_t>(prod) >> 16)); "
                          << "cf = of = (prod != static_cast<int32_t>(static_cast<int16_t>(prod))) ? 1 : 0; }\n";
                        handled = true;
                    } else if (w == 32) {
                        o << "    { int64_t prod = static_cast<int64_t>(static_cast<int32_t>(eax)) * static_cast<int64_t>(static_cast<int32_t>(" << rhs << ")); "
                          << "eax = static_cast<uint32_t>(prod); edx = static_cast<uint32_t>(static_cast<uint64_t>(prod) >> 32); "
                          << "cf = of = (prod != static_cast<int64_t>(static_cast<int32_t>(eax))) ? 1 : 0; }\n";
                        handled = true;
                    }
                }
            } else if (insn.operand_count_visible == 2 || insn.operand_count_visible == 3) {
                const uint16_t w = ops[0].size;
                if (w == 16 || w == 32) {
                    const char* ut = uint_type_for_bits(w);
                    std::string a = op_read_expr(insn.operand_count_visible == 2 ? ops[0] : ops[1], w);
                    const auto& op_b = (insn.operand_count_visible == 2) ? ops[1] : ops[2];
                    std::string b = op_read_expr(op_b, w);
                    if (op_b.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op_b.size < w) {
                        const uint32_t sext = static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(op_b.imm.value.u & 0xFFu)));
                        b = "static_cast<" + std::string(ut) + ">(" + hex32(sext) + ")";
                    }
                    std::string wr = op_write_stmt(ops[0], "vr", w);
                    if (!a.empty() && !b.empty() && !wr.empty()) {
                        o << "    { " << ut << " vr = dfd::rt::op_imul_trunc<" << ut << ">(" << a << ", " << b << ", cf, of); " << wr << " }\n";
                        handled = true;
                    }
                }
            }
        }
        // --- DIV / IDIV ---
        else if ((m == ZYDIS_MNEMONIC_DIV || m == ZYDIS_MNEMONIC_IDIV) && insn.operand_count_visible >= 1) {
            const uint16_t w = ops[0].size;
            std::string d = op_read_expr(ops[0], w);
            if (!d.empty()) {
                if (m == ZYDIS_MNEMONIC_DIV) {
                    if (w == 8) {
                        o << "    { uint16_t num = dfd::rt::lo16(eax); uint8_t den = " << d << "; "
                          << "dfd::rt::set_lo8(eax, static_cast<uint8_t>(num / den)); dfd::rt::set_hi8(eax, static_cast<uint8_t>(num % den)); }\n";
                        handled = true;
                    } else if (w == 16) {
                        o << "    { uint32_t num = (static_cast<uint32_t>(dfd::rt::lo16(edx)) << 16) | dfd::rt::lo16(eax); uint16_t den = " << d << "; "
                          << "dfd::rt::set_lo16(eax, static_cast<uint16_t>(num / den)); dfd::rt::set_lo16(edx, static_cast<uint16_t>(num % den)); }\n";
                        handled = true;
                    } else if (w == 32) {
                        o << "    { uint64_t num = (static_cast<uint64_t>(edx) << 32) | eax; uint32_t den = " << d << "; "
                          << "eax = static_cast<uint32_t>(num / den); edx = static_cast<uint32_t>(num % den); }\n";
                        handled = true;
                    }
                } else {
                    if (w == 8) {
                        o << "    { int16_t num = static_cast<int16_t>(dfd::rt::lo16(eax)); int8_t den = static_cast<int8_t>(" << d << "); "
                          << "dfd::rt::set_lo8(eax, static_cast<uint8_t>(num / den)); dfd::rt::set_hi8(eax, static_cast<uint8_t>(num % den)); }\n";
                        handled = true;
                    } else if (w == 16) {
                        o << "    { int32_t num = static_cast<int32_t>((static_cast<uint32_t>(dfd::rt::lo16(edx)) << 16) | dfd::rt::lo16(eax)); int16_t den = static_cast<int16_t>(" << d << "); "
                          << "dfd::rt::set_lo16(eax, static_cast<uint16_t>(num / den)); dfd::rt::set_lo16(edx, static_cast<uint16_t>(num % den)); }\n";
                        handled = true;
                    } else if (w == 32) {
                        o << "    { int64_t num = static_cast<int64_t>((static_cast<uint64_t>(edx) << 32) | eax); int32_t den = static_cast<int32_t>(" << d << "); "
                          << "eax = static_cast<uint32_t>(num / den); edx = static_cast<uint32_t>(num % den); }\n";
                        handled = true;
                    }
                }
            }
        }
        // --- BITOPS (BT, BTS, BTR, BTC, BSF, BSR) ---
        else if ((m == ZYDIS_MNEMONIC_BT || m == ZYDIS_MNEMONIC_BTS || m == ZYDIS_MNEMONIC_BTR || m == ZYDIS_MNEMONIC_BTC) &&
                 insn.operand_count_visible >= 2) {
            const uint16_t w = ops[0].size;
            if (w == 16 || w == 32) {
                const char* ut = uint_type_for_bits(w);
                std::string bit_expr = op_read_expr(ops[1], ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE ? 8 : w);
                if (!bit_expr.empty()) {
                    if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                        std::string r = op_read_expr(ops[0], w);
                        o << "    { " << ut << " val = " << r << "; unsigned bi = static_cast<unsigned>(" << bit_expr << ") & " << (w - 1) << "u; "
                          << "cf = static_cast<uint8_t>((val >> bi) & 1u); ";
                        if (m == ZYDIS_MNEMONIC_BTS)      o << "val |= static_cast<" << ut << ">(1u << bi); " << op_write_stmt(ops[0], "val", w);
                        else if (m == ZYDIS_MNEMONIC_BTR) o << "val &= static_cast<" << ut << ">(~(1u << bi)); " << op_write_stmt(ops[0], "val", w);
                        else if (m == ZYDIS_MNEMONIC_BTC) o << "val ^= static_cast<" << ut << ">(1u << bi); " << op_write_stmt(ops[0], "val", w);
                        o << " }\n";
                        handled = true;
                    } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                        std::string ea = mem_ea_expr(ops[0]);
                        const bool is_reg_idx = (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER);
                        o << "    { int32_t sbi = " << (is_reg_idx ? ("static_cast<int32_t>(static_cast<" + std::string(sint_type_for_bits(w)) + ">(" + bit_expr + "))") : ("static_cast<int32_t>(" + bit_expr + ")")) << "; "
                          << "int32_t byte_off = (sbi >= 0) ? (sbi >> 3) : -(((-sbi) + 7) >> 3); "
                          << "unsigned bi = static_cast<unsigned>(sbi - (byte_off << 3)); "
                          << "uint32_t ea = static_cast<uint32_t>(" << ea << " + static_cast<uint32_t>(byte_off)); "
                          << "uint8_t b = dfd::rt::mem_r8(base, ea); cf = (b >> bi) & 1u; ";
                        if (m == ZYDIS_MNEMONIC_BTS)      o << "dfd::rt::mem_w8(base, ea, static_cast<uint8_t>(b | (1u << bi)));";
                        else if (m == ZYDIS_MNEMONIC_BTR) o << "dfd::rt::mem_w8(base, ea, static_cast<uint8_t>(b & ~(1u << bi)));";
                        else if (m == ZYDIS_MNEMONIC_BTC) o << "dfd::rt::mem_w8(base, ea, static_cast<uint8_t>(b ^ (1u << bi)));";
                        o << " }\n";
                        handled = true;
                    }
                }
            }
        } else if ((m == ZYDIS_MNEMONIC_BSF || m == ZYDIS_MNEMONIC_BSR) && insn.operand_count_visible >= 2) {
            const uint16_t w = ops[0].size;
            std::string prev = op_read_expr(ops[0], w);
            std::string src  = op_read_expr(ops[1], w);
            if (!prev.empty() && !src.empty() && (w == 16 || w == 32)) {
                const std::string fn_name = std::string(m == ZYDIS_MNEMONIC_BSF ? "op_bsf" : "op_bsr") + std::to_string(w);
                o << "    " << op_write_stmt(ops[0], "dfd::rt::" + fn_name + "(" + src + ", " + prev + ", zf)", w) << "\n";
                handled = true;
            }
        }
        // --- ATOMICAS (XADD, CMPXCHG, CMPXCHG8B) ---
        else if (m == ZYDIS_MNEMONIC_XADD && insn.operand_count_visible >= 2) {
            const uint16_t w = ops[0].size;
            if (w == 8 || w == 16 || w == 32) {
                const char* ut = uint_type_for_bits(w);
                const bool is_mem0 = (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY);
                std::string ea0 = is_mem0 ? mem_ea_expr(ops[0]) : "";
                std::string a = op_read_expr(ops[0], w, is_mem0 ? "ea" : "");
                std::string b = op_read_expr(ops[1], w);
                if (!a.empty() && !b.empty()) {
                    o << "    { ";
                    if (is_mem0) o << "uint32_t ea = " << ea0 << "; ";
                    o << ut << " va = " << a << "; " << ut << " vb = " << b << "; "
                      << ut << " vr = dfd::rt::op_add<" << ut << ">(va, vb, cf, pf, af, zf, sf, of); "
                      << op_write_stmt(ops[0], "vr", w, is_mem0 ? "ea" : "") << " "
                      << op_write_stmt(ops[1], "va", w) << " }\n";
                    handled = true;
                }
            }
        } else if (m == ZYDIS_MNEMONIC_CMPXCHG && insn.operand_count_visible >= 2) {
            const uint16_t w = ops[0].size;
            if (w == 8 || w == 16 || w == 32) {
                const char* ut = uint_type_for_bits(w);
                const bool is_mem0 = (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY);
                std::string ea0 = is_mem0 ? mem_ea_expr(ops[0]) : "";
                std::string a = op_read_expr(ops[0], w, is_mem0 ? "ea" : "");
                std::string b = op_read_expr(ops[1], w);
                std::string acc = (w == 8) ? "dfd::rt::lo8(eax)" : (w == 16 ? "dfd::rt::lo16(eax)" : "eax");
                std::string set_acc = (w == 8) ? "dfd::rt::set_lo8(eax, va);" : (w == 16 ? "dfd::rt::set_lo16(eax, va);" : "eax = va;");
                if (!a.empty() && !b.empty()) {
                    o << "    { ";
                    if (is_mem0) o << "uint32_t ea = " << ea0 << "; ";
                    o << ut << " va = " << a << "; " << ut << " vb = " << b << "; " << ut << " acc = " << acc << "; "
                      << "(void)dfd::rt::op_sub<" << ut << ">(acc, va, cf, pf, af, zf, sf, of); "
                      << "if (acc == va) { " << op_write_stmt(ops[0], "vb", w, is_mem0 ? "ea" : "") << " } else { " << set_acc << " } }\n";
                    handled = true;
                }
            }
        } else if (m == ZYDIS_MNEMONIC_CMPXCHG8B && insn.operand_count_visible >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            std::string ea = mem_ea_expr(ops[0]);
            o << "    { uint32_t ea = " << ea << "; uint64_t cur = dfd::rt::mem_r64(base, ea); "
              << "uint64_t exp = (static_cast<uint64_t>(edx) << 32) | eax; "
              << "if (cur == exp) { zf = 1; dfd::rt::mem_w64(base, ea, (static_cast<uint64_t>(ecx) << 32) | ebx); } "
              << "else { zf = 0; eax = static_cast<uint32_t>(cur); edx = static_cast<uint32_t>(cur >> 32); } }\n";
            handled = true;
        }
        // --- OPERACOES DE STRING (MOVS, STOS, LODS, SCAS, CMPS com/sem REP) ---
        else if (insn.meta.category == ZYDIS_CATEGORY_STRINGOP) {
            const bool has_rep   = (insn.attributes & ZYDIS_ATTRIB_HAS_REP) != 0;
            const bool has_repe  = (insn.attributes & ZYDIS_ATTRIB_HAS_REPE) != 0;
            const bool has_repne = (insn.attributes & ZYDIS_ATTRIB_HAS_REPNE) != 0;
            uint16_t step = 0;
            if (m == ZYDIS_MNEMONIC_MOVSB || m == ZYDIS_MNEMONIC_STOSB || m == ZYDIS_MNEMONIC_LODSB ||
                m == ZYDIS_MNEMONIC_SCASB || m == ZYDIS_MNEMONIC_CMPSB) step = 1;
            else if (m == ZYDIS_MNEMONIC_MOVSW || m == ZYDIS_MNEMONIC_STOSW || m == ZYDIS_MNEMONIC_LODSW ||
                     m == ZYDIS_MNEMONIC_SCASW || m == ZYDIS_MNEMONIC_CMPSW) step = 2;
            else if (m == ZYDIS_MNEMONIC_MOVSD || m == ZYDIS_MNEMONIC_STOSD || m == ZYDIS_MNEMONIC_LODSD ||
                     m == ZYDIS_MNEMONIC_SCASD || m == ZYDIS_MNEMONIC_CMPSD) step = 4;

            if (step != 0) {
                const uint16_t bits = step * 8;
                const char* ut = uint_type_for_bits(bits);
                const std::string delta = "static_cast<uint32_t>(df ? -" + std::to_string(step) + " : " + std::to_string(step) + ")";
                o << "    { uint32_t step = " << delta << "; ";
                if (has_rep || has_repe || has_repne) o << "while (ecx != 0) { ";

                if (m == ZYDIS_MNEMONIC_MOVSB || m == ZYDIS_MNEMONIC_MOVSW || m == ZYDIS_MNEMONIC_MOVSD) {
                    o << mem_write_call(bits, "edi", mem_read_call(bits, "esi")) << " esi += step; edi += step; ";
                } else if (m == ZYDIS_MNEMONIC_STOSB || m == ZYDIS_MNEMONIC_STOSW || m == ZYDIS_MNEMONIC_STOSD) {
                    std::string aval = (step == 1) ? "dfd::rt::lo8(eax)" : (step == 2 ? "dfd::rt::lo16(eax)" : "eax");
                    o << mem_write_call(bits, "edi", aval) << " edi += step; ";
                } else if (m == ZYDIS_MNEMONIC_LODSB || m == ZYDIS_MNEMONIC_LODSW || m == ZYDIS_MNEMONIC_LODSD) {
                    std::string r = mem_read_call(bits, "esi");
                    if (step == 1)      o << "dfd::rt::set_lo8(eax, " << r << "); ";
                    else if (step == 2) o << "dfd::rt::set_lo16(eax, " << r << "); ";
                    else                o << "eax = " << r << "; ";
                    o << "esi += step; ";
                } else if (m == ZYDIS_MNEMONIC_SCASB || m == ZYDIS_MNEMONIC_SCASW || m == ZYDIS_MNEMONIC_SCASD) {
                    std::string aval = (step == 1) ? "dfd::rt::lo8(eax)" : (step == 2 ? "dfd::rt::lo16(eax)" : "eax");
                    o << "(void)dfd::rt::op_sub<" << ut << ">(" << aval << ", " << mem_read_call(bits, "edi") << ", cf, pf, af, zf, sf, of); edi += step; ";
                } else if (m == ZYDIS_MNEMONIC_CMPSB || m == ZYDIS_MNEMONIC_CMPSW || m == ZYDIS_MNEMONIC_CMPSD) {
                    o << "(void)dfd::rt::op_sub<" << ut << ">(" << mem_read_call(bits, "esi") << ", " << mem_read_call(bits, "edi") << ", cf, pf, af, zf, sf, of); esi += step; edi += step; ";
                }

                if (has_rep || has_repe || has_repne) {
                    o << "--ecx; ";
                    if (has_repe)  o << "if (!zf) break; ";
                    if (has_repne) o << "if (zf) break; ";
                    o << "} ";
                }
                o << "}\n";
                handled = true;
            }
        }
        // --- CPUID / RDTSC ---
        else if (m == ZYDIS_MNEMONIC_CPUID) {
            o << "    if (eax == 0u) { eax = 1u; ebx = 0x756E6547u; edx = 0x49656E69u; ecx = 0x6C65746Eu; } "
              << "else if (eax == 1u) { eax = 0x00000F27u; ebx = 0x00010800u; ecx = 0x00000000u; edx = 0x0780FBFFu; } "
              << "else { eax = ebx = ecx = edx = 0u; }\n";
            handled = true;
        } else if (m == ZYDIS_MNEMONIC_RDTSC) {
            // Usa contador de hardware CNTVCT_EL0 escalado (>= 2 GHz, tecnica Box64/FEX) no ARM64
            o << "    { const uint64_t dfd_tsc = dfd::rt::read_scaled_rdtsc(); eax = static_cast<uint32_t>(dfd_tsc); edx = static_cast<uint32_t>(dfd_tsc >> 32); }\n";
            handled = true;
        }
        // --- CONTROLE DE FLUXO: CALL ---
        else if (m == ZYDIS_MNEMONIC_CALL && insn.operand_count_visible >= 1) {
            const auto& op0 = ops[0];
            const char* const flush_call = flush_text(flags_of(flags_at_entry_, direct_target(ds)));
            const char* const reload_call = reload_text(static_cast<uint8_t>(live_out_flags[pc] & kF_OSZAPC));
            if (op0.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                ZyanU64 t64 = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &op0, pc, &t64))) {
                    const uint32_t target = static_cast<uint32_t>(t64);
                    if (target == next_pc) {
                        // Padrao PIC `call $+5`: apenas empilha next_pc
                        o << "    DFD_PUSH32(" << hex32(next_pc) << ");\n";
                    } else if (target == config_.codegen.setjmp_address && func_by_va_.contains(target)) {
                        o << "    DFD_PUSH32(" << hex32(next_pc) << "); ctx.eip_atual = " << hex32(pc)
                          << "; " << flush_call << " DFD_GUEST_SETJMP(ctx, base, " << func_symbol(target) << "); " << reload_call << "\n";
                    } else if (func_by_va_.contains(target)) {
                        o << "    DFD_PUSH32(" << hex32(next_pc) << "); ctx.eip_atual = " << hex32(pc)
                          << "; " << flush_call << " " << func_symbol(target) << "(ctx, base); " << reload_call << "\n";
                    } else {
                        o << "    DFD_PUSH32(" << hex32(next_pc) << "); ctx.eip_atual = " << hex32(pc)
                          << "; " << flush_call << " x86_icall_fast(ctx, base, " << hex32(target) << "); " << reload_call << "\n";
                    }
                    handled = true;
                }
            } else if (op0.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                       op0.mem.base == ZYDIS_REGISTER_NONE &&
                       op0.mem.index == ZYDIS_REGISTER_NONE &&
                       op0.mem.disp.size > 0 &&
                       iat_va_to_import_id_.contains(static_cast<uint32_t>(op0.mem.disp.value))) {
                const uint32_t imp_id = iat_va_to_import_id_.at(static_cast<uint32_t>(op0.mem.disp.value));
                o << "    DFD_PUSH32(" << hex32(next_pc) << "); ctx.eip_atual = " << hex32(pc)
                  << "; " << flush_call << " x86_kernel(ctx, base, " << imp_id << "u); " << reload_call << "\n";
                handled = true;
            } else {
                std::string tgt = op_read_expr(op0, 32);
                if (!tgt.empty()) {
                    o << "    { uint32_t target = " << tgt << "; DFD_PUSH32(" << hex32(next_pc)
                      << "); ctx.eip_atual = " << hex32(pc)
                      << "; " << flush_call << " x86_icall_fast(ctx, base, target); " << reload_call << " }\n";
                    handled = true;
                }
            }
        }
        // --- CONTROLE DE FLUXO: RET ---
        else if (m == ZYDIS_MNEMONIC_RET) {
            uint32_t imm = 0;
            if (insn.operand_count_visible >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                imm = static_cast<uint32_t>(ops[0].imm.value.u);
            }
            o << "    { uint32_t ret_va = 0; DFD_POP32(ret_va); ";
            if (imm != 0) o << "esp += " << hex32(imm) << "; ";
            o << "ctx.eip_atual = ret_va; " << flush_text(flags_returned) << " return; }\n";
            handled = true;
        }
        // --- CONTROLE DE FLUXO: Jcc / JECXZ / LOOP ---
        else if (insn.meta.category == ZYDIS_CATEGORY_COND_BR && insn.operand_count_visible >= 1 &&
                 ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            ZyanU64 t64 = 0;
            if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pc, &t64))) {
                const uint32_t target = static_cast<uint32_t>(t64);
                std::string cond = cond_expr_for_suffix(m);
                std::string pre_stmt;
                if (m == ZYDIS_MNEMONIC_JECXZ) {
                    cond = "(ecx == 0u)";
                } else if (m == ZYDIS_MNEMONIC_JCXZ) {
                    cond = "(dfd::rt::lo16(ecx) == 0u)";
                } else if (m == ZYDIS_MNEMONIC_LOOP) {
                    pre_stmt = "--ecx; ";
                    cond = "(ecx != 0u)";
                } else if (m == ZYDIS_MNEMONIC_LOOPE) {
                    pre_stmt = "--ecx; ";
                    cond = "(ecx != 0u && zf != 0)";
                } else if (m == ZYDIS_MNEMONIC_LOOPNE) {
                    pre_stmt = "--ecx; ";
                    cond = "(ecx != 0u && zf == 0)";
                }

                if (!cond.empty()) {
                    o << "    " << pre_stmt << "if " << cond << " { ";
                    if (sites.contains(target)) {
                        o << "goto " << label_name(target) << ";";
                    } else if (func_by_va_.contains(target)) {
                        o << "ctx.eip_atual = " << hex32(pc) << "; DFD_FLUSH_CTX(); "
                          << func_symbol(target) << "(ctx, base); return;";
                    } else {
                        o << "ctx.eip_atual = " << hex32(pc) << "; DFD_FLUSH_CTX(); x86_icall_fast(ctx, base, "
                          << hex32(target) << "); return;";
                    }
                    o << " }\n";
                    handled = true;
                }
            }
        }
        // --- CONTROLE DE FLUXO: JMP ---
        else if (m == ZYDIS_MNEMONIC_JMP && insn.operand_count_visible >= 1) {
            const auto& op0 = ops[0];
            if (op0.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                ZyanU64 t64 = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &op0, pc, &t64))) {
                    const uint32_t target = static_cast<uint32_t>(t64);
                    if (sites.contains(target)) {
                        o << "    goto " << label_name(target) << ";\n";
                    } else if (func_by_va_.contains(target)) {
                        o << "    ctx.eip_atual = " << hex32(pc) << "; DFD_FLUSH_CTX(); "
                          << func_symbol(target) << "(ctx, base); return;\n";
                    } else {
                        o << "    ctx.eip_atual = " << hex32(pc) << "; DFD_FLUSH_CTX(); x86_icall_fast(ctx, base, "
                          << hex32(target) << "); return;\n";
                    }
                    handled = true;
                }
            } else if (op0.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                       op0.mem.base == ZYDIS_REGISTER_NONE &&
                       op0.mem.index == ZYDIS_REGISTER_NONE &&
                       op0.mem.disp.size > 0 &&
                       iat_va_to_import_id_.contains(static_cast<uint32_t>(op0.mem.disp.value))) {
                const uint32_t imp_id = iat_va_to_import_id_.at(static_cast<uint32_t>(op0.mem.disp.value));
                o << "    ctx.eip_atual = " << hex32(pc) << "; DFD_FLUSH_CTX(); x86_kernel(ctx, base, "
                  << imp_id << "u); return;\n";
                handled = true;
            } else if (auto jtit = jt_by_branch_va_.find(pc); jtit != jt_by_branch_va_.end()) {
                std::string tgt = op_read_expr(op0, 32);
                if (!tgt.empty()) {
                    o << "    switch (" << tgt << ") {\n";
                    std::unordered_set<uint32_t> emitted_cases;
                    for (uint32_t t : jtit->second->targets) {
                        if (sites.contains(t) && emitted_cases.insert(t).second) {
                            o << "        case " << hex32(t) << ": goto " << label_name(t) << ";\n";
                        }
                    }
                    o << "        default: { uint32_t target = " << tgt << "; ctx.eip_atual = " << hex32(pc)
                      << "; DFD_FLUSH_CTX(); x86_icall_fast(ctx, base, target); return; }\n";
                    o << "    }\n";
                    handled = true;
                }
            } else {
                std::string tgt = op_read_expr(op0, 32);
                if (!tgt.empty()) {
                    o << "    { uint32_t target = " << tgt << "; ctx.eip_atual = " << hex32(pc)
                      << "; DFD_FLUSH_CTX(); x86_icall_fast(ctx, base, target); return; }\n";
                    handled = true;
                }
            }
        }

        if (!handled) {
            handled = try_emit_fp_simd(insn, ops, pc, o);
        }
        if (!handled) {
            emit_trap(ds);
        }

        // Fallthrough para outra funcao conhecida ou para bloco nao adjacente na ordem de VA
        auto next_it = std::next(it);
        const bool is_term = (m == ZYDIS_MNEMONIC_RET || m == ZYDIS_MNEMONIC_JMP ||
                              m == ZYDIS_MNEMONIC_UD2 || m == ZYDIS_MNEMONIC_HLT ||
                              m == ZYDIS_MNEMONIC_IRET || m == ZYDIS_MNEMONIC_IRETD);
        if (!is_term) {
            if (next_pc != fn.entry_va && func_by_va_.contains(next_pc) && !sites.contains(next_pc)) {
                o << "    ctx.eip_atual = " << hex32(pc) << "; DFD_FLUSH_CTX(); "
                  << func_symbol(next_pc) << "(ctx, base); return;\n";
            } else if (sites.contains(next_pc) && (next_it == sites.end() || next_it->first != next_pc)) {
                o << "    goto " << label_name(next_pc) << ";\n";
            }
        }
    }

    o << "    DFD_FLUSH_CTX();\n";
    o << "}\n";
    o << "DFD_WEAK_ALIAS(" << sym << ")\n\n";
    return o.str();
}

void CodeGenerator::analyze_flags_across_calls(CodegenStats& out_stats) {
    flags_at_entry_.clear();
    flags_at_return_.clear();
    std::unordered_map<uint32_t, std::vector<uint32_t>> callers;
    std::unordered_set<uint32_t> seen, pending;
    std::queue<uint32_t> work;
    for (const auto& fn : analysis_.functions) {
        work.push(fn.entry_va);
        pending.insert(fn.entry_va);
    }
    auto enqueue = [&](uint32_t va) {
        if (pending.insert(va).second) work.push(va);
    };
    std::unordered_map<uint32_t, uint32_t> indirect;
    // As mascaras so crescem, entao termina.
    while (!work.empty()) {
        const uint32_t va = work.front();
        work.pop();
        pending.erase(va);
        FlagSummary s;
        generate_single_function_cpp(*func_by_va_.at(va), false, true, nullptr, true, &s);
        if (seen.insert(va).second) {
            for (const auto& [t, after] : s.calls) callers[t].push_back(va);
            for (uint32_t t : s.tail_targets) callers[t].push_back(va);
        }
        indirect[va] = s.indirect_live;
        auto grow = [](std::unordered_map<uint32_t, uint8_t>& map, uint32_t key, uint8_t bits) {
            if (bits == 0) return false;
            uint8_t& cur = map[key];
            const uint8_t merged = cur | bits;
            const bool changed = merged != cur;
            cur = merged;
            return changed;
        };
        for (const auto& [t, after] : s.calls) {
            if (grow(flags_at_return_, t, after)) enqueue(t);
        }
        if (auto it = flags_at_return_.find(va); it != flags_at_return_.end()) {
            const uint8_t returned = it->second;
            for (uint32_t t : s.tail_targets) {
                if (grow(flags_at_return_, t, returned)) enqueue(t);
            }
        }
        if (grow(flags_at_entry_, va, s.live_at_entry)) {
            for (uint32_t c : callers[va]) enqueue(c);
        }
    }
    out_stats.functions_reading_flags_at_entry = static_cast<uint32_t>(flags_at_entry_.size());
    out_stats.functions_returning_flags = static_cast<uint32_t>(flags_at_return_.size());
    for (const auto& [va, n] : indirect) out_stats.indirect_calls_with_live_flags += n;
}

bool CodeGenerator::generate(const CodegenRunOptions& opts, CodegenStats& out_stats, std::string& erro_msg) {
    const auto t0 = std::chrono::steady_clock::now();
    out_stats = CodegenStats{};

    std::error_code ec;
    std::filesystem::create_directories(opts.output_dir, ec);
    if (ec) {
        erro_msg = "Nao foi possivel criar diretorio de saida: " + opts.output_dir.string();
        return false;
    }

    const uint32_t per_file = std::max<uint32_t>(1u, opts.functions_per_file);

    // 1. Cabecalho comum (declaracoes, macros de alias fraco, flush/reload e tabela de imports)
    const auto common_hdr = opts.output_dir / (opts.module_prefix + "_common.hpp");
    {
        std::ofstream h(common_hdr);
        if (!h) {
            erro_msg = "Nao foi possivel criar: " + common_hdr.string();
            return false;
        }
        h << "#pragma once\n\n"
          << "#include \"dfd/rt/context.hpp\"\n"
          << "#include \"dfd/rt/ops.hpp\"\n"
          << "#include \"dfd/rt/x87_ops.hpp\"\n"
          << "#include \"dfd/rt/sse_ops.hpp\"\n"
          << "#include \"dfd/rt/runtime.hpp\"\n"
          << "#include \"dfd/rt/android_platform.hpp\"\n"
          << "#include \"dfd/rt/arm64_pinned_abi.hpp\"\n"
          << "#include <algorithm>\n"
          << "#include <cmath>\n"
          << "#include <cstdlib>\n\n"
          << "// Alias fraco: sub_XXXXXXXX aponta para __imp__sub_XXXXXXXX, permitindo sobrescrever com hooks/patches.\n"
          << "#if defined(_MSC_VER)\n"
          << "#define DFD_WEAK_ALIAS(name) \\\n"
          << "    __pragma(comment(linker, \"/alternatename:\" #name \"=__imp__\" #name))\n"
          << "#else\n"
          << "#define DFD_WEAK_ALIAS(name) \\\n"
          << "    extern \"C\" __attribute__((weak, alias(\"__imp__\" #name))) \\\n"
          << "    void name(dfd::rt::X86Context& ctx, uint8_t* base);\n"
          << "#endif\n\n"
          << "#if defined(__aarch64__) && defined(DFD_PINNED_ABI)\n"
          << "#define DFD_LOAD_CTX() DFD_PIN_LOCALS()\n"
          << "#define DFD_FLUSH_GPR() DFD_PIN_FLUSH_GPRS()\n"
          << "#define DFD_RELOAD_GPR() DFD_PIN_RELOAD_GPRS()\n"
          << "#define DFD_FLUSH_CTX() do { \\\n"
          << "    DFD_PIN_FLUSH_GPRS(); \\\n"
          << "    ctx.cf = cf; ctx.pf = pf; ctx.af = af; ctx.zf = zf; \\\n"
          << "    ctx.sf = sf; ctx.of = of; ctx.df = df; \\\n"
          << "} while (0)\n\n"
          << "#define DFD_RELOAD_CTX() do { \\\n"
          << "    DFD_PIN_RELOAD_GPRS(); \\\n"
          << "    cf = ctx.cf; pf = ctx.pf; af = ctx.af; zf = ctx.zf; \\\n"
          << "    sf = ctx.sf; of = ctx.of; df = ctx.df; \\\n"
          << "} while (0)\n"
          << "#else\n"
          << "#define DFD_LOAD_CTX() \\\n"
          << "    uint32_t eax = ctx.eax, ecx = ctx.ecx, edx = ctx.edx, ebx = ctx.ebx; \\\n"
          << "    uint32_t esp = ctx.esp, ebp = ctx.ebp, esi = ctx.esi, edi = ctx.edi\n"
          << "#define DFD_FLUSH_GPR() do { \\\n"
          << "    ctx.eax = eax; ctx.ecx = ecx; ctx.edx = edx; ctx.ebx = ebx; \\\n"
          << "    ctx.esp = esp; ctx.ebp = ebp; ctx.esi = esi; ctx.edi = edi; \\\n"
          << "} while (0)\n"
          << "#define DFD_RELOAD_GPR() do { \\\n"
          << "    eax = ctx.eax; ecx = ctx.ecx; edx = ctx.edx; ebx = ctx.ebx; \\\n"
          << "    esp = ctx.esp; ebp = ctx.ebp; esi = ctx.esi; edi = ctx.edi; \\\n"
          << "} while (0)\n"
          << "#define DFD_FLUSH_CTX() do { \\\n"
          << "    ctx.eax = eax; ctx.ecx = ecx; ctx.edx = edx; ctx.ebx = ebx; \\\n"
          << "    ctx.esp = esp; ctx.ebp = ebp; ctx.esi = esi; ctx.edi = edi; \\\n"
          << "    ctx.cf = cf; ctx.pf = pf; ctx.af = af; ctx.zf = zf; \\\n"
          << "    ctx.sf = sf; ctx.of = of; ctx.df = df; \\\n"
          << "} while (0)\n\n"
          << "#define DFD_RELOAD_CTX() do { \\\n"
          << "    eax = ctx.eax; ecx = ctx.ecx; edx = ctx.edx; ebx = ctx.ebx; \\\n"
          << "    esp = ctx.esp; ebp = ctx.ebp; esi = ctx.esi; edi = ctx.edi; \\\n"
          << "    cf = ctx.cf; pf = ctx.pf; af = ctx.af; zf = ctx.zf; \\\n"
          << "    sf = ctx.sf; of = ctx.of; df = ctx.df; \\\n"
          << "} while (0)\n"
          << "#endif\n\n"
          << "#define DFD_PUSH32(val) do { esp -= 4u; dfd::rt::mem_w32(base, esp, static_cast<uint32_t>(val)); } while (0)\n"
          << "#define DFD_POP32(dst)  do { (dst) = dfd::rt::mem_r32(base, esp); esp += 4u; } while (0)\n\n"
          << "extern \"C\" {\n";
        for (const auto& fn : analysis_.functions) {
            const std::string sym = func_symbol(fn.entry_va);
            h << "void " << sym << "(dfd::rt::X86Context& ctx, uint8_t* base);\n";
        }
        h << "} // extern \"C\"\n\n"
          << "void dfd_register_generated_module(dfd::rt::Runtime& rt);\n";
    }

    if (opts.enable_flag_liveness && opts.abi_dead_flags) analyze_flags_across_calls(out_stats);

    // 2. Arquivos .cpp divididos (ex.: 2000 funcoes por arquivo)
    const size_t total_funcs = analysis_.functions.size();
    const size_t num_shards  = (total_funcs + per_file - 1) / per_file;

    for (size_t shard = 0; shard < num_shards; ++shard) {
        char fname[64]{};
        std::snprintf(fname, sizeof(fname), "%s_%04zu.cpp", opts.module_prefix.c_str(), shard);
        const auto cpp_path = opts.output_dir / fname;
        std::ofstream f(cpp_path);
        if (!f) {
            erro_msg = "Nao foi possivel criar arquivo gerado: " + cpp_path.string();
            return false;
        }
        f << "// Arquivo gerado automaticamente pelo DFDRecomp — bloco " << shard << "\n"
          << "#include \"" << opts.module_prefix << "_common.hpp\"\n";

        const size_t begin = shard * per_file;
        const size_t end   = std::min(total_funcs, begin + per_file);
        std::string body;
        for (size_t i = begin; i < end; ++i) {
            body += generate_single_function_cpp(analysis_.functions[i], opts.emit_comments, opts.enable_flag_liveness, &out_stats, opts.abi_dead_flags);
            ++out_stats.functions_emitted;
        }
        // So nos blocos que usam, para o cabecalho comum (e a recompilacao de tudo) nao mudar.
        if (body.find("DFD_GUEST_SETJMP(") != std::string::npos || body.find("dfd::rt::guest_longjmp(") != std::string::npos) {
            f << "#include \"dfd/rt/guest_setjmp.hpp\"\n";
        }
        f << "\n" << body;

        out_stats.generated_cpp_files.push_back(cpp_path);
        ++out_stats.files_written;
    }

    // 3. Tabela de registro (preenche tabela plana O(1) e imports no Runtime)
    const auto table_cpp = opts.output_dir / (opts.module_prefix + "_table.cpp");
    {
        std::ofstream t(table_cpp);
        if (!t) {
            erro_msg = "Nao foi possivel criar tabela de dispatch: " + table_cpp.string();
            return false;
        }

        uint32_t code_min = 0xFFFFFFFFu, code_max = 0;
        for (const auto& s : pe_.sections()) {
            if (s.is_executable()) {
                code_min = std::min(code_min, s.va_start(pe_.image_base()));
                code_max = std::max(code_max, s.va_end(pe_.image_base()));
            }
        }
        if (code_min >= code_max) {
            code_min = 0;
            code_max = 0;
        }

        t << "// Registro automatico da tabela plana O(1) e descritores de imports\n"
          << "#include \"" << opts.module_prefix << "_common.hpp\"\n\n";
        if (!pe_.imports().empty()) {
            t << "namespace {\n"
              << "const dfd::rt::ImportDescriptor kImports[] = {\n";
            for (uint32_t i = 0; i < pe_.imports().size(); ++i) {
                const auto& imp = pe_.imports()[i];
                t << "    {" << i << "u, \"" << escape_c_str(imp.dll_name) << "\", \""
                  << escape_c_str(imp.func_name) << "\", " << imp.ordinal << "u, "
                  << (imp.by_ordinal ? "true" : "false") << ", " << hex32(imp.iat_va) << "},\n";
            }
            t << "};\n"
              << "} // namespace\n\n";
        }
        t << "void dfd_register_generated_module(dfd::rt::Runtime& rt) {\n"
          << "    rt.init_dispatch_table(" << hex32(code_min) << ", " << hex32(code_max - code_min) << ");\n";
        for (const auto& fn : analysis_.functions) {
            t << "    rt.register_function(" << hex32(fn.entry_va) << ", &" << func_symbol(fn.entry_va) << ");\n";
        }
        if (!pe_.imports().empty()) {
            t << "    rt.register_imports(kImports, " << pe_.imports().size() << "u);\n";
        }
        t << "}\n";
        out_stats.generated_cpp_files.push_back(table_cpp);
        ++out_stats.files_written;
    }

    const auto t1 = std::chrono::steady_clock::now();
    out_stats.elapsed_seconds = std::chrono::duration<double>(t1 - t0).count();
    return true;
}

} // namespace dfd
