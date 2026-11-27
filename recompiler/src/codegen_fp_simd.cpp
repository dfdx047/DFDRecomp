#include "dfd/codegen_fp_simd.hpp"

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
#endif
#include <Zydis/Zydis.h>
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

#include <cstdio>
#include <string>

namespace dfd {

namespace {

std::string hex32(uint32_t v) {
    char buf[16]{};
    std::snprintf(buf, sizeof(buf), "0x%08Xu", v);
    return std::string(buf);
}

std::string gpr_read(ZydisRegister reg) {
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
        default: return "";
    }
}

std::string gpr_write(ZydisRegister reg, const std::string& v) {
    switch (reg) {
        case ZYDIS_REGISTER_EAX: return "eax = static_cast<uint32_t>(" + v + ");";
        case ZYDIS_REGISTER_ECX: return "ecx = static_cast<uint32_t>(" + v + ");";
        case ZYDIS_REGISTER_EDX: return "edx = static_cast<uint32_t>(" + v + ");";
        case ZYDIS_REGISTER_EBX: return "ebx = static_cast<uint32_t>(" + v + ");";
        case ZYDIS_REGISTER_ESP: return "esp = static_cast<uint32_t>(" + v + ");";
        case ZYDIS_REGISTER_EBP: return "ebp = static_cast<uint32_t>(" + v + ");";
        case ZYDIS_REGISTER_ESI: return "esi = static_cast<uint32_t>(" + v + ");";
        case ZYDIS_REGISTER_EDI: return "edi = static_cast<uint32_t>(" + v + ");";
        case ZYDIS_REGISTER_AX:  return "dfd::rt::set_lo16(eax, static_cast<uint16_t>(" + v + "));";
        case ZYDIS_REGISTER_CX:  return "dfd::rt::set_lo16(ecx, static_cast<uint16_t>(" + v + "));";
        case ZYDIS_REGISTER_DX:  return "dfd::rt::set_lo16(edx, static_cast<uint16_t>(" + v + "));";
        case ZYDIS_REGISTER_BX:  return "dfd::rt::set_lo16(ebx, static_cast<uint16_t>(" + v + "));";
        case ZYDIS_REGISTER_SP:  return "dfd::rt::set_lo16(esp, static_cast<uint16_t>(" + v + "));";
        case ZYDIS_REGISTER_BP:  return "dfd::rt::set_lo16(ebp, static_cast<uint16_t>(" + v + "));";
        case ZYDIS_REGISTER_SI:  return "dfd::rt::set_lo16(esi, static_cast<uint16_t>(" + v + "));";
        case ZYDIS_REGISTER_DI:  return "dfd::rt::set_lo16(edi, static_cast<uint16_t>(" + v + "));";
        default: return "";
    }
}

std::string mem_ea(const ZydisDecodedOperand& op) {
    std::string expr = (op.mem.segment == ZYDIS_REGISTER_FS) ? "ctx.fs_base" : "0u";
    if (op.mem.base != ZYDIS_REGISTER_NONE) {
        std::string b = gpr_read(op.mem.base);
        if (b.empty()) return "";
        expr = (expr == "0u") ? b : ("(" + expr + " + " + b + ")");
    }
    if (op.mem.index != ZYDIS_REGISTER_NONE) {
        std::string idx = gpr_read(op.mem.index);
        if (idx.empty()) return "";
        std::string t = (op.mem.scale > 1) ? ("(" + idx + " * " + std::to_string(op.mem.scale) + "u)") : idx;
        expr = (expr == "0u") ? t : ("(" + expr + " + " + t + ")");
    }
    if (op.mem.disp.size > 0 && op.mem.disp.value != 0) {
        std::string d = hex32(static_cast<uint32_t>(op.mem.disp.value));
        expr = (expr == "0u") ? d : ("(" + expr + " + " + d + ")");
    }
    return "static_cast<uint32_t>(" + expr + ")";
}

int st_index(ZydisRegister reg) {
    if (reg >= ZYDIS_REGISTER_ST0 && reg <= ZYDIS_REGISTER_ST7) {
        return static_cast<int>(reg - ZYDIS_REGISTER_ST0);
    }
    return -1;
}

int xmm_index(ZydisRegister reg) {
    if (reg >= ZYDIS_REGISTER_XMM0 && reg <= ZYDIS_REGISTER_XMM7) {
        return static_cast<int>(reg - ZYDIS_REGISTER_XMM0);
    }
    return -1;
}

int mm_index(ZydisRegister reg) {
    if (reg >= ZYDIS_REGISTER_MM0 && reg <= ZYDIS_REGISTER_MM7) {
        return static_cast<int>(reg - ZYDIS_REGISTER_MM0);
    }
    return -1;
}

std::string read_fp_mem(const ZydisDecodedOperand& op) {
    std::string ea = mem_ea(op);
    if (ea.empty()) return "";
    if (op.size == 32) return "static_cast<double>(dfd::rt::mem_rf32(base, " + ea + "))";
    if (op.size == 64) return "dfd::rt::mem_rf64(base, " + ea + ")";
    if (op.size == 80) return "dfd::rt::mem_rf80(base, " + ea + ")";
    return "";
}

std::string read_int_mem_as_double(const ZydisDecodedOperand& op) {
    std::string ea = mem_ea(op);
    if (ea.empty()) return "";
    if (op.size == 16) return "static_cast<double>(static_cast<int16_t>(dfd::rt::mem_r16(base, " + ea + ")))";
    if (op.size == 32) return "static_cast<double>(static_cast<int32_t>(dfd::rt::mem_r32(base, " + ea + ")))";
    if (op.size == 64) return "static_cast<double>(static_cast<int64_t>(dfd::rt::mem_r64(base, " + ea + ")))";
    return "";
}

std::string read_xmm_128(const ZydisDecodedOperand& op) {
    if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        int i = xmm_index(op.reg.value);
        if (i >= 0) return "ctx.xmm[" + std::to_string(i) + "]";
    } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        std::string ea = mem_ea(op);
        if (!ea.empty()) return "dfd::rt::mem_r128(base, " + ea + ")";
    }
    return "";
}

std::string read_f32_scalar(const ZydisDecodedOperand& op) {
    if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        int i = xmm_index(op.reg.value);
        if (i >= 0) return "ctx.xmm[" + std::to_string(i) + "].f32[0]";
    } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        std::string ea = mem_ea(op);
        if (!ea.empty()) return "dfd::rt::mem_rf32(base, " + ea + ")";
    }
    return "";
}

std::string read_f64_scalar(const ZydisDecodedOperand& op) {
    if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        int i = xmm_index(op.reg.value);
        if (i >= 0) return "ctx.xmm[" + std::to_string(i) + "].f64[0]";
    } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        std::string ea = mem_ea(op);
        if (!ea.empty()) return "dfd::rt::mem_rf64(base, " + ea + ")";
    }
    return "";
}

std::string read_mm64(const ZydisDecodedOperand& op) {
    if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        int i = mm_index(op.reg.value);
        if (i >= 0) return "dfd::rt::mmx_read(ctx.x87, " + std::to_string(i) + "u)";
    } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        std::string ea = mem_ea(op);
        if (!ea.empty()) return "dfd::rt::mem_r64(base, " + ea + ")";
    }
    return "";
}

// ============================================================================
// Emissor x87 FPU
// ============================================================================
bool try_emit_x87(const ZydisDecodedInstruction& insn, const ZydisDecodedOperand* ops, std::ostream& o) {
    const auto m = insn.mnemonic;
    const uint8_t n = insn.operand_count_visible;

    // Sem efeito / controle simples
    if (m == ZYDIS_MNEMONIC_FWAIT || m == ZYDIS_MNEMONIC_FNOP || m == ZYDIS_MNEMONIC_FNCLEX || m == ZYDIS_MNEMONIC_EMMS || m == ZYDIS_MNEMONIC_FEMMS) {
        if (m == ZYDIS_MNEMONIC_FNCLEX) o << "    ctx.x87.sw &= 0x7F00u;\n";
        if (m == ZYDIS_MNEMONIC_EMMS || m == ZYDIS_MNEMONIC_FEMMS) o << "    ctx.x87.tw = 0xFFFFu;\n";
        return true;
    }
    if (m == ZYDIS_MNEMONIC_FNINIT) {
        o << "    dfd::rt::x87_init(ctx.x87);\n";
        return true;
    }
    if (m == ZYDIS_MNEMONIC_FINCSTP) {
        o << "    ctx.x87.top = static_cast<uint8_t>((ctx.x87.top + 1u) & 7u); dfd::rt::x87_sync_sw_top(ctx.x87);\n";
        return true;
    }
    if (m == ZYDIS_MNEMONIC_FDECSTP) {
        o << "    ctx.x87.top = static_cast<uint8_t>((ctx.x87.top - 1u) & 7u); dfd::rt::x87_sync_sw_top(ctx.x87);\n";
        return true;
    }
    if (m == ZYDIS_MNEMONIC_FFREE || m == ZYDIS_MNEMONIC_FFREEP) {
        int idx = (n >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) ? st_index(ops[0].reg.value) : 0;
        if (idx < 0) idx = 0;
        o << "    ctx.x87.tag[(ctx.x87.top + " << idx << "u) & 7u] = 3;";
        if (m == ZYDIS_MNEMONIC_FFREEP) o << " (void)dfd::rt::x87_pop(ctx.x87);";
        o << "\n";
        return true;
    }

    // Constantes
    if (m == ZYDIS_MNEMONIC_FLDZ)   { o << "    dfd::rt::x87_push(ctx.x87, 0.0);\n"; return true; }
    if (m == ZYDIS_MNEMONIC_FLD1)   { o << "    dfd::rt::x87_push(ctx.x87, 1.0);\n"; return true; }
    if (m == ZYDIS_MNEMONIC_FLDPI)  { o << "    dfd::rt::x87_push(ctx.x87, 3.14159265358979323846);\n"; return true; }
    if (m == ZYDIS_MNEMONIC_FLDL2E) { o << "    dfd::rt::x87_push(ctx.x87, 1.44269504088896340736);\n"; return true; }
    if (m == ZYDIS_MNEMONIC_FLDL2T) { o << "    dfd::rt::x87_push(ctx.x87, 3.32192809488736234787);\n"; return true; }
    if (m == ZYDIS_MNEMONIC_FLDLG2) { o << "    dfd::rt::x87_push(ctx.x87, 0.30102999566398119521);\n"; return true; }
    if (m == ZYDIS_MNEMONIC_FLDLN2) { o << "    dfd::rt::x87_push(ctx.x87, 0.69314718055994530942);\n"; return true; }

    // FLD / FILD
    if (m == ZYDIS_MNEMONIC_FLD && n >= 1) {
        if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int i = st_index(ops[0].reg.value);
            if (i >= 0) {
                o << "    { double v = dfd::rt::x87_get(ctx.x87, " << i << "u); dfd::rt::x87_push(ctx.x87, v); }\n";
                return true;
            }
        } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            std::string v = read_fp_mem(ops[0]);
            if (!v.empty()) {
                o << "    dfd::rt::x87_push(ctx.x87, " << v << ");\n";
                return true;
            }
        }
    }
    if (m == ZYDIS_MNEMONIC_FILD && n >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
        std::string v = read_int_mem_as_double(ops[0]);
        if (!v.empty()) {
            o << "    dfd::rt::x87_push(ctx.x87, " << v << ");\n";
            return true;
        }
    }

    // FST / FSTP
    if ((m == ZYDIS_MNEMONIC_FST || m == ZYDIS_MNEMONIC_FSTP) && n >= 1) {
        const bool pop = (m == ZYDIS_MNEMONIC_FSTP);
        if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int i = st_index(ops[0].reg.value);
            if (i >= 0) {
                o << "    { double v = dfd::rt::x87_get(ctx.x87, 0u); dfd::rt::x87_st(ctx.x87, " << i << "u) = v; ";
                if (pop) o << "(void)dfd::rt::x87_pop(ctx.x87); ";
                o << "}\n";
                return true;
            }
        } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            std::string ea = mem_ea(ops[0]);
            if (!ea.empty()) {
                o << "    { double v = " << (pop ? "dfd::rt::x87_pop(ctx.x87)" : "dfd::rt::x87_get(ctx.x87, 0u)") << "; ";
                if (ops[0].size == 32)      o << "dfd::rt::mem_wf32(base, " << ea << ", static_cast<float>(v));";
                else if (ops[0].size == 64) o << "dfd::rt::mem_wf64(base, " << ea << ", v);";
                else if (ops[0].size == 80) o << "dfd::rt::mem_wf80(base, " << ea << ", v);";
                else return false;
                o << " }\n";
                return true;
            }
        }
    }

    // FIST / FISTP / FISTTP
    if ((m == ZYDIS_MNEMONIC_FIST || m == ZYDIS_MNEMONIC_FISTP || m == ZYDIS_MNEMONIC_FISTTP) &&
        n >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
        const bool pop = (m != ZYDIS_MNEMONIC_FIST);
        const bool trunc = (m == ZYDIS_MNEMONIC_FISTTP);
        std::string ea = mem_ea(ops[0]);
        if (!ea.empty()) {
            o << "    { double v = " << (pop ? "dfd::rt::x87_pop(ctx.x87)" : "dfd::rt::x87_get(ctx.x87, 0u)") << "; ";
            if (ops[0].size == 16) {
                o << "dfd::rt::mem_w16(base, " << ea << ", static_cast<uint16_t>(dfd::rt::x87_to_i16(v, ctx.x87.cw, " << (trunc ? "true" : "false") << ")));";
            } else if (ops[0].size == 32) {
                o << "dfd::rt::mem_w32(base, " << ea << ", static_cast<uint32_t>(dfd::rt::x87_to_i32(v, ctx.x87.cw, " << (trunc ? "true" : "false") << ")));";
            } else if (ops[0].size == 64) {
                o << "dfd::rt::mem_w64(base, " << ea << ", static_cast<uint64_t>(dfd::rt::x87_to_i64(v, ctx.x87.cw, " << (trunc ? "true" : "false") << ")));";
            } else {
                return false;
            }
            o << " }\n";
            return true;
        }
    }

    // FXCH
    if (m == ZYDIS_MNEMONIC_FXCH) {
        int idx = 1;
        if (n >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int i = st_index(ops[0].reg.value);
            if (i >= 0) idx = i;
        }
        o << "    std::swap(dfd::rt::x87_st(ctx.x87, 0u), dfd::rt::x87_st(ctx.x87, " << idx << "u));\n";
        return true;
    }

    // Aritmetica binaria: FADD/FADDP/FIADD, FSUB/FSUBP/FSUBR/FSUBRP/FISUB/FISUBR, FMUL/FMULP/FIMUL, FDIV/FDIVP/FDIVR/FDIVRP/FIDIV/FIDIVR
    auto is_arith = [](ZydisMnemonic mn) {
        switch (mn) {
            case ZYDIS_MNEMONIC_FADD:  case ZYDIS_MNEMONIC_FADDP:  case ZYDIS_MNEMONIC_FIADD:
            case ZYDIS_MNEMONIC_FSUB:  case ZYDIS_MNEMONIC_FSUBP:  case ZYDIS_MNEMONIC_FSUBR:
            case ZYDIS_MNEMONIC_FSUBRP:case ZYDIS_MNEMONIC_FISUB:  case ZYDIS_MNEMONIC_FISUBR:
            case ZYDIS_MNEMONIC_FMUL:  case ZYDIS_MNEMONIC_FMULP:  case ZYDIS_MNEMONIC_FIMUL:
            case ZYDIS_MNEMONIC_FDIV:  case ZYDIS_MNEMONIC_FDIVP:  case ZYDIS_MNEMONIC_FDIVR:
            case ZYDIS_MNEMONIC_FDIVRP:case ZYDIS_MNEMONIC_FIDIV:  case ZYDIS_MNEMONIC_FIDIVR:
                return true;
            default: return false;
        }
    };
    if (is_arith(m)) {
        const bool pop = (m == ZYDIS_MNEMONIC_FADDP || m == ZYDIS_MNEMONIC_FSUBP || m == ZYDIS_MNEMONIC_FSUBRP ||
                          m == ZYDIS_MNEMONIC_FMULP || m == ZYDIS_MNEMONIC_FDIVP || m == ZYDIS_MNEMONIC_FDIVRP);
        const bool is_int = (m == ZYDIS_MNEMONIC_FIADD || m == ZYDIS_MNEMONIC_FISUB || m == ZYDIS_MNEMONIC_FISUBR ||
                             m == ZYDIS_MNEMONIC_FIMUL || m == ZYDIS_MNEMONIC_FIDIV || m == ZYDIS_MNEMONIC_FIDIVR);
        const bool rev = (m == ZYDIS_MNEMONIC_FSUBR || m == ZYDIS_MNEMONIC_FSUBRP || m == ZYDIS_MNEMONIC_FISUBR ||
                          m == ZYDIS_MNEMONIC_FDIVR || m == ZYDIS_MNEMONIC_FDIVRP || m == ZYDIS_MNEMONIC_FIDIVR);
        char op_ch = '+';
        if (m == ZYDIS_MNEMONIC_FSUB || m == ZYDIS_MNEMONIC_FSUBP || m == ZYDIS_MNEMONIC_FSUBR ||
            m == ZYDIS_MNEMONIC_FSUBRP || m == ZYDIS_MNEMONIC_FISUB || m == ZYDIS_MNEMONIC_FISUBR) op_ch = '-';
        else if (m == ZYDIS_MNEMONIC_FMUL || m == ZYDIS_MNEMONIC_FMULP || m == ZYDIS_MNEMONIC_FIMUL) op_ch = '*';
        else if (m == ZYDIS_MNEMONIC_FDIV || m == ZYDIS_MNEMONIC_FDIVP || m == ZYDIS_MNEMONIC_FDIVR ||
                 m == ZYDIS_MNEMONIC_FDIVRP || m == ZYDIS_MNEMONIC_FIDIV || m == ZYDIS_MNEMONIC_FIDIVR) op_ch = '/';

        if (n >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            std::string rhs = is_int ? read_int_mem_as_double(ops[0]) : read_fp_mem(ops[0]);
            if (rhs.empty()) return false;
            o << "    { double a = dfd::rt::x87_get(ctx.x87, 0u); double b = " << rhs << "; "
              << "dfd::rt::x87_st(ctx.x87, 0u) = " << (rev ? ("(b " + std::string(1, op_ch) + " a)") : ("(a " + std::string(1, op_ch) + " b)")) << "; }\n";
            return true;
        }
        int dst_i = 0, src_i = 1;
        if (n == 2 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            dst_i = st_index(ops[0].reg.value);
            src_i = st_index(ops[1].reg.value);
        } else if (n == 1 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            dst_i = pop ? st_index(ops[0].reg.value) : 0;
            src_i = pop ? 0 : st_index(ops[0].reg.value);
        } else if (n == 0 && pop) {
            dst_i = 1; src_i = 0;
        }
        if (dst_i < 0 || src_i < 0) return false;
        o << "    { double a = dfd::rt::x87_get(ctx.x87, " << dst_i << "u); double b = dfd::rt::x87_get(ctx.x87, " << src_i << "u); "
          << "dfd::rt::x87_st(ctx.x87, " << dst_i << "u) = "
          << (rev ? ("(b " + std::string(1, op_ch) + " a)") : ("(a " + std::string(1, op_ch) + " b)")) << "; ";
        if (pop) o << "(void)dfd::rt::x87_pop(ctx.x87); ";
        o << "}\n";
        return true;
    }

    // Unarias e transcendentes x87
    if (m == ZYDIS_MNEMONIC_FCHS) { o << "    dfd::rt::x87_st(ctx.x87, 0u) = -dfd::rt::x87_get(ctx.x87, 0u);\n"; return true; }
    if (m == ZYDIS_MNEMONIC_FABS) { o << "    dfd::rt::x87_st(ctx.x87, 0u) = std::fabs(dfd::rt::x87_get(ctx.x87, 0u));\n"; return true; }
    if (m == ZYDIS_MNEMONIC_FSQRT){ o << "    dfd::rt::x87_st(ctx.x87, 0u) = std::sqrt(dfd::rt::x87_get(ctx.x87, 0u));\n"; return true; }
    if (m == ZYDIS_MNEMONIC_FRNDINT) { o << "    dfd::rt::x87_st(ctx.x87, 0u) = dfd::rt::x87_round_cw(dfd::rt::x87_get(ctx.x87, 0u), ctx.x87.cw);\n"; return true; }
    if (m == ZYDIS_MNEMONIC_FSIN) { o << "    dfd::rt::x87_st(ctx.x87, 0u) = std::sin(dfd::rt::x87_get(ctx.x87, 0u)); ctx.x87.sw &= static_cast<uint16_t>(~0x0400u);\n"; return true; }
    if (m == ZYDIS_MNEMONIC_FCOS) { o << "    dfd::rt::x87_st(ctx.x87, 0u) = std::cos(dfd::rt::x87_get(ctx.x87, 0u)); ctx.x87.sw &= static_cast<uint16_t>(~0x0400u);\n"; return true; }
    if (m == ZYDIS_MNEMONIC_FSINCOS) {
        // IMPORTANTE: ST(0) vira sin, depois push cos -> resultado final: ST(0) = cos, ST(1) = sin!
        o << "    { double x = dfd::rt::x87_get(ctx.x87, 0u); dfd::rt::x87_st(ctx.x87, 0u) = std::sin(x); dfd::rt::x87_push(ctx.x87, std::cos(x)); ctx.x87.sw &= static_cast<uint16_t>(~0x0400u); }\n";
        return true;
    }
    if (m == ZYDIS_MNEMONIC_FPTAN) {
        o << "    { double x = dfd::rt::x87_get(ctx.x87, 0u); dfd::rt::x87_st(ctx.x87, 0u) = std::tan(x); dfd::rt::x87_push(ctx.x87, 1.0); ctx.x87.sw &= static_cast<uint16_t>(~0x0400u); }\n";
        return true;
    }
    if (m == ZYDIS_MNEMONIC_FPATAN) {
        o << "    { double x = dfd::rt::x87_pop(ctx.x87); double y = dfd::rt::x87_get(ctx.x87, 0u); dfd::rt::x87_st(ctx.x87, 0u) = std::atan2(y, x); }\n";
        return true;
    }
    if (m == ZYDIS_MNEMONIC_F2XM1) {
        o << "    dfd::rt::x87_st(ctx.x87, 0u) = std::exp2(dfd::rt::x87_get(ctx.x87, 0u)) - 1.0;\n";
        return true;
    }
    if (m == ZYDIS_MNEMONIC_FYL2X) {
        o << "    { double x = dfd::rt::x87_pop(ctx.x87); double y = dfd::rt::x87_get(ctx.x87, 0u); dfd::rt::x87_st(ctx.x87, 0u) = y * std::log2(x); }\n";
        return true;
    }
    if (m == ZYDIS_MNEMONIC_FYL2XP1) {
        o << "    { double x = dfd::rt::x87_pop(ctx.x87); double y = dfd::rt::x87_get(ctx.x87, 0u); dfd::rt::x87_st(ctx.x87, 0u) = y * (std::log1p(x) / 0.69314718055994530942); }\n";
        return true;
    }
    if (m == ZYDIS_MNEMONIC_FSCALE) {
        o << "    dfd::rt::x87_st(ctx.x87, 0u) = std::ldexp(dfd::rt::x87_get(ctx.x87, 0u), static_cast<int>(std::trunc(dfd::rt::x87_get(ctx.x87, 1u))));\n";
        return true;
    }
    if (m == ZYDIS_MNEMONIC_FPREM || m == ZYDIS_MNEMONIC_FPREM1) {
        o << "    dfd::rt::x87_fprem(ctx.x87, " << (m == ZYDIS_MNEMONIC_FPREM1 ? "true" : "false") << ");\n";
        return true;
    }
    if (m == ZYDIS_MNEMONIC_FXTRACT) {
        o << "    { int exp = 0; double mnt = std::frexp(dfd::rt::x87_get(ctx.x87, 0u), &exp); "
          << "if (mnt != 0.0) { mnt *= 2.0; --exp; } dfd::rt::x87_st(ctx.x87, 0u) = static_cast<double>(exp); dfd::rt::x87_push(ctx.x87, mnt); }\n";
        return true;
    }
    if (m == ZYDIS_MNEMONIC_FTST) {
        o << "    dfd::rt::x87_compare_sw(ctx.x87, dfd::rt::x87_get(ctx.x87, 0u), 0.0);\n";
        return true;
    }
    if (m == ZYDIS_MNEMONIC_FXAM) {
        o << "    dfd::rt::x87_fxam(ctx.x87);\n";
        return true;
    }

    // Comparacoes para Status Word (FCOM/FCOMP/FCOMPP/FUCOM/FUCOMP/FUCOMPP/FICOM/FICOMP)
    if (m == ZYDIS_MNEMONIC_FCOM || m == ZYDIS_MNEMONIC_FCOMP || m == ZYDIS_MNEMONIC_FCOMPP ||
        m == ZYDIS_MNEMONIC_FUCOM || m == ZYDIS_MNEMONIC_FUCOMP || m == ZYDIS_MNEMONIC_FUCOMPP ||
        m == ZYDIS_MNEMONIC_FICOM || m == ZYDIS_MNEMONIC_FICOMP) {
        const int pops = (m == ZYDIS_MNEMONIC_FCOMPP || m == ZYDIS_MNEMONIC_FUCOMPP) ? 2 :
                         (m == ZYDIS_MNEMONIC_FCOMP || m == ZYDIS_MNEMONIC_FUCOMP || m == ZYDIS_MNEMONIC_FICOMP) ? 1 : 0;
        std::string rhs;
        if (n >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            rhs = (m == ZYDIS_MNEMONIC_FICOM || m == ZYDIS_MNEMONIC_FICOMP) ? read_int_mem_as_double(ops[0]) : read_fp_mem(ops[0]);
        } else if (n >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int idx = st_index(ops[0].reg.value);
            if (idx < 0) return false;
            rhs = "dfd::rt::x87_get(ctx.x87, " + std::to_string(idx) + "u)";
        } else {
            rhs = "dfd::rt::x87_get(ctx.x87, 1u)";
        }
        if (rhs.empty()) return false;
        o << "    dfd::rt::x87_compare_sw(ctx.x87, dfd::rt::x87_get(ctx.x87, 0u), " << rhs << ");";
        for (int p = 0; p < pops; ++p) o << " (void)dfd::rt::x87_pop(ctx.x87);";
        o << "\n";
        return true;
    }

    // Comparacoes direto para EFLAGS (FCOMI/FCOMIP/FUCOMI/FUCOMIP)
    if (m == ZYDIS_MNEMONIC_FCOMI || m == ZYDIS_MNEMONIC_FCOMIP ||
        m == ZYDIS_MNEMONIC_FUCOMI || m == ZYDIS_MNEMONIC_FUCOMIP) {
        int idx = 1;
        if (n >= 2 && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) idx = st_index(ops[1].reg.value);
        else if (n == 1 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) idx = st_index(ops[0].reg.value);
        if (idx < 0) return false;
        o << "    dfd::rt::x87_compare_eflags(dfd::rt::x87_get(ctx.x87, 0u), dfd::rt::x87_get(ctx.x87, " << idx << "u), cf, pf, af, zf, sf, of);";
        if (m == ZYDIS_MNEMONIC_FCOMIP || m == ZYDIS_MNEMONIC_FUCOMIP) o << " (void)dfd::rt::x87_pop(ctx.x87);";
        o << "\n";
        return true;
    }

    // FCMOVcc
    if (m == ZYDIS_MNEMONIC_FCMOVB || m == ZYDIS_MNEMONIC_FCMOVE || m == ZYDIS_MNEMONIC_FCMOVBE ||
        m == ZYDIS_MNEMONIC_FCMOVU || m == ZYDIS_MNEMONIC_FCMOVNB || m == ZYDIS_MNEMONIC_FCMOVNE ||
        m == ZYDIS_MNEMONIC_FCMOVNBE || m == ZYDIS_MNEMONIC_FCMOVNU) {
        int idx = (n >= 2) ? st_index(ops[1].reg.value) : (n == 1 ? st_index(ops[0].reg.value) : -1);
        if (idx < 0) return false;
        const char* cond = "";
        switch (m) {
            case ZYDIS_MNEMONIC_FCMOVB:   cond = "(cf != 0)"; break;
            case ZYDIS_MNEMONIC_FCMOVE:   cond = "(zf != 0)"; break;
            case ZYDIS_MNEMONIC_FCMOVBE:  cond = "(cf != 0 || zf != 0)"; break;
            case ZYDIS_MNEMONIC_FCMOVU:   cond = "(pf != 0)"; break;
            case ZYDIS_MNEMONIC_FCMOVNB:  cond = "(cf == 0)"; break;
            case ZYDIS_MNEMONIC_FCMOVNE:  cond = "(zf == 0)"; break;
            case ZYDIS_MNEMONIC_FCMOVNBE: cond = "(cf == 0 && zf == 0)"; break;
            case ZYDIS_MNEMONIC_FCMOVNU:  cond = "(pf == 0)"; break;
            default: break;
        }
        o << "    if " << cond << " { dfd::rt::x87_st(ctx.x87, 0u) = dfd::rt::x87_get(ctx.x87, " << idx << "u); }\n";
        return true;
    }

    // Control / Status / Env
    if (m == ZYDIS_MNEMONIC_FNSTSW && n >= 1) {
        if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[0].reg.value == ZYDIS_REGISTER_AX) {
            o << "    dfd::rt::x87_sync_sw_top(ctx.x87); dfd::rt::set_lo16(eax, ctx.x87.sw);\n";
            return true;
        } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            std::string ea = mem_ea(ops[0]);
            if (!ea.empty()) {
                o << "    dfd::rt::x87_sync_sw_top(ctx.x87); dfd::rt::mem_w16(base, " << ea << ", ctx.x87.sw);\n";
                return true;
            }
        }
    }
    if (m == ZYDIS_MNEMONIC_FNSTCW && n >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
        std::string ea = mem_ea(ops[0]);
        if (!ea.empty()) { o << "    dfd::rt::mem_w16(base, " << ea << ", ctx.x87.cw);\n"; return true; }
    }
    if (m == ZYDIS_MNEMONIC_FLDCW && n >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
        std::string ea = mem_ea(ops[0]);
        if (!ea.empty()) { o << "    ctx.x87.cw = dfd::rt::mem_r16(base, " << ea << ");\n"; return true; }
    }
    if (m == ZYDIS_MNEMONIC_FNSTENV && n >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
        std::string ea = mem_ea(ops[0]);
        if (!ea.empty()) { o << "    dfd::rt::x87_fnstenv(ctx.x87, base, " << ea << ");\n"; return true; }
    }
    if (m == ZYDIS_MNEMONIC_FLDENV && n >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
        std::string ea = mem_ea(ops[0]);
        if (!ea.empty()) { o << "    dfd::rt::x87_fldenv(ctx.x87, base, " << ea << ");\n"; return true; }
    }

    return false;
}

// ============================================================================
// Emissor SSE / SSE2 / SSE3 / MMX
// ============================================================================
bool try_emit_sse_mmx(const ZydisDecodedInstruction& insn, const ZydisDecodedOperand* ops, std::ostream& o) {
    const auto m = insn.mnemonic;
    const uint8_t n = insn.operand_count_visible;

    // Prefetches sao hints sem efeito arquitetural
    if (m == ZYDIS_MNEMONIC_PREFETCHNTA || m == ZYDIS_MNEMONIC_PREFETCHT0 ||
        m == ZYDIS_MNEMONIC_PREFETCHT1  || m == ZYDIS_MNEMONIC_PREFETCHT2 ||
        m == ZYDIS_MNEMONIC_PREFETCHW   || m == ZYDIS_MNEMONIC_PREFETCH) {
        return true;
    }

    // LDMXCSR / STMXCSR
    if (m == ZYDIS_MNEMONIC_LDMXCSR && n >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
        std::string ea = mem_ea(ops[0]);
        if (!ea.empty()) { o << "    ctx.mxcsr = dfd::rt::mem_r32(base, " << ea << ");\n"; return true; }
    }
    if (m == ZYDIS_MNEMONIC_STMXCSR && n >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
        std::string ea = mem_ea(ops[0]);
        if (!ea.empty()) { o << "    dfd::rt::mem_w32(base, " << ea << ", ctx.mxcsr);\n"; return true; }
    }

    // MOVNTI (store inteiro 32-bit)
    if (m == ZYDIS_MNEMONIC_MOVNTI && n >= 2 && ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
        std::string ea = mem_ea(ops[0]);
        std::string r = gpr_read(ops[1].reg.value);
        if (!ea.empty() && !r.empty()) { o << "    dfd::rt::mem_w32(base, " << ea << ", " << r << ");\n"; return true; }
    }

    // Movimentacoes 128-bit cheias
    if ((m == ZYDIS_MNEMONIC_MOVAPS || m == ZYDIS_MNEMONIC_MOVUPS ||
         m == ZYDIS_MNEMONIC_MOVAPD || m == ZYDIS_MNEMONIC_MOVUPD ||
         m == ZYDIS_MNEMONIC_MOVDQA || m == ZYDIS_MNEMONIC_MOVDQU ||
         m == ZYDIS_MNEMONIC_MOVNTPS|| m == ZYDIS_MNEMONIC_MOVNTPD||
         m == ZYDIS_MNEMONIC_MOVNTDQ|| m == ZYDIS_MNEMONIC_LDDQU) && n >= 2) {
        std::string src = read_xmm_128(ops[1]);
        if (src.empty()) return false;
        if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int d = xmm_index(ops[0].reg.value);
            if (d < 0) return false;
            o << "    ctx.xmm[" << d << "] = " << src << ";\n";
            return true;
        } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            std::string ea = mem_ea(ops[0]);
            if (ea.empty()) return false;
            o << "    dfd::rt::mem_w128(base, " << ea << ", " << src << ");\n";
            return true;
        }
    }

    // MOVSS / MOVSD (cuidado com semantica: mem->xmm zera lanes superiores; xmm->xmm preserva lanes superiores!)
    if (m == ZYDIS_MNEMONIC_MOVSS && n >= 2) {
        if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int d = xmm_index(ops[0].reg.value);
            if (d < 0) return false;
            if (ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                std::string ea = mem_ea(ops[1]);
                if (ea.empty()) return false;
                o << "    { uint32_t v = dfd::rt::mem_r32(base, " << ea << "); ctx.xmm[" << d << "] = {}; ctx.xmm[" << d << "].u32[0] = v; }\n";
                return true;
            } else if (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                int s = xmm_index(ops[1].reg.value);
                if (s < 0) return false;
                o << "    ctx.xmm[" << d << "].u32[0] = ctx.xmm[" << s << "].u32[0];\n";
                return true;
            }
        } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int s = xmm_index(ops[1].reg.value);
            std::string ea = mem_ea(ops[0]);
            if (s >= 0 && !ea.empty()) {
                o << "    dfd::rt::mem_w32(base, " << ea << ", ctx.xmm[" << s << "].u32[0]);\n";
                return true;
            }
        }
    }
    if (m == ZYDIS_MNEMONIC_MOVSD && n >= 2) {
        if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int d = xmm_index(ops[0].reg.value);
            if (d < 0) return false;
            if (ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                std::string ea = mem_ea(ops[1]);
                if (ea.empty()) return false;
                o << "    { uint64_t v = dfd::rt::mem_r64(base, " << ea << "); ctx.xmm[" << d << "] = {}; ctx.xmm[" << d << "].u64[0] = v; }\n";
                return true;
            } else if (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                int s = xmm_index(ops[1].reg.value);
                if (s < 0) return false;
                o << "    ctx.xmm[" << d << "].u64[0] = ctx.xmm[" << s << "].u64[0];\n";
                return true;
            }
        } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int s = xmm_index(ops[1].reg.value);
            std::string ea = mem_ea(ops[0]);
            if (s >= 0 && !ea.empty()) {
                o << "    dfd::rt::mem_w64(base, " << ea << ", ctx.xmm[" << s << "].u64[0]);\n";
                return true;
            }
        }
    }

    // MOVLPS / MOVLPD / MOVHPS / MOVHPD / MOVLHPS / MOVHLPS
    if ((m == ZYDIS_MNEMONIC_MOVLPS || m == ZYDIS_MNEMONIC_MOVLPD) && n >= 2) {
        if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            int d = xmm_index(ops[0].reg.value); std::string ea = mem_ea(ops[1]);
            if (d >= 0 && !ea.empty()) { o << "    ctx.xmm[" << d << "].u64[0] = dfd::rt::mem_r64(base, " << ea << ");\n"; return true; }
        } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int s = xmm_index(ops[1].reg.value); std::string ea = mem_ea(ops[0]);
            if (s >= 0 && !ea.empty()) { o << "    dfd::rt::mem_w64(base, " << ea << ", ctx.xmm[" << s << "].u64[0]);\n"; return true; }
        }
    }
    if ((m == ZYDIS_MNEMONIC_MOVHPS || m == ZYDIS_MNEMONIC_MOVHPD) && n >= 2) {
        if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            int d = xmm_index(ops[0].reg.value); std::string ea = mem_ea(ops[1]);
            if (d >= 0 && !ea.empty()) { o << "    ctx.xmm[" << d << "].u64[1] = dfd::rt::mem_r64(base, " << ea << ");\n"; return true; }
        } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int s = xmm_index(ops[1].reg.value); std::string ea = mem_ea(ops[0]);
            if (s >= 0 && !ea.empty()) { o << "    dfd::rt::mem_w64(base, " << ea << ", ctx.xmm[" << s << "].u64[1]);\n"; return true; }
        }
    }
    if (m == ZYDIS_MNEMONIC_MOVLHPS && n >= 2) {
        int d = xmm_index(ops[0].reg.value), s = xmm_index(ops[1].reg.value);
        if (d >= 0 && s >= 0) { o << "    ctx.xmm[" << d << "].u64[1] = ctx.xmm[" << s << "].u64[0];\n"; return true; }
    }
    if (m == ZYDIS_MNEMONIC_MOVHLPS && n >= 2) {
        int d = xmm_index(ops[0].reg.value), s = xmm_index(ops[1].reg.value);
        if (d >= 0 && s >= 0) { o << "    ctx.xmm[" << d << "].u64[0] = ctx.xmm[" << s << "].u64[1];\n"; return true; }
    }

    // MOVD / MOVQ / MOVNTQ (XMM e MMX)
    if (m == ZYDIS_MNEMONIC_MOVD && n >= 2) {
        int d_xmm = (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) ? xmm_index(ops[0].reg.value) : -1;
        int d_mm  = (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) ? mm_index(ops[0].reg.value)  : -1;
        int s_xmm = (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) ? xmm_index(ops[1].reg.value) : -1;
        int s_mm  = (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) ? mm_index(ops[1].reg.value)  : -1;
        if (d_xmm >= 0 || d_mm >= 0) {
            std::string val = (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) ? gpr_read(ops[1].reg.value)
                            : ("dfd::rt::mem_r32(base, " + mem_ea(ops[1]) + ")");
            if (val.empty()) return false;
            if (d_xmm >= 0) o << "    { uint32_t v = " << val << "; ctx.xmm[" << d_xmm << "] = {}; ctx.xmm[" << d_xmm << "].u32[0] = v; }\n";
            else            o << "    dfd::rt::mmx_write(ctx.x87, " << d_mm << "u, static_cast<uint64_t>(" << val << "));\n";
            return true;
        }
        if (s_xmm >= 0 || s_mm >= 0) {
            std::string val = (s_xmm >= 0) ? ("ctx.xmm[" + std::to_string(s_xmm) + "].u32[0]")
                                           : ("static_cast<uint32_t>(dfd::rt::mmx_read(ctx.x87, " + std::to_string(s_mm) + "u))");
            if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                std::string w = gpr_write(ops[0].reg.value, val);
                if (!w.empty()) { o << "    " << w << "\n"; return true; }
            } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                std::string ea = mem_ea(ops[0]);
                if (!ea.empty()) { o << "    dfd::rt::mem_w32(base, " << ea << ", " << val << ");\n"; return true; }
            }
        }
    }
    if ((m == ZYDIS_MNEMONIC_MOVQ || m == ZYDIS_MNEMONIC_MOVNTQ) && n >= 2) {
        int d_xmm = (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) ? xmm_index(ops[0].reg.value) : -1;
        int d_mm  = (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) ? mm_index(ops[0].reg.value)  : -1;
        int s_xmm = (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) ? xmm_index(ops[1].reg.value) : -1;
        int s_mm  = (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) ? mm_index(ops[1].reg.value)  : -1;
        std::string src64;
        if (s_xmm >= 0) src64 = "ctx.xmm[" + std::to_string(s_xmm) + "].u64[0]";
        else if (s_mm >= 0) src64 = "dfd::rt::mmx_read(ctx.x87, " + std::to_string(s_mm) + "u)";
        else if (ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY) src64 = "dfd::rt::mem_r64(base, " + mem_ea(ops[1]) + ")";
        if (src64.empty()) return false;

        if (d_xmm >= 0) {
            o << "    { uint64_t v = " << src64 << "; ctx.xmm[" << d_xmm << "] = {}; ctx.xmm[" << d_xmm << "].u64[0] = v; }\n";
            return true;
        } else if (d_mm >= 0) {
            o << "    dfd::rt::mmx_write(ctx.x87, " << d_mm << "u, " << src64 << ");\n";
            return true;
        } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            std::string ea = mem_ea(ops[0]);
            if (!ea.empty()) { o << "    dfd::rt::mem_w64(base, " << ea << ", " << src64 << ");\n"; return true; }
        }
    }

    // MOVMSKPS / MOVMSKPD / PMOVMSKB
    if (m == ZYDIS_MNEMONIC_MOVMSKPS && n >= 2) {
        int s = xmm_index(ops[1].reg.value);
        std::string w = gpr_write(ops[0].reg.value, "dfd::rt::sse_movmskps(ctx.xmm[" + std::to_string(s) + "])");
        if (s >= 0 && !w.empty()) { o << "    " << w << "\n"; return true; }
    }
    if (m == ZYDIS_MNEMONIC_MOVMSKPD && n >= 2) {
        int s = xmm_index(ops[1].reg.value);
        std::string w = gpr_write(ops[0].reg.value, "dfd::rt::sse_movmskpd(ctx.xmm[" + std::to_string(s) + "])");
        if (s >= 0 && !w.empty()) { o << "    " << w << "\n"; return true; }
    }
    if (m == ZYDIS_MNEMONIC_PMOVMSKB && n >= 2) {
        int sx = xmm_index(ops[1].reg.value);
        int sm = mm_index(ops[1].reg.value);
        std::string expr = (sx >= 0) ? ("dfd::rt::sse_pmovmskb128(ctx.xmm[" + std::to_string(sx) + "])")
                         : (sm >= 0 ? ("dfd::rt::sse_pmovmskb64(dfd::rt::mmx_read(ctx.x87, " + std::to_string(sm) + "u))") : "");
        std::string w = expr.empty() ? "" : gpr_write(ops[0].reg.value, expr);
        if (!w.empty()) { o << "    " << w << "\n"; return true; }
    }

    // SSE empacotado float32 (ADDPS/SUBPS/MULPS/DIVPS/MINPS/MAXPS/SQRTPS/RSQRTPS/RCPPS/ANDPS/ANDNPS/ORPS/XORPS)
    if (n >= 2 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && xmm_index(ops[0].reg.value) >= 0) {
        const int d = xmm_index(ops[0].reg.value);
        const std::string ds = "ctx.xmm[" + std::to_string(d) + "]";

        auto emit_ps_bin = [&](const char* helper) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            o << "    " << ds << " = dfd::rt::" << helper << "(" << ds << ", " << b << ");\n";
            return true;
        };
        auto emit_ps_un = [&](const char* helper) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            o << "    " << ds << " = dfd::rt::" << helper << "(" << b << ");\n";
            return true;
        };

        if (m == ZYDIS_MNEMONIC_ADDPS)   return emit_ps_bin("sse_addps");
        if (m == ZYDIS_MNEMONIC_SUBPS)   return emit_ps_bin("sse_subps");
        if (m == ZYDIS_MNEMONIC_MULPS)   return emit_ps_bin("sse_mulps");
        if (m == ZYDIS_MNEMONIC_DIVPS)   return emit_ps_bin("sse_divps");
        if (m == ZYDIS_MNEMONIC_MINPS)   return emit_ps_bin("sse_minps");
        if (m == ZYDIS_MNEMONIC_MAXPS)   return emit_ps_bin("sse_maxps");
        if (m == ZYDIS_MNEMONIC_SQRTPS)  return emit_ps_un("sse_sqrtps");
        if (m == ZYDIS_MNEMONIC_RSQRTPS) return emit_ps_un("sse_rsqrtps");
        if (m == ZYDIS_MNEMONIC_RCPPS)   return emit_ps_un("sse_rcpps");
        if (m == ZYDIS_MNEMONIC_ANDPS || m == ZYDIS_MNEMONIC_ANDPD || m == ZYDIS_MNEMONIC_PAND)   return emit_ps_bin("sse_andps");
        if (m == ZYDIS_MNEMONIC_ANDNPS|| m == ZYDIS_MNEMONIC_ANDNPD|| m == ZYDIS_MNEMONIC_PANDN)  return emit_ps_bin("sse_andnps");
        if (m == ZYDIS_MNEMONIC_ORPS  || m == ZYDIS_MNEMONIC_ORPD  || m == ZYDIS_MNEMONIC_POR)    return emit_ps_bin("sse_orps");
        if (m == ZYDIS_MNEMONIC_XORPS || m == ZYDIS_MNEMONIC_XORPD || m == ZYDIS_MNEMONIC_PXOR)   return emit_ps_bin("sse_xorps");

        // SSE escalar float32
        if (m == ZYDIS_MNEMONIC_ADDSS || m == ZYDIS_MNEMONIC_SUBSS || m == ZYDIS_MNEMONIC_MULSS ||
            m == ZYDIS_MNEMONIC_DIVSS || m == ZYDIS_MNEMONIC_MINSS || m == ZYDIS_MNEMONIC_MAXSS ||
            m == ZYDIS_MNEMONIC_SQRTSS || m == ZYDIS_MNEMONIC_RSQRTSS || m == ZYDIS_MNEMONIC_RCPSS) {
            std::string b = read_f32_scalar(ops[1]);
            if (b.empty()) return false;
            if (m == ZYDIS_MNEMONIC_ADDSS)        o << "    " << ds << ".f32[0] = " << ds << ".f32[0] + " << b << ";\n";
            else if (m == ZYDIS_MNEMONIC_SUBSS)   o << "    " << ds << ".f32[0] = " << ds << ".f32[0] - " << b << ";\n";
            else if (m == ZYDIS_MNEMONIC_MULSS)   o << "    " << ds << ".f32[0] = " << ds << ".f32[0] * " << b << ";\n";
            else if (m == ZYDIS_MNEMONIC_DIVSS)   o << "    " << ds << ".f32[0] = " << ds << ".f32[0] / " << b << ";\n";
            else if (m == ZYDIS_MNEMONIC_MINSS)   o << "    " << ds << ".f32[0] = dfd::rt::x86_minss(" << ds << ".f32[0], " << b << ");\n";
            else if (m == ZYDIS_MNEMONIC_MAXSS)   o << "    " << ds << ".f32[0] = dfd::rt::x86_maxss(" << ds << ".f32[0], " << b << ");\n";
            else if (m == ZYDIS_MNEMONIC_SQRTSS)  o << "    " << ds << ".f32[0] = std::sqrt(" << b << ");\n";
            else if (m == ZYDIS_MNEMONIC_RSQRTSS) o << "    " << ds << ".f32[0] = dfd::rt::x86_rsqrt(" << b << ");\n";
            else if (m == ZYDIS_MNEMONIC_RCPSS)   o << "    " << ds << ".f32[0] = dfd::rt::x86_rcp(" << b << ");\n";
            return true;
        }

        // SSE2 empacotado float64
        if (m == ZYDIS_MNEMONIC_ADDPD || m == ZYDIS_MNEMONIC_SUBPD || m == ZYDIS_MNEMONIC_MULPD ||
            m == ZYDIS_MNEMONIC_DIVPD || m == ZYDIS_MNEMONIC_MINPD || m == ZYDIS_MNEMONIC_MAXPD || m == ZYDIS_MNEMONIC_SQRTPD) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            o << "    { dfd::rt::XmmReg vb = " << b << "; for (int i = 0; i < 2; ++i) " << ds << ".f64[i] = ";
            if (m == ZYDIS_MNEMONIC_ADDPD)      o << ds << ".f64[i] + vb.f64[i]";
            else if (m == ZYDIS_MNEMONIC_SUBPD) o << ds << ".f64[i] - vb.f64[i]";
            else if (m == ZYDIS_MNEMONIC_MULPD) o << ds << ".f64[i] * vb.f64[i]";
            else if (m == ZYDIS_MNEMONIC_DIVPD) o << ds << ".f64[i] / vb.f64[i]";
            else if (m == ZYDIS_MNEMONIC_MINPD) o << "dfd::rt::x86_minsd(" << ds << ".f64[i], vb.f64[i])";
            else if (m == ZYDIS_MNEMONIC_MAXPD) o << "dfd::rt::x86_maxsd(" << ds << ".f64[i], vb.f64[i])";
            else                                o << "std::sqrt(vb.f64[i])";
            o << "; }\n";
            return true;
        }

        // SSE2 escalar float64
        if (m == ZYDIS_MNEMONIC_ADDSD || m == ZYDIS_MNEMONIC_SUBSD || m == ZYDIS_MNEMONIC_MULSD ||
            m == ZYDIS_MNEMONIC_DIVSD || m == ZYDIS_MNEMONIC_MINSD || m == ZYDIS_MNEMONIC_MAXSD || m == ZYDIS_MNEMONIC_SQRTSD) {
            std::string b = read_f64_scalar(ops[1]);
            if (b.empty()) return false;
            if (m == ZYDIS_MNEMONIC_ADDSD)      o << "    " << ds << ".f64[0] = " << ds << ".f64[0] + " << b << ";\n";
            else if (m == ZYDIS_MNEMONIC_SUBSD) o << "    " << ds << ".f64[0] = " << ds << ".f64[0] - " << b << ";\n";
            else if (m == ZYDIS_MNEMONIC_MULSD) o << "    " << ds << ".f64[0] = " << ds << ".f64[0] * " << b << ";\n";
            else if (m == ZYDIS_MNEMONIC_DIVSD) o << "    " << ds << ".f64[0] = " << ds << ".f64[0] / " << b << ";\n";
            else if (m == ZYDIS_MNEMONIC_MINSD) o << "    " << ds << ".f64[0] = dfd::rt::x86_minsd(" << ds << ".f64[0], " << b << ");\n";
            else if (m == ZYDIS_MNEMONIC_MAXSD) o << "    " << ds << ".f64[0] = dfd::rt::x86_maxsd(" << ds << ".f64[0], " << b << ");\n";
            else                                o << "    " << ds << ".f64[0] = std::sqrt(" << b << ");\n";
            return true;
        }

        // SSE3 basico (usado em 12 sitios no MGR)
        if (m == ZYDIS_MNEMONIC_MOVSLDUP || m == ZYDIS_MNEMONIC_MOVSHDUP || m == ZYDIS_MNEMONIC_ADDSUBPS) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            if (m == ZYDIS_MNEMONIC_MOVSLDUP) {
                o << "    { dfd::rt::XmmReg vb = " << b << "; " << ds << ".u32[0]=vb.u32[0]; " << ds << ".u32[1]=vb.u32[0]; " << ds << ".u32[2]=vb.u32[2]; " << ds << ".u32[3]=vb.u32[2]; }\n";
            } else if (m == ZYDIS_MNEMONIC_MOVSHDUP) {
                o << "    { dfd::rt::XmmReg vb = " << b << "; " << ds << ".u32[0]=vb.u32[1]; " << ds << ".u32[1]=vb.u32[1]; " << ds << ".u32[2]=vb.u32[3]; " << ds << ".u32[3]=vb.u32[3]; }\n";
            } else {
                o << "    { dfd::rt::XmmReg vb = " << b << "; " << ds << ".f32[0]-=vb.f32[0]; " << ds << ".f32[1]+=vb.f32[1]; " << ds << ".f32[2]-=vb.f32[2]; " << ds << ".f32[3]+=vb.f32[3]; }\n";
            }
            return true;
        }

        // Comparacoes COMISS / UCOMISS / COMISD / UCOMISD
        if (m == ZYDIS_MNEMONIC_COMISS || m == ZYDIS_MNEMONIC_UCOMISS) {
            std::string b = read_f32_scalar(ops[1]);
            if (b.empty()) return false;
            o << "    dfd::rt::sse_comi<float>(" << ds << ".f32[0], " << b << ", cf, pf, af, zf, sf, of);\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_COMISD || m == ZYDIS_MNEMONIC_UCOMISD) {
            std::string b = read_f64_scalar(ops[1]);
            if (b.empty()) return false;
            o << "    dfd::rt::sse_comi<double>(" << ds << ".f64[0], " << b << ", cf, pf, af, zf, sf, of);\n";
            return true;
        }

        // CMPPS / CMPSS / CMPPD / CMPSD
        if ((m == ZYDIS_MNEMONIC_CMPPS || m == ZYDIS_MNEMONIC_CMPSS || m == ZYDIS_MNEMONIC_CMPPD || m == ZYDIS_MNEMONIC_CMPSD) && n >= 3) {
            const uint8_t pred = static_cast<uint8_t>(ops[2].imm.value.u & 7u);
            if (m == ZYDIS_MNEMONIC_CMPPS) {
                std::string b = read_xmm_128(ops[1]);
                if (b.empty()) return false;
                o << "    { dfd::rt::XmmReg vb = " << b << "; for (int i = 0; i < 4; ++i) " << ds << ".u32[i] = dfd::rt::sse_cmp_pred<float>(" << ds << ".f32[i], vb.f32[i], " << static_cast<int>(pred) << "u) ? 0xFFFFFFFFu : 0u; }\n";
                return true;
            }
            if (m == ZYDIS_MNEMONIC_CMPSS) {
                std::string b = read_f32_scalar(ops[1]);
                if (b.empty()) return false;
                o << "    " << ds << ".u32[0] = dfd::rt::sse_cmp_pred<float>(" << ds << ".f32[0], " << b << ", " << static_cast<int>(pred) << "u) ? 0xFFFFFFFFu : 0u;\n";
                return true;
            }
            if (m == ZYDIS_MNEMONIC_CMPPD) {
                std::string b = read_xmm_128(ops[1]);
                if (b.empty()) return false;
                o << "    { dfd::rt::XmmReg vb = " << b << "; for (int i = 0; i < 2; ++i) " << ds << ".u64[i] = dfd::rt::sse_cmp_pred<double>(" << ds << ".f64[i], vb.f64[i], " << static_cast<int>(pred) << "u) ? 0xFFFFFFFFFFFFFFFFULL : 0ULL; }\n";
                return true;
            }
            if (m == ZYDIS_MNEMONIC_CMPSD) {
                std::string b = read_f64_scalar(ops[1]);
                if (b.empty()) return false;
                o << "    " << ds << ".u64[0] = dfd::rt::sse_cmp_pred<double>(" << ds << ".f64[0], " << b << ", " << static_cast<int>(pred) << "u) ? 0xFFFFFFFFFFFFFFFFULL : 0ULL;\n";
                return true;
            }
        }

        // SHUFPS / SHUFPD / UNPCKLPS / UNPCKHPS / UNPCKLPD / UNPCKHPD / PSHUFD / PSHUFLW / PSHUFHW
        if (m == ZYDIS_MNEMONIC_SHUFPS && n >= 3) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            o << "    " << ds << " = dfd::rt::sse_shufps(" << ds << ", " << b << ", " << static_cast<unsigned>(ops[2].imm.value.u & 0xFFu) << "u);\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_SHUFPD && n >= 3) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            o << "    " << ds << " = dfd::rt::sse_shufpd(" << ds << ", " << b << ", " << static_cast<unsigned>(ops[2].imm.value.u & 0xFFu) << "u);\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_PSHUFD && n >= 3) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            o << "    " << ds << " = dfd::rt::sse_pshufd(" << b << ", " << static_cast<unsigned>(ops[2].imm.value.u & 0xFFu) << "u);\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_PSHUFLW && n >= 3) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            o << "    " << ds << " = dfd::rt::sse_pshuflw(" << b << ", " << static_cast<unsigned>(ops[2].imm.value.u & 0xFFu) << "u);\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_PSHUFHW && n >= 3) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            o << "    " << ds << " = dfd::rt::sse_pshufhw(" << b << ", " << static_cast<unsigned>(ops[2].imm.value.u & 0xFFu) << "u);\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_UNPCKLPS || m == ZYDIS_MNEMONIC_PUNPCKLDQ) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            o << "    { dfd::rt::XmmReg va = " << ds << ", vb = " << b << "; "
              << ds << ".u32[0]=va.u32[0]; " << ds << ".u32[1]=vb.u32[0]; " << ds << ".u32[2]=va.u32[1]; " << ds << ".u32[3]=vb.u32[1]; }\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_UNPCKHPS || m == ZYDIS_MNEMONIC_PUNPCKHDQ) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            o << "    { dfd::rt::XmmReg va = " << ds << ", vb = " << b << "; "
              << ds << ".u32[0]=va.u32[2]; " << ds << ".u32[1]=vb.u32[2]; " << ds << ".u32[2]=va.u32[3]; " << ds << ".u32[3]=vb.u32[3]; }\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_UNPCKLPD || m == ZYDIS_MNEMONIC_PUNPCKLQDQ) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            o << "    { dfd::rt::XmmReg va = " << ds << ", vb = " << b << "; "
              << ds << ".u64[0]=va.u64[0]; " << ds << ".u64[1]=vb.u64[0]; }\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_UNPCKHPD || m == ZYDIS_MNEMONIC_PUNPCKHQDQ) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            o << "    { dfd::rt::XmmReg va = " << ds << ", vb = " << b << "; "
              << ds << ".u64[0]=va.u64[1]; " << ds << ".u64[1]=vb.u64[1]; }\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_PUNPCKLBW || m == ZYDIS_MNEMONIC_PUNPCKHBW) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            const int base_i = (m == ZYDIS_MNEMONIC_PUNPCKHBW) ? 8 : 0;
            o << "    { dfd::rt::XmmReg va = " << ds << ", vb = " << b << "; for (int i = 0; i < 8; ++i) { "
              << ds << ".u8[2*i] = va.u8[" << base_i << "+i]; " << ds << ".u8[2*i+1] = vb.u8[" << base_i << "+i]; } }\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_PUNPCKLWD || m == ZYDIS_MNEMONIC_PUNPCKHWD) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            const int base_i = (m == ZYDIS_MNEMONIC_PUNPCKHWD) ? 4 : 0;
            o << "    { dfd::rt::XmmReg va = " << ds << ", vb = " << b << "; for (int i = 0; i < 4; ++i) { "
              << ds << ".u16[2*i] = va.u16[" << base_i << "+i]; " << ds << ".u16[2*i+1] = vb.u16[" << base_i << "+i]; } }\n";
            return true;
        }

        // Conversoes para XMM
        if (m == ZYDIS_MNEMONIC_CVTSI2SS || m == ZYDIS_MNEMONIC_CVTSI2SD) {
            std::string iv = (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) ? gpr_read(ops[1].reg.value)
                           : ("dfd::rt::mem_r32(base, " + mem_ea(ops[1]) + ")");
            if (iv.empty()) return false;
            if (m == ZYDIS_MNEMONIC_CVTSI2SS) o << "    " << ds << ".f32[0] = static_cast<float>(static_cast<int32_t>(" << iv << "));\n";
            else                              o << "    " << ds << ".f64[0] = static_cast<double>(static_cast<int32_t>(" << iv << "));\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_CVTSS2SD) {
            std::string b = read_f32_scalar(ops[1]);
            if (b.empty()) return false;
            o << "    " << ds << ".f64[0] = static_cast<double>(" << b << ");\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_CVTSD2SS) {
            std::string b = read_f64_scalar(ops[1]);
            if (b.empty()) return false;
            o << "    " << ds << ".f32[0] = static_cast<float>(" << b << ");\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_CVTPS2PD) {
            std::string b = (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) ? read_xmm_128(ops[1]) : "";
            if (!b.empty()) {
                o << "    { dfd::rt::XmmReg vb = " << b << "; " << ds << ".f64[0]=vb.f32[0]; " << ds << ".f64[1]=vb.f32[1]; }\n";
                return true;
            } else if (ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                std::string ea = mem_ea(ops[1]);
                if (!ea.empty()) {
                    o << "    { uint32_t ea = " << ea << "; " << ds << ".f64[0]=dfd::rt::mem_rf32(base, ea); " << ds << ".f64[1]=dfd::rt::mem_rf32(base, ea+4u); }\n";
                    return true;
                }
            }
        }
        if (m == ZYDIS_MNEMONIC_CVTPD2PS) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            o << "    { dfd::rt::XmmReg vb = " << b << "; " << ds << " = {}; " << ds << ".f32[0]=static_cast<float>(vb.f64[0]); " << ds << ".f32[1]=static_cast<float>(vb.f64[1]); }\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_CVTDQ2PS) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            o << "    { dfd::rt::XmmReg vb = " << b << "; for (int i = 0; i < 4; ++i) " << ds << ".f32[i] = static_cast<float>(static_cast<int32_t>(vb.u32[i])); }\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_CVTDQ2PD) {
            std::string b = (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) ? read_xmm_128(ops[1]) : "";
            if (!b.empty()) {
                o << "    { dfd::rt::XmmReg vb = " << b << "; " << ds << ".f64[0]=static_cast<int32_t>(vb.u32[0]); " << ds << ".f64[1]=static_cast<int32_t>(vb.u32[1]); }\n";
                return true;
            } else if (ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                std::string ea = mem_ea(ops[1]);
                if (!ea.empty()) {
                    o << "    { uint32_t ea = " << ea << "; " << ds << ".f64[0]=static_cast<int32_t>(dfd::rt::mem_r32(base, ea)); " << ds << ".f64[1]=static_cast<int32_t>(dfd::rt::mem_r32(base, ea+4u)); }\n";
                    return true;
                }
            }
        }
        if (m == ZYDIS_MNEMONIC_CVTTPS2DQ || m == ZYDIS_MNEMONIC_CVTPS2DQ) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            const bool trunc = (m == ZYDIS_MNEMONIC_CVTTPS2DQ);
            o << "    { dfd::rt::XmmReg vb = " << b << "; for (int i = 0; i < 4; ++i) " << ds << ".u32[i] = static_cast<uint32_t>("
              << (trunc ? "dfd::rt::x86_cvttss2si(vb.f32[i])" : "dfd::rt::x86_cvtss2si(vb.f32[i], ctx.mxcsr)") << "); }\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_CVTTPD2DQ || m == ZYDIS_MNEMONIC_CVTPD2DQ) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            const bool trunc = (m == ZYDIS_MNEMONIC_CVTTPD2DQ);
            o << "    { dfd::rt::XmmReg vb = " << b << "; " << ds << " = {}; for (int i = 0; i < 2; ++i) " << ds << ".u32[i] = static_cast<uint32_t>("
              << (trunc ? "dfd::rt::x86_cvttsd2si(vb.f64[i])" : "dfd::rt::x86_cvtsd2si(vb.f64[i], ctx.mxcsr)") << "); }\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_CVTPI2PS) {
            std::string mmv = read_mm64(ops[1]);
            if (mmv.empty()) return false;
            o << "    { uint64_t mv = " << mmv << "; " << ds << ".f32[0]=static_cast<float>(static_cast<int32_t>(mv)); "
              << ds << ".f32[1]=static_cast<float>(static_cast<int32_t>(mv >> 32)); }\n";
            return true;
        }

        // SSE2 Inteiro empacotado 128-bit
        if (m == ZYDIS_MNEMONIC_PADDB || m == ZYDIS_MNEMONIC_PSUBB || m == ZYDIS_MNEMONIC_PADDUSB || m == ZYDIS_MNEMONIC_PSUBUSB ||
            m == ZYDIS_MNEMONIC_PADDSB || m == ZYDIS_MNEMONIC_PSUBSB || m == ZYDIS_MNEMONIC_PAVGB ||
            m == ZYDIS_MNEMONIC_PCMPEQB || m == ZYDIS_MNEMONIC_PCMPGTB || m == ZYDIS_MNEMONIC_PMINUB || m == ZYDIS_MNEMONIC_PMAXUB) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            o << "    { dfd::rt::XmmReg vb = " << b << "; for (int i = 0; i < 16; ++i) ";
            if (m == ZYDIS_MNEMONIC_PADDB)        o << ds << ".u8[i] = static_cast<uint8_t>(" << ds << ".u8[i] + vb.u8[i]);";
            else if (m == ZYDIS_MNEMONIC_PSUBB)   o << ds << ".u8[i] = static_cast<uint8_t>(" << ds << ".u8[i] - vb.u8[i]);";
            else if (m == ZYDIS_MNEMONIC_PADDUSB) o << ds << ".u8[i] = dfd::rt::sat_u8(int(" << ds << ".u8[i]) + int(vb.u8[i]));";
            else if (m == ZYDIS_MNEMONIC_PSUBUSB) o << ds << ".u8[i] = dfd::rt::sat_u8(int(" << ds << ".u8[i]) - int(vb.u8[i]));";
            else if (m == ZYDIS_MNEMONIC_PADDSB)  o << ds << ".u8[i] = static_cast<uint8_t>(dfd::rt::sat_s8(int(static_cast<int8_t>(" << ds << ".u8[i])) + int(static_cast<int8_t>(vb.u8[i]))));";
            else if (m == ZYDIS_MNEMONIC_PSUBSB)  o << ds << ".u8[i] = static_cast<uint8_t>(dfd::rt::sat_s8(int(static_cast<int8_t>(" << ds << ".u8[i])) - int(static_cast<int8_t>(vb.u8[i]))));";
            else if (m == ZYDIS_MNEMONIC_PAVGB)   o << ds << ".u8[i] = static_cast<uint8_t>((int(" << ds << ".u8[i]) + int(vb.u8[i]) + 1) >> 1);";
            else if (m == ZYDIS_MNEMONIC_PCMPEQB) o << ds << ".u8[i] = (" << ds << ".u8[i] == vb.u8[i]) ? 0xFFu : 0u;";
            else if (m == ZYDIS_MNEMONIC_PCMPGTB) o << ds << ".u8[i] = (static_cast<int8_t>(" << ds << ".u8[i]) > static_cast<int8_t>(vb.u8[i])) ? 0xFFu : 0u;";
            else if (m == ZYDIS_MNEMONIC_PMINUB)  o << ds << ".u8[i] = std::min(" << ds << ".u8[i], vb.u8[i]);";
            else if (m == ZYDIS_MNEMONIC_PMAXUB)  o << ds << ".u8[i] = std::max(" << ds << ".u8[i], vb.u8[i]);";
            o << " }\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_PADDW || m == ZYDIS_MNEMONIC_PSUBW || m == ZYDIS_MNEMONIC_PADDSW || m == ZYDIS_MNEMONIC_PSUBSW ||
            m == ZYDIS_MNEMONIC_PADDUSW || m == ZYDIS_MNEMONIC_PSUBUSW || m == ZYDIS_MNEMONIC_PMULLW || m == ZYDIS_MNEMONIC_PMULHW ||
            m == ZYDIS_MNEMONIC_PMULHUW || m == ZYDIS_MNEMONIC_PAVGW || m == ZYDIS_MNEMONIC_PCMPEQW || m == ZYDIS_MNEMONIC_PCMPGTW ||
            m == ZYDIS_MNEMONIC_PMINSW || m == ZYDIS_MNEMONIC_PMAXSW) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            o << "    { dfd::rt::XmmReg vb = " << b << "; for (int i = 0; i < 8; ++i) ";
            if (m == ZYDIS_MNEMONIC_PADDW)        o << ds << ".u16[i] = static_cast<uint16_t>(" << ds << ".u16[i] + vb.u16[i]);";
            else if (m == ZYDIS_MNEMONIC_PSUBW)   o << ds << ".u16[i] = static_cast<uint16_t>(" << ds << ".u16[i] - vb.u16[i]);";
            else if (m == ZYDIS_MNEMONIC_PADDSW)  o << ds << ".u16[i] = static_cast<uint16_t>(dfd::rt::sat_s16(int32_t(static_cast<int16_t>(" << ds << ".u16[i])) + int32_t(static_cast<int16_t>(vb.u16[i]))));";
            else if (m == ZYDIS_MNEMONIC_PSUBSW)  o << ds << ".u16[i] = static_cast<uint16_t>(dfd::rt::sat_s16(int32_t(static_cast<int16_t>(" << ds << ".u16[i])) - int32_t(static_cast<int16_t>(vb.u16[i]))));";
            else if (m == ZYDIS_MNEMONIC_PADDUSW) o << ds << ".u16[i] = dfd::rt::sat_u16(int32_t(" << ds << ".u16[i]) + int32_t(vb.u16[i]));";
            else if (m == ZYDIS_MNEMONIC_PSUBUSW) o << ds << ".u16[i] = dfd::rt::sat_u16(int32_t(" << ds << ".u16[i]) - int32_t(vb.u16[i]));";
            else if (m == ZYDIS_MNEMONIC_PMULLW)  o << ds << ".u16[i] = static_cast<uint16_t>(static_cast<int16_t>(" << ds << ".u16[i]) * static_cast<int16_t>(vb.u16[i]));";
            else if (m == ZYDIS_MNEMONIC_PMULHW)  o << ds << ".u16[i] = static_cast<uint16_t>((int32_t(static_cast<int16_t>(" << ds << ".u16[i])) * int32_t(static_cast<int16_t>(vb.u16[i]))) >> 16);";
            else if (m == ZYDIS_MNEMONIC_PMULHUW) o << ds << ".u16[i] = static_cast<uint16_t>((uint32_t(" << ds << ".u16[i]) * uint32_t(vb.u16[i])) >> 16);";
            else if (m == ZYDIS_MNEMONIC_PAVGW)   o << ds << ".u16[i] = static_cast<uint16_t>((uint32_t(" << ds << ".u16[i]) + uint32_t(vb.u16[i]) + 1u) >> 1);";
            else if (m == ZYDIS_MNEMONIC_PCMPEQW) o << ds << ".u16[i] = (" << ds << ".u16[i] == vb.u16[i]) ? 0xFFFFu : 0u;";
            else if (m == ZYDIS_MNEMONIC_PCMPGTW) o << ds << ".u16[i] = (static_cast<int16_t>(" << ds << ".u16[i]) > static_cast<int16_t>(vb.u16[i])) ? 0xFFFFu : 0u;";
            else if (m == ZYDIS_MNEMONIC_PMINSW)  o << ds << ".u16[i] = static_cast<uint16_t>(std::min(static_cast<int16_t>(" << ds << ".u16[i]), static_cast<int16_t>(vb.u16[i])));";
            else if (m == ZYDIS_MNEMONIC_PMAXSW)  o << ds << ".u16[i] = static_cast<uint16_t>(std::max(static_cast<int16_t>(" << ds << ".u16[i]), static_cast<int16_t>(vb.u16[i])));";
            o << " }\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_PADDD || m == ZYDIS_MNEMONIC_PSUBD || m == ZYDIS_MNEMONIC_PCMPEQD || m == ZYDIS_MNEMONIC_PCMPGTD) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            o << "    { dfd::rt::XmmReg vb = " << b << "; for (int i = 0; i < 4; ++i) ";
            if (m == ZYDIS_MNEMONIC_PADDD)        o << ds << ".u32[i] += vb.u32[i];";
            else if (m == ZYDIS_MNEMONIC_PSUBD)   o << ds << ".u32[i] -= vb.u32[i];";
            else if (m == ZYDIS_MNEMONIC_PCMPEQD) o << ds << ".u32[i] = (" << ds << ".u32[i] == vb.u32[i]) ? 0xFFFFFFFFu : 0u;";
            else if (m == ZYDIS_MNEMONIC_PCMPGTD) o << ds << ".u32[i] = (static_cast<int32_t>(" << ds << ".u32[i]) > static_cast<int32_t>(vb.u32[i])) ? 0xFFFFFFFFu : 0u;";
            o << " }\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_PADDQ || m == ZYDIS_MNEMONIC_PSUBQ || m == ZYDIS_MNEMONIC_PMULUDQ) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            o << "    { dfd::rt::XmmReg vb = " << b << "; for (int i = 0; i < 2; ++i) ";
            if (m == ZYDIS_MNEMONIC_PADDQ)      o << ds << ".u64[i] += vb.u64[i];";
            else if (m == ZYDIS_MNEMONIC_PSUBQ) o << ds << ".u64[i] -= vb.u64[i];";
            else                                o << ds << ".u64[i] = uint64_t(" << ds << ".u32[2*i]) * uint64_t(vb.u32[2*i]);";
            o << " }\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_PMADDWD) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            o << "    { dfd::rt::XmmReg va = " << ds << ", vb = " << b << "; for (int i = 0; i < 4; ++i) "
              << ds << ".u32[i] = static_cast<uint32_t>(int32_t(static_cast<int16_t>(va.u16[2*i]))*int32_t(static_cast<int16_t>(vb.u16[2*i])) + int32_t(static_cast<int16_t>(va.u16[2*i+1]))*int32_t(static_cast<int16_t>(vb.u16[2*i+1]))); }\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_PSADBW) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            o << "    { dfd::rt::XmmReg va = " << ds << ", vb = " << b << "; " << ds << " = {}; "
              << "uint32_t s0=0,s1=0; for(int i=0;i<8;++i){s0+=std::abs(int(va.u8[i])-int(vb.u8[i])); s1+=std::abs(int(va.u8[8+i])-int(vb.u8[8+i]));} "
              << ds << ".u16[0]=static_cast<uint16_t>(s0); " << ds << ".u16[4]=static_cast<uint16_t>(s1); }\n";
            return true;
        }
        if (m == ZYDIS_MNEMONIC_PACKUSWB || m == ZYDIS_MNEMONIC_PACKSSWB || m == ZYDIS_MNEMONIC_PACKSSDW) {
            std::string b = read_xmm_128(ops[1]);
            if (b.empty()) return false;
            o << "    { dfd::rt::XmmReg va = " << ds << ", vb = " << b << "; ";
            if (m == ZYDIS_MNEMONIC_PACKUSWB) {
                o << "for(int i=0;i<8;++i){ " << ds << ".u8[i]=dfd::rt::sat_u8(static_cast<int16_t>(va.u16[i])); " << ds << ".u8[8+i]=dfd::rt::sat_u8(static_cast<int16_t>(vb.u16[i])); }";
            } else if (m == ZYDIS_MNEMONIC_PACKSSWB) {
                o << "for(int i=0;i<8;++i){ " << ds << ".u8[i]=static_cast<uint8_t>(dfd::rt::sat_s8(static_cast<int16_t>(va.u16[i]))); " << ds << ".u8[8+i]=static_cast<uint8_t>(dfd::rt::sat_s8(static_cast<int16_t>(vb.u16[i]))); }";
            } else {
                o << "for(int i=0;i<4;++i){ " << ds << ".u16[i]=static_cast<uint16_t>(dfd::rt::sat_s16(static_cast<int32_t>(va.u32[i]))); " << ds << ".u16[4+i]=static_cast<uint16_t>(dfd::rt::sat_s16(static_cast<int32_t>(vb.u32[i]))); }";
            }
            o << " }\n";
            return true;
        }

        // Shifts empacotados SSE2 (PSLLW/D/Q/DQ, PSRLW/D/Q/DQ, PSRAW/D)
        if (m == ZYDIS_MNEMONIC_PSLLW || m == ZYDIS_MNEMONIC_PSRLW || m == ZYDIS_MNEMONIC_PSRAW ||
            m == ZYDIS_MNEMONIC_PSLLD || m == ZYDIS_MNEMONIC_PSRLD || m == ZYDIS_MNEMONIC_PSRAD ||
            m == ZYDIS_MNEMONIC_PSLLQ || m == ZYDIS_MNEMONIC_PSRLQ ||
            m == ZYDIS_MNEMONIC_PSLLDQ || m == ZYDIS_MNEMONIC_PSRLDQ) {
            std::string cnt_expr;
            if (ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                cnt_expr = std::to_string(ops[1].imm.value.u & 0xFFu) + "ULL";
            } else {
                std::string b = read_xmm_128(ops[1]);
                if (b.empty()) return false;
                cnt_expr = "(" + b + ").u64[0]";
            }
            if (m == ZYDIS_MNEMONIC_PSLLDQ || m == ZYDIS_MNEMONIC_PSRLDQ) {
                o << "    { uint64_t sh = " << cnt_expr << "; dfd::rt::XmmReg va = " << ds << "; " << ds << " = {}; "
                  << "if (sh < 16u) { for (uint64_t i = 0; i + sh < 16u; ++i) ";
                if (m == ZYDIS_MNEMONIC_PSLLDQ) o << ds << ".u8[i + sh] = va.u8[i];";
                else                            o << ds << ".u8[i] = va.u8[i + sh];";
                o << " } }\n";
                return true;
            }
            o << "    { uint64_t sh = " << cnt_expr << "; ";
            if (m == ZYDIS_MNEMONIC_PSLLW) o << "for(int i=0;i<8;++i) " << ds << ".u16[i] = (sh>=16u) ? 0u : static_cast<uint16_t>(" << ds << ".u16[i] << sh);";
            else if (m == ZYDIS_MNEMONIC_PSRLW) o << "for(int i=0;i<8;++i) " << ds << ".u16[i] = (sh>=16u) ? 0u : static_cast<uint16_t>(" << ds << ".u16[i] >> sh);";
            else if (m == ZYDIS_MNEMONIC_PSRAW) o << "for(int i=0;i<8;++i) " << ds << ".u16[i] = static_cast<uint16_t>(static_cast<int16_t>(" << ds << ".u16[i]) >> (sh>=16u ? 15u : sh));";
            else if (m == ZYDIS_MNEMONIC_PSLLD) o << "for(int i=0;i<4;++i) " << ds << ".u32[i] = (sh>=32u) ? 0u : (" << ds << ".u32[i] << sh);";
            else if (m == ZYDIS_MNEMONIC_PSRLD) o << "for(int i=0;i<4;++i) " << ds << ".u32[i] = (sh>=32u) ? 0u : (" << ds << ".u32[i] >> sh);";
            else if (m == ZYDIS_MNEMONIC_PSRAD) o << "for(int i=0;i<4;++i) " << ds << ".u32[i] = static_cast<uint32_t>(static_cast<int32_t>(" << ds << ".u32[i]) >> (sh>=32u ? 31u : sh));";
            else if (m == ZYDIS_MNEMONIC_PSLLQ) o << "for(int i=0;i<2;++i) " << ds << ".u64[i] = (sh>=64u) ? 0ULL : (" << ds << ".u64[i] << sh);";
            else if (m == ZYDIS_MNEMONIC_PSRLQ) o << "for(int i=0;i<2;++i) " << ds << ".u64[i] = (sh>=64u) ? 0ULL : (" << ds << ".u64[i] >> sh);";
            o << " }\n";
            return true;
        }

        // PINSRW (XMM)
        if (m == ZYDIS_MNEMONIC_PINSRW && n >= 3) {
            std::string v = (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) ? gpr_read(ops[1].reg.value)
                          : ("dfd::rt::mem_r16(base, " + mem_ea(ops[1]) + ")");
            if (!v.empty()) {
                o << "    " << ds << ".u16[" << (ops[2].imm.value.u & 7u) << "] = static_cast<uint16_t>(" << v << ");\n";
                return true;
            }
        }
    }

    // Conversoes SSE -> GPR (CVTTSS2SI, CVTSS2SI, CVTTSD2SI, CVTSD2SI) e PEXTRW
    if ((m == ZYDIS_MNEMONIC_CVTTSS2SI || m == ZYDIS_MNEMONIC_CVTSS2SI) && n >= 2) {
        std::string b = read_f32_scalar(ops[1]);
        std::string expr = (m == ZYDIS_MNEMONIC_CVTTSS2SI) ? ("dfd::rt::x86_cvttss2si(" + b + ")") : ("dfd::rt::x86_cvtss2si(" + b + ", ctx.mxcsr)");
        std::string w = b.empty() ? "" : gpr_write(ops[0].reg.value, expr);
        if (!w.empty()) { o << "    " << w << "\n"; return true; }
    }
    if ((m == ZYDIS_MNEMONIC_CVTTSD2SI || m == ZYDIS_MNEMONIC_CVTSD2SI) && n >= 2) {
        std::string b = read_f64_scalar(ops[1]);
        std::string expr = (m == ZYDIS_MNEMONIC_CVTTSD2SI) ? ("dfd::rt::x86_cvttsd2si(" + b + ")") : ("dfd::rt::x86_cvtsd2si(" + b + ", ctx.mxcsr)");
        std::string w = b.empty() ? "" : gpr_write(ops[0].reg.value, expr);
        if (!w.empty()) { o << "    " << w << "\n"; return true; }
    }
    if (m == ZYDIS_MNEMONIC_PEXTRW && n >= 3) {
        int sx = xmm_index(ops[1].reg.value);
        int sm = mm_index(ops[1].reg.value);
        std::string expr;
        if (sx >= 0) expr = "ctx.xmm[" + std::to_string(sx) + "].u16[" + std::to_string(ops[2].imm.value.u & 7u) + "]";
        else if (sm >= 0) expr = "static_cast<uint16_t>((dfd::rt::mmx_read(ctx.x87, " + std::to_string(sm) + "u) >> " + std::to_string((ops[2].imm.value.u & 3u) * 16u) + "u) & 0xFFFFu)";
        std::string w = expr.empty() ? "" : gpr_write(ops[0].reg.value, expr);
        if (!w.empty()) { o << "    " << w << "\n"; return true; }
    }

    // Operacoes MMX 64-bit (quando destino e MM0..MM7)
    if (n >= 2 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && mm_index(ops[0].reg.value) >= 0) {
        const int dm = mm_index(ops[0].reg.value);
        if (m == ZYDIS_MNEMONIC_CVTPS2PI || m == ZYDIS_MNEMONIC_CVTTPS2PI) {
            std::string b = (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) ? read_xmm_128(ops[1]) : "";
            const bool trunc = (m == ZYDIS_MNEMONIC_CVTTPS2PI);
            if (!b.empty()) {
                o << "    { dfd::rt::XmmReg vb = " << b << "; "
                  << "uint32_t lo = static_cast<uint32_t>(" << (trunc ? "dfd::rt::x86_cvttss2si(vb.f32[0])" : "dfd::rt::x86_cvtss2si(vb.f32[0], ctx.mxcsr)") << "); "
                  << "uint32_t hi = static_cast<uint32_t>(" << (trunc ? "dfd::rt::x86_cvttss2si(vb.f32[1])" : "dfd::rt::x86_cvtss2si(vb.f32[1], ctx.mxcsr)") << "); "
                  << "dfd::rt::mmx_write(ctx.x87, " << dm << "u, (uint64_t(hi) << 32) | lo); }\n";
                return true;
            } else if (ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                std::string ea = mem_ea(ops[1]);
                if (!ea.empty()) {
                    o << "    { uint32_t ea = " << ea << "; float f0 = dfd::rt::mem_rf32(base, ea), f1 = dfd::rt::mem_rf32(base, ea+4u); "
                      << "uint32_t lo = static_cast<uint32_t>(" << (trunc ? "dfd::rt::x86_cvttss2si(f0)" : "dfd::rt::x86_cvtss2si(f0, ctx.mxcsr)") << "); "
                      << "uint32_t hi = static_cast<uint32_t>(" << (trunc ? "dfd::rt::x86_cvttss2si(f1)" : "dfd::rt::x86_cvtss2si(f1, ctx.mxcsr)") << "); "
                      << "dfd::rt::mmx_write(ctx.x87, " << dm << "u, (uint64_t(hi) << 32) | lo); }\n";
                    return true;
                }
            }
        }
        if (m == ZYDIS_MNEMONIC_PSHUFW && n >= 3) {
            std::string b = read_mm64(ops[1]);
            if (!b.empty()) {
                o << "    dfd::rt::mmx_write(ctx.x87, " << dm << "u, dfd::rt::mmx_pshufw(" << b << ", " << static_cast<unsigned>(ops[2].imm.value.u & 0xFFu) << "u));\n";
                return true;
            }
        }
        if (m == ZYDIS_MNEMONIC_PINSRW && n >= 3) {
            std::string v = (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) ? gpr_read(ops[1].reg.value)
                          : ("dfd::rt::mem_r16(base, " + mem_ea(ops[1]) + ")");
            if (!v.empty()) {
                const unsigned shift = static_cast<unsigned>((ops[2].imm.value.u & 3u) * 16u);
                o << "    { uint64_t cur = dfd::rt::mmx_read(ctx.x87, " << dm << "u); cur &= ~(0xFFFFULL << " << shift << "u); "
                  << "cur |= (uint64_t(static_cast<uint16_t>(" << v << ")) << " << shift << "u); dfd::rt::mmx_write(ctx.x87, " << dm << "u, cur); }\n";
                return true;
            }
        }

        // Shifts MMX
        if (m == ZYDIS_MNEMONIC_PSLLW || m == ZYDIS_MNEMONIC_PSRLW || m == ZYDIS_MNEMONIC_PSRAW ||
            m == ZYDIS_MNEMONIC_PSLLD || m == ZYDIS_MNEMONIC_PSRLD || m == ZYDIS_MNEMONIC_PSRAD ||
            m == ZYDIS_MNEMONIC_PSLLQ || m == ZYDIS_MNEMONIC_PSRLQ) {
            std::string cnt = (ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) ? (std::to_string(ops[1].imm.value.u & 0xFFu) + "ULL") : read_mm64(ops[1]);
            if (cnt.empty()) return false;
            o << "    { dfd::rt::XmmReg tmp{}; tmp.u64[0] = dfd::rt::mmx_read(ctx.x87, " << dm << "u); uint64_t sh = " << cnt << "; ";
            if (m == ZYDIS_MNEMONIC_PSLLW) o << "for(int i=0;i<4;++i) tmp.u16[i]=(sh>=16u)?0u:static_cast<uint16_t>(tmp.u16[i]<<sh);";
            else if (m == ZYDIS_MNEMONIC_PSRLW) o << "for(int i=0;i<4;++i) tmp.u16[i]=(sh>=16u)?0u:static_cast<uint16_t>(tmp.u16[i]>>sh);";
            else if (m == ZYDIS_MNEMONIC_PSRAW) o << "for(int i=0;i<4;++i) tmp.u16[i]=static_cast<uint16_t>(static_cast<int16_t>(tmp.u16[i])>>(sh>=16u?15u:sh));";
            else if (m == ZYDIS_MNEMONIC_PSLLD) o << "for(int i=0;i<2;++i) tmp.u32[i]=(sh>=32u)?0u:(tmp.u32[i]<<sh);";
            else if (m == ZYDIS_MNEMONIC_PSRLD) o << "for(int i=0;i<2;++i) tmp.u32[i]=(sh>=32u)?0u:(tmp.u32[i]>>sh);";
            else if (m == ZYDIS_MNEMONIC_PSRAD) o << "for(int i=0;i<2;++i) tmp.u32[i]=static_cast<uint32_t>(static_cast<int32_t>(tmp.u32[i])>>(sh>=32u?31u:sh));";
            else if (m == ZYDIS_MNEMONIC_PSLLQ) o << "tmp.u64[0]=(sh>=64u)?0ULL:(tmp.u64[0]<<sh);";
            else if (m == ZYDIS_MNEMONIC_PSRLQ) o << "tmp.u64[0]=(sh>=64u)?0ULL:(tmp.u64[0]>>sh);";
            o << " dfd::rt::mmx_write(ctx.x87, " << dm << "u, tmp.u64[0]); }\n";
            return true;
        }

        // Operacoes binarias MMX genericas via XmmReg temporario de 64 bits
        std::string b64 = read_mm64(ops[1]);
        if (!b64.empty()) {
            o << "    { dfd::rt::XmmReg va{}, vb{}, vr{}; va.u64[0] = dfd::rt::mmx_read(ctx.x87, " << dm << "u); vb.u64[0] = " << b64 << "; ";
            bool ok = true;
            if (m == ZYDIS_MNEMONIC_PAND)       o << "vr.u64[0] = va.u64[0] & vb.u64[0];";
            else if (m == ZYDIS_MNEMONIC_PANDN) o << "vr.u64[0] = (~va.u64[0]) & vb.u64[0];";
            else if (m == ZYDIS_MNEMONIC_POR)   o << "vr.u64[0] = va.u64[0] | vb.u64[0];";
            else if (m == ZYDIS_MNEMONIC_PXOR)  o << "vr.u64[0] = va.u64[0] ^ vb.u64[0];";
            else if (m == ZYDIS_MNEMONIC_PADDB) o << "for(int i=0;i<8;++i) vr.u8[i]=uint8_t(va.u8[i]+vb.u8[i]);";
            else if (m == ZYDIS_MNEMONIC_PSUBB) o << "for(int i=0;i<8;++i) vr.u8[i]=uint8_t(va.u8[i]-vb.u8[i]);";
            else if (m == ZYDIS_MNEMONIC_PADDUSB) o << "for(int i=0;i<8;++i) vr.u8[i]=dfd::rt::sat_u8(int(va.u8[i])+int(vb.u8[i]));";
            else if (m == ZYDIS_MNEMONIC_PSUBUSB) o << "for(int i=0;i<8;++i) vr.u8[i]=dfd::rt::sat_u8(int(va.u8[i])-int(vb.u8[i]));";
            else if (m == ZYDIS_MNEMONIC_PADDSB)  o << "for(int i=0;i<8;++i) vr.u8[i]=uint8_t(dfd::rt::sat_s8(int(int8_t(va.u8[i]))+int(int8_t(vb.u8[i]))));";
            else if (m == ZYDIS_MNEMONIC_PSUBSB)  o << "for(int i=0;i<8;++i) vr.u8[i]=uint8_t(dfd::rt::sat_s8(int(int8_t(va.u8[i]))-int(int8_t(vb.u8[i]))));";
            else if (m == ZYDIS_MNEMONIC_PAVGB)   o << "for(int i=0;i<8;++i) vr.u8[i]=uint8_t((int(va.u8[i])+int(vb.u8[i])+1)>>1);";
            else if (m == ZYDIS_MNEMONIC_PADDW)   o << "for(int i=0;i<4;++i) vr.u16[i]=uint16_t(va.u16[i]+vb.u16[i]);";
            else if (m == ZYDIS_MNEMONIC_PSUBW)   o << "for(int i=0;i<4;++i) vr.u16[i]=uint16_t(va.u16[i]-vb.u16[i]);";
            else if (m == ZYDIS_MNEMONIC_PADDSW)  o << "for(int i=0;i<4;++i) vr.u16[i]=uint16_t(dfd::rt::sat_s16(int32_t(int16_t(va.u16[i]))+int32_t(int16_t(vb.u16[i]))));";
            else if (m == ZYDIS_MNEMONIC_PSUBSW)  o << "for(int i=0;i<4;++i) vr.u16[i]=uint16_t(dfd::rt::sat_s16(int32_t(int16_t(va.u16[i]))-int32_t(int16_t(vb.u16[i]))));";
            else if (m == ZYDIS_MNEMONIC_PADDUSW) o << "for(int i=0;i<4;++i) vr.u16[i]=dfd::rt::sat_u16(int32_t(va.u16[i])+int32_t(vb.u16[i]));";
            else if (m == ZYDIS_MNEMONIC_PSUBUSW) o << "for(int i=0;i<4;++i) vr.u16[i]=dfd::rt::sat_u16(int32_t(va.u16[i])-int32_t(vb.u16[i]));";
            else if (m == ZYDIS_MNEMONIC_PMULLW)  o << "for(int i=0;i<4;++i) vr.u16[i]=uint16_t(int16_t(va.u16[i])*int16_t(vb.u16[i]));";
            else if (m == ZYDIS_MNEMONIC_PMULHW)  o << "for(int i=0;i<4;++i) vr.u16[i]=uint16_t((int32_t(int16_t(va.u16[i]))*int32_t(int16_t(vb.u16[i])))>>16);";
            else if (m == ZYDIS_MNEMONIC_PMULHUW) o << "for(int i=0;i<4;++i) vr.u16[i]=uint16_t((uint32_t(va.u16[i])*uint32_t(vb.u16[i]))>>16);";
            else if (m == ZYDIS_MNEMONIC_PMADDWD) o << "for(int i=0;i<2;++i) vr.u32[i]=uint32_t(int32_t(int16_t(va.u16[2*i]))*int32_t(int16_t(vb.u16[2*i]))+int32_t(int16_t(va.u16[2*i+1]))*int32_t(int16_t(vb.u16[2*i+1])));";
            else if (m == ZYDIS_MNEMONIC_PADDD)   o << "for(int i=0;i<2;++i) vr.u32[i]=va.u32[i]+vb.u32[i];";
            else if (m == ZYDIS_MNEMONIC_PSUBD)   o << "for(int i=0;i<2;++i) vr.u32[i]=va.u32[i]-vb.u32[i];";
            else if (m == ZYDIS_MNEMONIC_PADDQ)   o << "vr.u64[0]=va.u64[0]+vb.u64[0];";
            else if (m == ZYDIS_MNEMONIC_PSUBQ)   o << "vr.u64[0]=va.u64[0]-vb.u64[0];";
            else if (m == ZYDIS_MNEMONIC_PMULUDQ) o << "vr.u64[0]=uint64_t(va.u32[0])*uint64_t(vb.u32[0]);";
            else if (m == ZYDIS_MNEMONIC_PCMPEQB) o << "for(int i=0;i<8;++i) vr.u8[i]=(va.u8[i]==vb.u8[i])?0xFFu:0u;";
            else if (m == ZYDIS_MNEMONIC_PCMPGTB) o << "for(int i=0;i<8;++i) vr.u8[i]=(int8_t(va.u8[i])>int8_t(vb.u8[i]))?0xFFu:0u;";
            else if (m == ZYDIS_MNEMONIC_PCMPEQW) o << "for(int i=0;i<4;++i) vr.u16[i]=(va.u16[i]==vb.u16[i])?0xFFFFu:0u;";
            else if (m == ZYDIS_MNEMONIC_PCMPGTW) o << "for(int i=0;i<4;++i) vr.u16[i]=(int16_t(va.u16[i])>int16_t(vb.u16[i]))?0xFFFFu:0u;";
            else if (m == ZYDIS_MNEMONIC_PCMPEQD) o << "for(int i=0;i<2;++i) vr.u32[i]=(va.u32[i]==vb.u32[i])?0xFFFFFFFFu:0u;";
            else if (m == ZYDIS_MNEMONIC_PCMPGTD) o << "for(int i=0;i<2;++i) vr.u32[i]=(int32_t(va.u32[i])>int32_t(vb.u32[i]))?0xFFFFFFFFu:0u;";
            else if (m == ZYDIS_MNEMONIC_PMINSW)  o << "for(int i=0;i<4;++i) vr.u16[i]=uint16_t(std::min(int16_t(va.u16[i]),int16_t(vb.u16[i])));";
            else if (m == ZYDIS_MNEMONIC_PMAXSW)  o << "for(int i=0;i<4;++i) vr.u16[i]=uint16_t(std::max(int16_t(va.u16[i]),int16_t(vb.u16[i])));";
            else if (m == ZYDIS_MNEMONIC_PUNPCKLBW) o << "for(int i=0;i<4;++i){vr.u8[2*i]=va.u8[i];vr.u8[2*i+1]=vb.u8[i];}";
            else if (m == ZYDIS_MNEMONIC_PUNPCKHBW) o << "for(int i=0;i<4;++i){vr.u8[2*i]=va.u8[4+i];vr.u8[2*i+1]=vb.u8[4+i];}";
            else if (m == ZYDIS_MNEMONIC_PUNPCKLWD) o << "for(int i=0;i<2;++i){vr.u16[2*i]=va.u16[i];vr.u16[2*i+1]=vb.u16[i];}";
            else if (m == ZYDIS_MNEMONIC_PUNPCKHWD) o << "for(int i=0;i<2;++i){vr.u16[2*i]=va.u16[2+i];vr.u16[2*i+1]=vb.u16[2+i];}";
            else if (m == ZYDIS_MNEMONIC_PUNPCKLDQ) o << "vr.u32[0]=va.u32[0]; vr.u32[1]=vb.u32[0];";
            else if (m == ZYDIS_MNEMONIC_PUNPCKHDQ) o << "vr.u32[0]=va.u32[1]; vr.u32[1]=vb.u32[1];";
            else if (m == ZYDIS_MNEMONIC_PACKUSWB)  o << "for(int i=0;i<4;++i){vr.u8[i]=dfd::rt::sat_u8(int16_t(va.u16[i])); vr.u8[4+i]=dfd::rt::sat_u8(int16_t(vb.u16[i]));}";
            else if (m == ZYDIS_MNEMONIC_PACKSSWB)  o << "for(int i=0;i<4;++i){vr.u8[i]=uint8_t(dfd::rt::sat_s8(int16_t(va.u16[i]))); vr.u8[4+i]=uint8_t(dfd::rt::sat_s8(int16_t(vb.u16[i])));}";
            else if (m == ZYDIS_MNEMONIC_PACKSSDW)  o << "for(int i=0;i<2;++i){vr.u16[i]=uint16_t(dfd::rt::sat_s16(int32_t(va.u32[i]))); vr.u16[2+i]=uint16_t(dfd::rt::sat_s16(int32_t(vb.u32[i])));}";
            else if (m == ZYDIS_MNEMONIC_PSADBW)    o << "uint32_t s=0; for(int i=0;i<8;++i) s+=std::abs(int(va.u8[i])-int(vb.u8[i])); vr.u16[0]=uint16_t(s);";
            else ok = false;

            if (ok) {
                o << " dfd::rt::mmx_write(ctx.x87, " << dm << "u, vr.u64[0]); }\n";
                return true;
            }
        }
    }

    return false;
}

} // namespace

bool try_emit_fp_simd(const ZydisDecodedInstruction& insn,
                      const ZydisDecodedOperand* ops,
                      uint32_t /*pc*/,
                      std::ostream& o) {
    if (try_emit_x87(insn, ops, o)) return true;
    if (try_emit_sse_mmx(insn, ops, o)) return true;
    return false;
}

} // namespace dfd
