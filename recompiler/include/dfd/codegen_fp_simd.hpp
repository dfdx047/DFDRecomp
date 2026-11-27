#pragma once

#include <cstdint>
#include <ostream>
#include <string>

struct ZydisDecodedInstruction_;
struct ZydisDecodedOperand_;

namespace dfd {

// Emite codigo C++ para instrucoes x87, MMX, SSE, SSE2 e SSE3 basico.
// Retorna true se a instrucao foi traduzida; false se deve cair em x86_trap.
bool try_emit_fp_simd(const ::ZydisDecodedInstruction_& insn,
                      const ::ZydisDecodedOperand_* ops,
                      uint32_t pc,
                      std::ostream& o);

} // namespace dfd
