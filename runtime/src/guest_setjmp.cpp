#include "dfd/rt/guest_setjmp.hpp"
#include "dfd/rt/ops.hpp"
#include "dfd/rt/runtime.hpp"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <unordered_map>

namespace dfd::rt {

namespace {

// _JUMP_BUFFER do MSVC para x86
constexpr uint32_t kEbp = 0x00, kEbx = 0x04, kEdi = 0x08, kEsi = 0x0C, kEsp = 0x10, kEip = 0x14, kRegistration = 0x18,
                   kCookie = 0x20, kUnwindFunc = 0x24;
constexpr uint32_t kCookieVc20 = 0x56433230u;

struct Saved {
    jmp_buf host;
    uintptr_t host_frame = 0;
    uint32_t guest_eip = 0;  // confere que o jmp_buf e o mesmo que o _setjmp3 preencheu
    X87State x87{};
    uint32_t fs_base = 0;
};

// Os nos do unordered_map nao mudam de lugar; o mesmo jmp_buf na pilha reaproveita a entrada.
std::unordered_map<uint32_t, Saved>& saved() {
    thread_local std::unordered_map<uint32_t, Saved> map;
    return map;
}

} // namespace

jmp_buf& guest_setjmp_slot(X86Context& ctx, uint8_t* base, const void* host_frame) {
    Saved& s = saved()[mem_r32(base, ctx.esp + 4u)];
    s.host_frame = reinterpret_cast<uintptr_t>(host_frame);
    s.guest_eip = mem_r32(base, ctx.esp);
    s.x87 = ctx.x87;
    s.fs_base = ctx.fs_base;
    return s.host;
}

void guest_longjmp(X86Context& ctx, uint8_t* base) {
    const uint32_t caller = mem_r32(base, ctx.esp);
    const uint32_t buf = mem_r32(base, ctx.esp + 4u);
    const uint32_t value = mem_r32(base, ctx.esp + 8u);
    const auto it = saved().find(buf);
    // A pilha do host cresce para baixo: quem fez o setjmp tem de estar acima desta funcao.
    const bool alive = it != saved().end() && it->second.guest_eip == mem_r32(base, buf + kEip) &&
                       it->second.host_frame > reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
    static std::atomic<uint32_t> logged{0};
    if (logged.fetch_add(1) < 32) {
        std::fprintf(stderr, "[DFD-LONGJMP] de 0x%08X para 0x%08X, valor %u%s\n", caller, mem_r32(base, buf + kEip), value,
                     alive ? "" : " (sem ponto salvo)");
    }
    if (!alive) return;
    if (mem_r32(base, buf + kCookie) == kCookieVc20) {
        if (const uint32_t unwind = mem_r32(base, buf + kUnwindFunc)) {
            ctx.esp -= 4u;
            mem_w32(base, ctx.esp, buf);
            ctx.esp -= 4u;
            mem_w32(base, ctx.esp, 0xDEAD0001u);
            Runtime::instance().dispatch_icall(ctx, base, unwind);
        }
    }
    Saved& s = it->second;
    ctx.fs_base = s.fs_base;
    mem_w32(base, ctx.fs_base, mem_r32(base, buf + kRegistration));  // cadeia SEH (fs:[0])
    ctx.x87 = s.x87;
    ctx.df = 0;
    ctx.ebp = mem_r32(base, buf + kEbp);
    ctx.ebx = mem_r32(base, buf + kEbx);
    ctx.edi = mem_r32(base, buf + kEdi);
    ctx.esi = mem_r32(base, buf + kEsi);
    ctx.esp = mem_r32(base, buf + kEsp) + 4u;  // o _setjmp3 guarda ESP apontando para o endereco de retorno
    ctx.eax = value ? value : 1u;
    ctx.eip_atual = mem_r32(base, buf + kEip);
    longjmp(s.host, 1);
}

} // namespace dfd::rt
