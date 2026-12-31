// Executa cada funcao gerada com entradas fixas e grava o estado final (registradores, pilha x87, XMM e memoria escrita).
// Serve para comparar duas versoes do gerador sobre o mesmo executavel: compile este arquivo com cada uma e compare com
//   gen_state_dump <jogo.exe> <saida.bin> [vetores]      (uma vez por versao)
//   gen_state_dump --compare <a.bin> <b.bin>
// Cada execucao roda num processo filho: ponteiro invalido, laco sem fim e chamada ao sistema so descartam aquela entrada.
#include "dfd/rt/context.hpp"
#include "dfd/rt/guest_setjmp.hpp"
#include "dfd/rt/runtime.hpp"

#include <signal.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <thread>
#include <vector>

void dfd_register_generated_module(dfd::rt::Runtime& rt);

namespace {
using dfd::rt::GuestFunc;
using dfd::rt::X86Context;

struct Func {
    uint32_t va;
    GuestFunc fn;
};
std::vector<Func> g_funcs;

enum : uint32_t { kNotRun = 0, kOk = 1, kFault = 2, kTimeout = 3, kSystem = 4 };
struct Result {
    uint32_t va, status;
    uint64_t regs, x87, xmm, stack, heap, image;
    uint32_t eax, edx, esp, top;
};

constexpr uint32_t kHeap = 0x20000000u, kHeapSize = 0x100000u, kStack = 0x30000000u, kStackSize = 0x20000u;

uint64_t mix(uint64_t h, uint64_t v) {
    h = (h ^ v) * 0x9E3779B97F4A7C15ull;
    return h ^ (h >> 29);
}
uint64_t hash(const uint8_t* p, size_t n) {
    uint64_t h = 1;
    for (size_t i = 0; i + 8 <= n; i += 8) {
        uint64_t v;
        std::memcpy(&v, p + i, 8);
        h = mix(h, v);
    }
    return h;
}
uint32_t rnd(uint64_t& s) {
    s = s * 6364136223846793005ull + 1442695040888963407ull;
    return static_cast<uint32_t>(s >> 33);
}
// Ponteiro para o heap de teste, float pequeno ou inteiro pequeno.
uint32_t word(uint64_t& s) {
    const uint32_t kind = rnd(s) % 10u;
    if (kind < 6) return kHeap + ((rnd(s) % (kHeapSize - 0x4000u)) & ~15u);
    if (kind < 8) {
        const float f = static_cast<float>(static_cast<int>(rnd(s) % 2001u) - 1000) / 16.0f;
        uint32_t u;
        std::memcpy(&u, &f, 4);
        return u;
    }
    return rnd(s) % 9u;
}
[[noreturn]] void leave(int code) { _exit(code); }
}  // namespace

// O que o codigo gerado pede ao runtime.
namespace dfd::rt {
void Runtime::register_function(uint32_t va, GuestFunc fn) { g_funcs.push_back({va, fn}); }
void Runtime::register_imports(const ImportDescriptor*, size_t) {}
void Runtime::init_dispatch_table(uint32_t, uint32_t) {}
void guest_longjmp(X86Context&, uint8_t*) { leave(kSystem); }
jmp_buf& guest_setjmp_slot(X86Context&, uint8_t*, const void*) { leave(kSystem); }
}  // namespace dfd::rt
extern "C" {
DFD_PRESERVE_ALL void x86_kernel(X86Context&, uint8_t*, uint32_t) { leave(kSystem); }
void x86_trap(X86Context&, uint32_t, const char*) { leave(kSystem); }
void x86_icall(X86Context& ctx, uint8_t* base, uint32_t va) {
    auto it = std::lower_bound(g_funcs.begin(), g_funcs.end(), va, [](const Func& f, uint32_t v) { return f.va < v; });
    if (it == g_funcs.end() || it->va != va) leave(kFault);
    it->fn(ctx, base);
}
}

static int compare(const char* a, const char* b) {
    auto load = [](const char* p) {
        std::ifstream f(p, std::ios::binary);
        const std::vector<char> v((std::istreambuf_iterator<char>(f)), {});
        std::vector<Result> r(v.size() / sizeof(Result));
        std::memcpy(r.data(), v.data(), r.size() * sizeof(Result));
        return r;
    };
    const auto x = load(a), y = load(b);
    if (x.empty() || x.size() != y.size()) {
        std::printf("tamanhos diferentes: %zu e %zu\n", x.size(), y.size());
        return 2;
    }
    size_t both = 0, bad = 0, status = 0, counts[5]{};
    for (size_t i = 0; i < x.size(); ++i) {
        ++counts[x[i].status % 5u];
        if (x[i].status != y[i].status) {
            // Tempo esgotado depende da velocidade; o resto tem de coincidir.
            if (x[i].status != kTimeout && y[i].status != kTimeout && ++status <= 10) {
                std::printf("fim diferente em %08X: %u e %u\n", x[i].va, x[i].status, y[i].status);
            }
            continue;
        }
        if (x[i].status != kOk) continue;
        ++both;
        if (std::memcmp(&x[i], &y[i], sizeof(Result)) && ++bad <= 20) {
            std::printf("DIFERENTE %08X: regs %d x87 %d xmm %d pilha %d heap %d imagem %d (eax %08X/%08X edx %08X/%08X)\n",
                        x[i].va, x[i].regs != y[i].regs, x[i].x87 != y[i].x87, x[i].xmm != y[i].xmm,
                        x[i].stack != y[i].stack, x[i].heap != y[i].heap, x[i].image != y[i].image, x[i].eax, y[i].eax,
                        x[i].edx, y[i].edx);
        }
    }
    std::printf("entradas %zu: completas %zu, ponteiro invalido %zu, tempo %zu, sistema %zu\n", x.size(), counts[kOk],
                counts[kFault], counts[kTimeout], counts[kSystem]);
    std::printf("comparadas %zu, diferentes %zu, fim diferente %zu\n", both, bad, status);
    return bad || status ? 1 : 0;
}

int main(int argc, char** argv) {
    if (argc == 4 && !std::strcmp(argv[1], "--compare")) return compare(argv[2], argv[3]);
    if (argc < 3) return 2;
    const uint32_t vectors = argc > 3 ? static_cast<uint32_t>(std::atoi(argv[3])) : 2u;
    std::ifstream f(argv[1], std::ios::binary);
    const std::vector<uint8_t> pe((std::istreambuf_iterator<char>(f)), {});
    if (pe.size() < 0x400) {
        std::printf("executavel ilegivel: %s\n", argv[1]);
        return 2;
    }
    auto le = [&pe](size_t at) {
        uint32_t v;
        std::memcpy(&v, pe.data() + at, 4);
        return v;
    };
    void* reserved = mmap(nullptr, 1ull << 32, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (reserved == MAP_FAILED) return 2;
    auto* base = static_cast<uint8_t*>(reserved);
    const size_t nt = le(0x3C), sections = nt + 24 + (le(nt + 20) & 0xFFFFu);
    const uint32_t image = le(nt + 52), image_size = le(nt + 80);
    mprotect(base + image, image_size, PROT_READ | PROT_WRITE);
    std::memcpy(base + image, pe.data(), 0x400);
    uint32_t data_lo = ~0u, data_hi = 0;
    for (uint32_t i = 0; i < (le(nt + 6) & 0xFFFFu); ++i) {
        const size_t s = sections + i * 40u;
        const uint32_t va = le(s + 12), vsize = le(s + 8), raw = std::min(le(s + 16), vsize), at = le(s + 20);
        if (size_t(at) + raw <= pe.size()) std::memcpy(base + image + va, pe.data() + at, raw);
        if (le(s + 36) & 0x80000000u) {
            data_lo = std::min(data_lo, va);
            data_hi = std::max(data_hi, va + vsize);
        }
    }
    mprotect(base + kHeap, kHeapSize, PROT_READ | PROT_WRITE);
    mprotect(base + kStack, kStackSize, PROT_READ | PROT_WRITE);
    uint64_t seed = 47;
    for (uint32_t o = 0; o < kHeapSize; o += 4) {
        const uint32_t w = word(seed);
        std::memcpy(base + kHeap + o, &w, 4);
    }

    alignas(64) static char fake_runtime[sizeof(dfd::rt::Runtime)];
    dfd_register_generated_module(*reinterpret_cast<dfd::rt::Runtime*>(fake_runtime));
    std::sort(g_funcs.begin(), g_funcs.end(), [](const Func& a, const Func& b) { return a.va < b.va; });
    const size_t total = g_funcs.size() * vectors;
    void* shared = mmap(nullptr, total * sizeof(Result), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED) return 2;
    auto* out = static_cast<Result*>(shared);

    const unsigned workers = std::max(2u, std::thread::hardware_concurrency() * 2u / 3u);
    for (unsigned w = 0; w < workers; ++w) {
        if (fork()) continue;
        for (size_t i = w; i < total; i += workers) {
            const Func& fn = g_funcs[i / vectors];
            const pid_t pid = fork();
            if (pid < 0) continue;
            if (!pid) {
                static char alt[65536];
                stack_t ss{};
                ss.ss_sp = alt;
                ss.ss_size = sizeof(alt);
                sigaltstack(&ss, nullptr);
                struct sigaction sa{};
                sa.sa_flags = SA_ONSTACK;
                sa.sa_handler = [](int s) { _exit(s == SIGVTALRM ? kTimeout : kFault); };
                for (int s : {SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGABRT, SIGVTALRM}) sigaction(s, &sa, nullptr);
                itimerval tv{};
                tv.it_value.tv_usec = 60000;
                setitimer(ITIMER_VIRTUAL, &tv, nullptr);
                uint64_t s = fn.va * 2654435761ull + i % vectors * 977u;
                X86Context ctx{};
                ctx.eax = word(s);
                ctx.ecx = word(s);
                ctx.edx = word(s);
                ctx.ebx = word(s);
                ctx.esi = word(s);
                ctx.edi = word(s);
                ctx.ebp = kStack + kStackSize - 0x1000u;
                ctx.esp = kStack + kStackSize - 0x2000u;
                ctx.fs_base = kHeap;
                for (auto& x : ctx.xmm) {
                    for (auto& v : x.u32) v = word(s);
                }
                for (uint32_t a = 0; a < 0x1800u; a += 4) {
                    const uint32_t v = word(s);
                    std::memcpy(base + ctx.esp + a, &v, 4);
                }
                fn.fn(ctx, base);
                Result r{};
                r.va = fn.va;
                r.regs = mix(mix(mix(mix(mix(mix(1, ctx.ebx), ctx.esi), ctx.edi), ctx.ebp), ctx.eax), mix(ctx.ecx, ctx.edx));
                r.eax = ctx.eax;
                r.edx = ctx.edx;
                r.esp = ctx.esp;
                r.top = ctx.x87.top;
                r.x87 = mix(mix(1, ctx.x87.top), ctx.x87.cw);
                for (double v : ctx.x87.st) {
                    uint64_t u;
                    std::memcpy(&u, &v, 8);
                    r.x87 = mix(r.x87, v != v ? 1 : u);
                }
                r.xmm = hash(ctx.xmm[0].u8, sizeof(ctx.xmm));
                r.stack = hash(base + kStack, kStackSize);
                r.heap = hash(base + kHeap, kHeapSize);
                r.image = data_hi > data_lo ? hash(base + image + data_lo, data_hi - data_lo) : 0;
                r.status = kOk;
                out[i] = r;
                _exit(kOk);
            }
            int st = 0;
            waitpid(pid, &st, 0);
            if (out[i].status != kOk) {
                out[i].va = fn.va;
                out[i].status = WIFEXITED(st) ? static_cast<uint32_t>(WEXITSTATUS(st)) : kFault;
            }
        }
        _exit(0);
    }
    while (wait(nullptr) > 0) {
    }
    std::ofstream(argv[2], std::ios::binary)
        .write(reinterpret_cast<const char*>(out), static_cast<std::streamsize>(total * sizeof(Result)));
    std::printf("%zu funcoes, %u entradas cada\n", g_funcs.size(), vectors);
}
