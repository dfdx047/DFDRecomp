#include "dfd/rt/win32_hle.hpp"
#include "dfd/rt/env.hpp"
#include "dfd/rt/kernel.hpp"
#include "dfd/rt/ops.hpp"

#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>

#if !defined(_WIN32)
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace dfd::rt {

namespace {

// Helpers de convencao stdcall x86-32:
// Na entrada de x86_kernel, [esp] = ret_va, [esp+4] = arg0, [esp+8] = arg1, ...
inline uint32_t stdcall_arg(const X86Context& ctx, const uint8_t* base, uint32_t idx) {
    return mem_r32(base, ctx.esp + 4u + idx * 4u);
}

inline void stdcall_ret(X86Context& ctx, const uint8_t* base, uint32_t retval, uint32_t num_args) {
    const uint32_t ret_va = mem_r32(base, ctx.esp);
    ctx.eax = retval;
    ctx.esp += 4u + num_args * 4u;
    ctx.eip_atual = ret_va;
}

inline void cdecl_ret(X86Context& ctx, const uint8_t* base, uint32_t retval) {
    const uint32_t ret_va = mem_r32(base, ctx.esp);
    ctx.eax = retval;
    ctx.esp += 4u;
    ctx.eip_atual = ret_va;
}

std::string read_guest_cstr(const uint8_t* base, uint32_t va, size_t max_len = 4096) {
    if (va == 0) return "";
    std::string s;
    for (size_t i = 0; i < max_len; ++i) {
        const char c = static_cast<char>(base[va + i]);
        if (c == '\0') break;
        s.push_back(c);
    }
    return s;
}

std::string read_guest_wstr_ascii(const uint8_t* base, uint32_t va, size_t max_len = 2048) {
    if (va == 0) return "";
    std::string s;
    for (size_t i = 0; i < max_len; ++i) {
        const uint16_t ch = mem_r16(base, va + static_cast<uint32_t>(i * 2));
        if (ch == 0) break;
        s.push_back(static_cast<char>(ch & 0x7Fu));
    }
    return s;
}

constexpr uint32_t kInvalidHandle = 0xFFFFFFFFu;
constexpr uint32_t kStdOutputHandle = 0xFFFFFFF5u; // (DWORD)-11
constexpr uint32_t kStdErrorHandle  = 0xFFFFFFF4u; // (DWORD)-12

// CriticalSection do guest: mapeia VA da CRITICAL_SECTION -> recursive_mutex do host
std::mutex g_cs_table_mtx;
std::unordered_map<uint32_t, std::unique_ptr<std::recursive_mutex>> g_cs_map;

std::recursive_mutex& get_or_create_cs(uint32_t cs_va) {
    std::lock_guard<std::mutex> lk(g_cs_table_mtx);
    auto& ptr = g_cs_map[cs_va];
    if (!ptr) ptr = std::make_unique<std::recursive_mutex>();
    return *ptr;
}

// ============================================================================
// kernel32.dll HLE
// ============================================================================

void k32_GetLastError(X86Context& ctx, uint8_t* base) {
    stdcall_ret(ctx, base, KernelState::get_last_error(), 0);
}
void k32_SetLastError(X86Context& ctx, uint8_t* base) {
    KernelState::set_last_error(stdcall_arg(ctx, base, 0));
    stdcall_ret(ctx, base, 0, 1);
}
void k32_ExitProcess(X86Context& ctx, uint8_t* base) {
    const uint32_t code = stdcall_arg(ctx, base, 0);
    KernelState::instance().request_exit(code);
    std::fprintf(stderr, "[DFD-K32] ExitProcess(%u)\n", code);
    stdcall_ret(ctx, base, 0, 1);
}
void k32_GetStdHandle(X86Context& ctx, uint8_t* base) {
    const uint32_t which = stdcall_arg(ctx, base, 0);
    stdcall_ret(ctx, base, which, 1);
}
void k32_GetCurrentThreadId(X86Context& ctx, uint8_t* base) {
    stdcall_ret(ctx, base, KernelState::current_thread_id(), 0);
}
void k32_GetCurrentProcessId(X86Context& ctx, uint8_t* base) {
    stdcall_ret(ctx, base, 0x1000u, 0);
}
void k32_GetCurrentProcess(X86Context& ctx, uint8_t* base) {
    stdcall_ret(ctx, base, 0xFFFFFFFFu, 0);
}
void k32_GetCurrentThread(X86Context& ctx, uint8_t* base) {
    stdcall_ret(ctx, base, 0xFFFFFFFEu, 0);
}
void k32_IsDebuggerPresent(X86Context& ctx, uint8_t* base) {
    stdcall_ret(ctx, base, 0u, 0);
}
void k32_OutputDebugStringA(X86Context& ctx, uint8_t* base) {
    const std::string s = read_guest_cstr(base, stdcall_arg(ctx, base, 0));
    std::fprintf(stderr, "[GUEST-DBG] %s", s.c_str());
    stdcall_ret(ctx, base, 0u, 1);
}

// Memoria & Heap
void k32_GetProcessHeap(X86Context& ctx, uint8_t* base) {
    stdcall_ret(ctx, base, KernelState::instance().process_heap_handle(), 0);
}
void k32_HeapCreate(X86Context& ctx, uint8_t* base) {
    stdcall_ret(ctx, base, KernelState::instance().process_heap_handle(), 3);
}
void k32_HeapDestroy(X86Context& ctx, uint8_t* base) {
    stdcall_ret(ctx, base, 1u, 1);
}
void k32_HeapAlloc(X86Context& ctx, uint8_t* base) {
    const uint32_t flags = stdcall_arg(ctx, base, 1);
    const uint32_t bytes = stdcall_arg(ctx, base, 2);
    const uint32_t ptr   = KernelState::instance().process_heap().alloc(bytes, (flags & 0x08u) != 0);
    stdcall_ret(ctx, base, ptr, 3);
}
void k32_HeapReAlloc(X86Context& ctx, uint8_t* base) {
    const uint32_t flags = stdcall_arg(ctx, base, 1);
    const uint32_t ptr   = stdcall_arg(ctx, base, 2);
    const uint32_t bytes = stdcall_arg(ctx, base, 3);
    const uint32_t np    = KernelState::instance().process_heap().realloc(ptr, bytes, (flags & 0x08u) != 0);
    stdcall_ret(ctx, base, np, 4);
}
void k32_HeapFree(X86Context& ctx, uint8_t* base) {
    const uint32_t ptr = stdcall_arg(ctx, base, 2);
    stdcall_ret(ctx, base, KernelState::instance().process_heap().free(ptr) ? 1u : 0u, 3);
}
void k32_HeapSize(X86Context& ctx, uint8_t* base) {
    const uint32_t ptr = stdcall_arg(ctx, base, 2);
    stdcall_ret(ctx, base, KernelState::instance().process_heap().block_size(ptr), 3);
}
void k32_VirtualAlloc(X86Context& ctx, uint8_t* base) {
    const uint32_t addr = stdcall_arg(ctx, base, 0);
    const uint32_t size = stdcall_arg(ctx, base, 1);
    const uint32_t out  = Runtime::instance().memory().alloc_virtual(addr, size);
    stdcall_ret(ctx, base, out, 4);
}
void k32_VirtualFree(X86Context& ctx, uint8_t* base) {
    stdcall_ret(ctx, base, 1u, 3);
}
void k32_VirtualProtect(X86Context& ctx, uint8_t* base) {
    const uint32_t old_ptr = stdcall_arg(ctx, base, 3);
    if (old_ptr) mem_w32(base, old_ptr, 0x04u); // PAGE_READWRITE
    stdcall_ret(ctx, base, 1u, 4);
}

// Tempo
void k32_GetTickCount(X86Context& ctx, uint8_t* base) {
    stdcall_ret(ctx, base, KernelState::tick_count_ms(), 0);
}
void k32_QueryPerformanceCounter(X86Context& ctx, uint8_t* base) {
    const uint32_t ptr = stdcall_arg(ctx, base, 0);
    if (ptr) mem_w64(base, ptr, KernelState::qpc_now());
    stdcall_ret(ctx, base, 1u, 1);
}
void k32_QueryPerformanceFrequency(X86Context& ctx, uint8_t* base) {
    const uint32_t ptr = stdcall_arg(ctx, base, 0);
    if (ptr) mem_w64(base, ptr, KernelState::qpc_freq());
    stdcall_ret(ctx, base, 1u, 1);
}
void k32_Sleep(X86Context& ctx, uint8_t* base) {
    const uint32_t ms = stdcall_arg(ctx, base, 0);
    if (ms == 0) std::this_thread::yield();
    else std::this_thread::sleep_for(std::chrono::milliseconds(ms));
    stdcall_ret(ctx, base, 0u, 1);
}
void k32_SleepEx(X86Context& ctx, uint8_t* base) {
    const uint32_t ms = stdcall_arg(ctx, base, 0);
    static thread_local int cnt = 0;
    if (++cnt == 1 && dfd::rt::RuntimeConfig::get().log_level >= 2) {
        std::fprintf(stderr, "[DFD-SLEEPEX] tid=%u ms=%u EIP=0x%08X\n",
                     KernelState::current_thread_id(), ms, ctx.eip_atual);
    }
    if (ms == 0) std::this_thread::yield();
    else std::this_thread::sleep_for(std::chrono::milliseconds(ms));
    stdcall_ret(ctx, base, 0u, 2);
}

// Sincronizacao e Threads
void k32_CreateEventA(X86Context& ctx, uint8_t* base) {
    const bool manual = stdcall_arg(ctx, base, 1) != 0;
    const bool init   = stdcall_arg(ctx, base, 2) != 0;
    const std::string name = read_guest_cstr(base, stdcall_arg(ctx, base, 3));
    stdcall_ret(ctx, base, KernelState::instance().create_event(manual, init, name), 4);
}
void k32_SetEvent(X86Context& ctx, uint8_t* base) {
    stdcall_ret(ctx, base, KernelState::instance().set_event(stdcall_arg(ctx, base, 0)) ? 1u : 0u, 1);
}
void k32_ResetEvent(X86Context& ctx, uint8_t* base) {
    stdcall_ret(ctx, base, KernelState::instance().reset_event(stdcall_arg(ctx, base, 0)) ? 1u : 0u, 1);
}
void k32_CreateMutexA(X86Context& ctx, uint8_t* base) {
    const bool owner = stdcall_arg(ctx, base, 1) != 0;
    const std::string name = read_guest_cstr(base, stdcall_arg(ctx, base, 2));
    stdcall_ret(ctx, base, KernelState::instance().create_mutex(owner, name), 3);
}
void k32_ReleaseMutex(X86Context& ctx, uint8_t* base) {
    stdcall_ret(ctx, base, KernelState::instance().release_mutex(stdcall_arg(ctx, base, 0)) ? 1u : 0u, 1);
}
void k32_CreateSemaphoreA(X86Context& ctx, uint8_t* base) {
    const int32_t init = static_cast<int32_t>(stdcall_arg(ctx, base, 1));
    const int32_t maxv = static_cast<int32_t>(stdcall_arg(ctx, base, 2));
    const std::string name = read_guest_cstr(base, stdcall_arg(ctx, base, 3));
    stdcall_ret(ctx, base, KernelState::instance().create_semaphore(init, maxv, name), 4);
}
void k32_ReleaseSemaphore(X86Context& ctx, uint8_t* base) {
    const uint32_t h = stdcall_arg(ctx, base, 0);
    const int32_t cnt = static_cast<int32_t>(stdcall_arg(ctx, base, 1));
    const uint32_t prev_ptr = stdcall_arg(ctx, base, 2);
    int32_t prev = 0;
    const bool ok = KernelState::instance().release_semaphore(h, cnt, &prev);
    if (ok && prev_ptr) mem_w32(base, prev_ptr, static_cast<uint32_t>(prev));
    stdcall_ret(ctx, base, ok ? 1u : 0u, 3);
}
void k32_WaitForSingleObject(X86Context& ctx, uint8_t* base) {
    const uint32_t h = stdcall_arg(ctx, base, 0);
    const uint32_t ms = stdcall_arg(ctx, base, 1);
    if (ms == 0xFFFFFFFFu) {
        uint32_t r = KernelState::instance().wait_for_single(h, 4000u);
        if (r == 0x00000102u) {
            std::fprintf(stderr, "[DFD-WAIT-4S] tid=%u h=0x%X EIP=0x%08X stack:",
                         KernelState::current_thread_id(), h, ctx.eip_atual);
            for (uint32_t off = 0; off < 0xC0u; off += 4u) {
                uint32_t v = mem_r32(base, ctx.esp + off);
                if (v >= 0x00401000u && v < 0x010CC000u) std::fprintf(stderr, " 0x%08X", v);
            }
            std::fprintf(stderr, "\n");
            r = KernelState::instance().wait_for_single(h, ms);
        }
        stdcall_ret(ctx, base, r, 2);
        return;
    }
    stdcall_ret(ctx, base, KernelState::instance().wait_for_single(h, ms), 2);
}
void k32_WaitForMultipleObjects(X86Context& ctx, uint8_t* base) {
    const uint32_t count = stdcall_arg(ctx, base, 0);
    const uint32_t arr_va = stdcall_arg(ctx, base, 1);
    const bool wait_all = stdcall_arg(ctx, base, 2) != 0;
    const uint32_t ms = stdcall_arg(ctx, base, 3);
    std::vector<uint32_t> hs;
    hs.reserve(count);
    for (uint32_t i = 0; i < count; ++i) hs.push_back(mem_r32(base, arr_va + i * 4u));
    stdcall_ret(ctx, base, KernelState::instance().wait_for_multiple(hs, wait_all, ms), 4);
}
void k32_CreateThread(X86Context& ctx, uint8_t* base) {
    const uint32_t stack_sz = stdcall_arg(ctx, base, 1);
    const uint32_t start_va = stdcall_arg(ctx, base, 2);
    const uint32_t param    = stdcall_arg(ctx, base, 3);
    const uint32_t flags    = stdcall_arg(ctx, base, 4);
    const uint32_t tid_ptr  = stdcall_arg(ctx, base, 5);
    uint32_t tid = 0;
    const uint32_t h = KernelState::instance().create_guest_thread(start_va, param, stack_sz, flags, &tid);
    if (tid_ptr) mem_w32(base, tid_ptr, tid);
    stdcall_ret(ctx, base, h, 6);
}
void k32_CloseHandle(X86Context& ctx, uint8_t* base) {
    const uint32_t h = stdcall_arg(ctx, base, 0);
    stdcall_ret(ctx, base, KernelState::instance().close_handle(h) ? 1u : 0u, 1);
}

// Critical sections
void k32_InitializeCriticalSection(X86Context& ctx, uint8_t* base) {
    (void)get_or_create_cs(stdcall_arg(ctx, base, 0));
    stdcall_ret(ctx, base, 0u, 1);
}
void k32_InitializeCriticalSectionAndSpinCount(X86Context& ctx, uint8_t* base) {
    (void)get_or_create_cs(stdcall_arg(ctx, base, 0));
    stdcall_ret(ctx, base, 1u, 2);
}
void k32_EnterCriticalSection(X86Context& ctx, uint8_t* base) {
    const uint32_t cs_va = stdcall_arg(ctx, base, 0);
    auto& mtx = get_or_create_cs(cs_va);
    if (!mtx.try_lock()) {
        auto t0 = std::chrono::steady_clock::now();
        bool logged = false;
        while (!mtx.try_lock()) {
            if (!logged && std::chrono::steady_clock::now() - t0 > std::chrono::seconds(3)) {
                logged = true;
                std::fprintf(stderr, "[DFD-CS-DEADLOCK] tid=%u cs=0x%08X EIP=0x%08X\n",
                             KernelState::current_thread_id(), cs_va, ctx.eip_atual);
            }
            std::this_thread::sleep_for(std::chrono::microseconds(200));
        }
    }
    stdcall_ret(ctx, base, 0u, 1);
}
void k32_TryEnterCriticalSection(X86Context& ctx, uint8_t* base) {
    const bool ok = get_or_create_cs(stdcall_arg(ctx, base, 0)).try_lock();
    stdcall_ret(ctx, base, ok ? 1u : 0u, 1);
}
void k32_LeaveCriticalSection(X86Context& ctx, uint8_t* base) {
    get_or_create_cs(stdcall_arg(ctx, base, 0)).unlock();
    stdcall_ret(ctx, base, 0u, 1);
}
void k32_DeleteCriticalSection(X86Context& ctx, uint8_t* base) {
    const uint32_t va = stdcall_arg(ctx, base, 0);
    std::lock_guard<std::mutex> lk(g_cs_table_mtx);
    g_cs_map.erase(va);
    stdcall_ret(ctx, base, 0u, 1);
}

// TLS
void k32_TlsAlloc(X86Context& ctx, uint8_t* base) { stdcall_ret(ctx, base, KernelState::instance().tls_alloc(), 0); }
void k32_TlsFree(X86Context& ctx, uint8_t* base)  { stdcall_ret(ctx, base, KernelState::instance().tls_free(stdcall_arg(ctx, base, 0)) ? 1u : 0u, 1); }
void k32_TlsGetValue(X86Context& ctx, uint8_t* base) { stdcall_ret(ctx, base, KernelState::instance().tls_get(stdcall_arg(ctx, base, 0)), 1); }
void k32_TlsSetValue(X86Context& ctx, uint8_t* base) {
    const bool ok = KernelState::instance().tls_set(stdcall_arg(ctx, base, 0), stdcall_arg(ctx, base, 1));
    stdcall_ret(ctx, base, ok ? 1u : 0u, 2);
}

// Arquivos (com redirecionamento C:\... -> DFD_GAME_DIR)
uint32_t open_guest_file_common(const std::string& win_path, uint32_t access, uint32_t disp) {
    const auto host_path = KernelState::instance().resolve_guest_path(win_path);
    int flags = 0;
    const bool want_r = (access & 0x80000000u) != 0;
    const bool want_w = (access & 0x40000000u) != 0;
    if (want_r && want_w) flags = O_RDWR;
    else if (want_w)      flags = O_WRONLY;
    else                  flags = O_RDONLY;

    if (disp == 1u)      flags |= O_CREAT | O_EXCL;  // CREATE_NEW
    else if (disp == 2u) flags |= O_CREAT | O_TRUNC; // CREATE_ALWAYS
    else if (disp == 4u) flags |= O_CREAT;           // OPEN_ALWAYS
    else if (disp == 5u) flags |= O_TRUNC;           // TRUNCATE_EXISTING

    if (want_w && host_path.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(host_path.parent_path(), ec);
    }

#if !defined(_WIN32)
    int fd = ::open(host_path.c_str(), flags, 0644);
    if (fd < 0 && errno == EISDIR) {
        fd = ::open(host_path.c_str(), O_RDONLY);
    }
    if (fd < 0) {
        KernelState::set_last_error(2u); // ERROR_FILE_NOT_FOUND
        return kInvalidHandle;
    }
    auto obj = std::make_shared<KernelObject>();
    obj->kind      = HandleKind::File;
    obj->fd        = fd;
    obj->file_path = host_path;
    KernelState::set_last_error(0u);
    return KernelState::instance().add_object(std::move(obj));
#else
    (void)flags;
    return kInvalidHandle;
#endif
}

void k32_CreateFileA(X86Context& ctx, uint8_t* base) {
    const std::string name = read_guest_cstr(base, stdcall_arg(ctx, base, 0));
    const uint32_t access  = stdcall_arg(ctx, base, 1);
    const uint32_t disp    = stdcall_arg(ctx, base, 4);
    stdcall_ret(ctx, base, open_guest_file_common(name, access, disp), 7);
}
void k32_CreateFileW(X86Context& ctx, uint8_t* base) {
    const std::string name = read_guest_wstr_ascii(base, stdcall_arg(ctx, base, 0));
    const uint32_t access  = stdcall_arg(ctx, base, 1);
    const uint32_t disp    = stdcall_arg(ctx, base, 4);
    stdcall_ret(ctx, base, open_guest_file_common(name, access, disp), 7);
}
void k32_ReadFile(X86Context& ctx, uint8_t* base) {
    const uint32_t h       = stdcall_arg(ctx, base, 0);
    const uint32_t buf_va  = stdcall_arg(ctx, base, 1);
    const uint32_t nbytes  = stdcall_arg(ctx, base, 2);
    const uint32_t read_p  = stdcall_arg(ctx, base, 3);
    const uint32_t ov_va   = stdcall_arg(ctx, base, 4);
    auto obj = KernelState::instance().get_object(h);
    if (!obj || obj->kind != HandleKind::File || obj->fd < 0) {
        stdcall_ret(ctx, base, 0u, 5);
        return;
    }
#if !defined(_WIN32)
    ssize_t r = 0;
    if (ov_va) {
        const uint64_t off_lo = mem_r32(base, ov_va + 8u);
        const uint64_t off_hi = mem_r32(base, ov_va + 12u);
        const off_t off = static_cast<off_t>((off_hi << 32) | off_lo);
        r = ::pread(obj->fd, base + buf_va, nbytes, off);
        if (r < 0) { stdcall_ret(ctx, base, 0u, 5); return; }
        mem_w32(base, ov_va + 0u, 0u);
        mem_w32(base, ov_va + 4u, static_cast<uint32_t>(r));
        const uint32_t hev = mem_r32(base, ov_va + 16u);
        if (hev) KernelState::instance().set_event(hev);
    } else {
        r = ::read(obj->fd, base + buf_va, nbytes);
        if (r < 0) { stdcall_ret(ctx, base, 0u, 5); return; }
    }
    if (read_p) mem_w32(base, read_p, static_cast<uint32_t>(r));
    static std::atomic<uint32_t> g_rf_cnt{0};
    uint32_t rc = g_rf_cnt.fetch_add(1, std::memory_order_relaxed);
    if (rc >= 8 && rc < 45 && dfd::rt::RuntimeConfig::get().log_level >= 2) {
        uint32_t d0 = (r >= 4) ? mem_r32(base, buf_va) : 0;
        uint32_t d1 = (r >= 8) ? mem_r32(base, buf_va + 4u) : 0;
        long long pos = ov_va ? static_cast<long long>((static_cast<uint64_t>(mem_r32(base, ov_va + 12u)) << 32) | mem_r32(base, ov_va + 8u))
                              : static_cast<long long>(::lseek(obj->fd, 0, SEEK_CUR) - r);
        std::fprintf(stderr, "[DFD-READ #%u] tid=%u file=\"%s\" ov=0x%X off=%lld nbytes=%u -> r=%zd head=%08X %08X eip=0x%08X\n",
                     rc, KernelState::current_thread_id(), obj->file_path.filename().c_str(), ov_va, pos, nbytes, r, d0, d1, ctx.eip_atual);
    }
    KernelState::set_last_error(0u);
    stdcall_ret(ctx, base, 1u, 5);
#else
    (void)ov_va;
    stdcall_ret(ctx, base, 0u, 5);
#endif
}
void k32_WriteFile(X86Context& ctx, uint8_t* base) {
    const uint32_t h       = stdcall_arg(ctx, base, 0);
    const uint32_t buf_va  = stdcall_arg(ctx, base, 1);
    const uint32_t nbytes  = stdcall_arg(ctx, base, 2);
    const uint32_t writ_p  = stdcall_arg(ctx, base, 3);
    const uint32_t ov_va   = stdcall_arg(ctx, base, 4);
    if (h == kStdOutputHandle || h == kStdErrorHandle) {
        FILE* out = (h == kStdOutputHandle) ? stdout : stderr;
        const size_t w = std::fwrite(base + buf_va, 1, nbytes, out);
        std::fflush(out);
        if (writ_p) mem_w32(base, writ_p, static_cast<uint32_t>(w));
        stdcall_ret(ctx, base, 1u, 5);
        return;
    }
    auto obj = KernelState::instance().get_object(h);
    if (!obj || obj->kind != HandleKind::File || obj->fd < 0) {
        stdcall_ret(ctx, base, 0u, 5);
        return;
    }
#if !defined(_WIN32)
    ssize_t w = 0;
    if (ov_va) {
        const uint64_t off_lo = mem_r32(base, ov_va + 8u);
        const uint64_t off_hi = mem_r32(base, ov_va + 12u);
        const off_t off = static_cast<off_t>((off_hi << 32) | off_lo);
        w = ::pwrite(obj->fd, base + buf_va, nbytes, off);
        if (w < 0) { stdcall_ret(ctx, base, 0u, 5); return; }
        mem_w32(base, ov_va + 0u, 0u);
        mem_w32(base, ov_va + 4u, static_cast<uint32_t>(w));
        const uint32_t hev = mem_r32(base, ov_va + 16u);
        if (hev) KernelState::instance().set_event(hev);
    } else {
        w = ::write(obj->fd, base + buf_va, nbytes);
        if (w < 0) { stdcall_ret(ctx, base, 0u, 5); return; }
    }
    if (writ_p) mem_w32(base, writ_p, static_cast<uint32_t>(w));
    KernelState::set_last_error(0u);
    stdcall_ret(ctx, base, 1u, 5);
#else
    (void)ov_va;
    stdcall_ret(ctx, base, 0u, 5);
#endif
}
void k32_SetFilePointer(X86Context& ctx, uint8_t* base) {
    const uint32_t h      = stdcall_arg(ctx, base, 0);
    const int32_t  dist   = static_cast<int32_t>(stdcall_arg(ctx, base, 1));
    const uint32_t hi_ptr = stdcall_arg(ctx, base, 2);
    const uint32_t method = stdcall_arg(ctx, base, 3);
    auto obj = KernelState::instance().get_object(h);
    if (!obj || obj->kind != HandleKind::File || obj->fd < 0) {
        stdcall_ret(ctx, base, 0xFFFFFFFFu, 4);
        return;
    }
#if !defined(_WIN32)
    int64_t off64 = dist;
    if (hi_ptr) {
        const int32_t hi = static_cast<int32_t>(mem_r32(base, hi_ptr));
        off64 = (static_cast<int64_t>(hi) << 32) | static_cast<uint32_t>(dist);
    }
    int whence = (method == 1u) ? SEEK_CUR : (method == 2u ? SEEK_END : SEEK_SET);
    off_t res = ::lseek(obj->fd, off64, whence);
    if (res < 0) { stdcall_ret(ctx, base, 0xFFFFFFFFu, 4); return; }
    if (hi_ptr) mem_w32(base, hi_ptr, static_cast<uint32_t>(static_cast<uint64_t>(res) >> 32));
    stdcall_ret(ctx, base, static_cast<uint32_t>(res), 4);
#else
    stdcall_ret(ctx, base, 0xFFFFFFFFu, 4);
#endif
}
void k32_GetFileSize(X86Context& ctx, uint8_t* base) {
    const uint32_t h = stdcall_arg(ctx, base, 0);
    const uint32_t hi_ptr = stdcall_arg(ctx, base, 1);
    auto obj = KernelState::instance().get_object(h);
    if (!obj || obj->kind != HandleKind::File || obj->fd < 0) {
        stdcall_ret(ctx, base, 0xFFFFFFFFu, 2);
        return;
    }
#if !defined(_WIN32)
    struct stat st{};
    if (::fstat(obj->fd, &st) != 0) { stdcall_ret(ctx, base, 0xFFFFFFFFu, 2); return; }
    if (hi_ptr) mem_w32(base, hi_ptr, static_cast<uint32_t>(static_cast<uint64_t>(st.st_size) >> 32));
    stdcall_ret(ctx, base, static_cast<uint32_t>(st.st_size), 2);
#else
    stdcall_ret(ctx, base, 0xFFFFFFFFu, 2);
#endif
}
void k32_SetCurrentDirectoryA(X86Context& ctx, uint8_t* base) {
    const std::string p = read_guest_cstr(base, stdcall_arg(ctx, base, 0));
    auto resolved = KernelState::instance().resolve_guest_path(p);
    if (std::filesystem::is_directory(resolved)) {
        KernelState::instance().set_current_dir(resolved);
        stdcall_ret(ctx, base, 1u, 1);
    } else {
        KernelState::set_last_error(3u);
        stdcall_ret(ctx, base, 0u, 1);
    }
}

// winmm.dll HLE
void winmm_timeGetTime(X86Context& ctx, uint8_t* base) {
    stdcall_ret(ctx, base, KernelState::tick_count_ms(), 0);
}
void winmm_timeBeginEndPeriod(X86Context& ctx, uint8_t* base) {
    stdcall_ret(ctx, base, 0u, 1); // TIMERR_NOERROR
}

// xinput1_3.dll HLE (retorna controle conectado vazio por padrao; Fase 6 liga ao SDL3/Android gamepad)
void xinput_GetState(X86Context& ctx, uint8_t* base) {
    const uint32_t idx = stdcall_arg(ctx, base, 0);
    const uint32_t ptr = stdcall_arg(ctx, base, 1);
    if (idx == 0 && ptr != 0) {
        std::memset(base + ptr, 0, 16);
        stdcall_ret(ctx, base, 0u, 2); // ERROR_SUCCESS
    } else {
        stdcall_ret(ctx, base, 1167u, 2); // ERROR_DEVICE_NOT_CONNECTED
    }
}
void xinput_SetState(X86Context& ctx, uint8_t* base) {
    stdcall_ret(ctx, base, 0u, 2);
}

// msvcrt.dll HLE basico (para binarios que linkam msvcrt dinamicamente)
void msvcrt_malloc(X86Context& ctx, uint8_t* base) {
    const uint32_t sz = stdcall_arg(ctx, base, 0);
    cdecl_ret(ctx, base, KernelState::instance().process_heap().alloc(sz, false));
}
void msvcrt_free(X86Context& ctx, uint8_t* base) {
    KernelState::instance().process_heap().free(stdcall_arg(ctx, base, 0));
    cdecl_ret(ctx, base, 0u);
}

} // namespace

void register_win32_hle_apis(Runtime& rt) {
    // kernel32.dll
    rt.register_api("kernel32.dll", "GetLastError", k32_GetLastError);
    rt.register_api("kernel32.dll", "SetLastError", k32_SetLastError);
    rt.register_api("kernel32.dll", "ExitProcess", k32_ExitProcess);
    rt.register_api("kernel32.dll", "GetStdHandle", k32_GetStdHandle);
    rt.register_api("kernel32.dll", "GetCurrentThreadId", k32_GetCurrentThreadId);
    rt.register_api("kernel32.dll", "GetCurrentProcessId", k32_GetCurrentProcessId);
    rt.register_api("kernel32.dll", "GetCurrentProcess", k32_GetCurrentProcess);
    rt.register_api("kernel32.dll", "GetCurrentThread", k32_GetCurrentThread);
    rt.register_api("kernel32.dll", "IsDebuggerPresent", k32_IsDebuggerPresent);
    rt.register_api("kernel32.dll", "OutputDebugStringA", k32_OutputDebugStringA);

    rt.register_api("kernel32.dll", "GetProcessHeap", k32_GetProcessHeap);
    rt.register_api("kernel32.dll", "HeapCreate", k32_HeapCreate);
    rt.register_api("kernel32.dll", "HeapDestroy", k32_HeapDestroy);
    rt.register_api("kernel32.dll", "HeapAlloc", k32_HeapAlloc);
    rt.register_api("kernel32.dll", "HeapReAlloc", k32_HeapReAlloc);
    rt.register_api("kernel32.dll", "HeapFree", k32_HeapFree);
    rt.register_api("kernel32.dll", "HeapSize", k32_HeapSize);
    rt.register_api("kernel32.dll", "VirtualAlloc", k32_VirtualAlloc);
    rt.register_api("kernel32.dll", "VirtualFree", k32_VirtualFree);
    rt.register_api("kernel32.dll", "VirtualProtect", k32_VirtualProtect);

    rt.register_api("kernel32.dll", "GetTickCount", k32_GetTickCount);
    rt.register_api("kernel32.dll", "QueryPerformanceCounter", k32_QueryPerformanceCounter);
    rt.register_api("kernel32.dll", "QueryPerformanceFrequency", k32_QueryPerformanceFrequency);
    rt.register_api("kernel32.dll", "Sleep", k32_Sleep);
    rt.register_api("kernel32.dll", "SleepEx", k32_SleepEx);

    rt.register_api("kernel32.dll", "CreateEventA", k32_CreateEventA);
    rt.register_api("kernel32.dll", "SetEvent", k32_SetEvent);
    rt.register_api("kernel32.dll", "ResetEvent", k32_ResetEvent);
    rt.register_api("kernel32.dll", "CreateMutexA", k32_CreateMutexA);
    rt.register_api("kernel32.dll", "ReleaseMutex", k32_ReleaseMutex);
    rt.register_api("kernel32.dll", "CreateSemaphoreA", k32_CreateSemaphoreA);
    rt.register_api("kernel32.dll", "ReleaseSemaphore", k32_ReleaseSemaphore);
    rt.register_api("kernel32.dll", "WaitForSingleObject", k32_WaitForSingleObject);
    rt.register_api("kernel32.dll", "WaitForMultipleObjects", k32_WaitForMultipleObjects);
    rt.register_api("kernel32.dll", "CreateThread", k32_CreateThread);
    rt.register_api("kernel32.dll", "CloseHandle", k32_CloseHandle);

    rt.register_api("kernel32.dll", "InitializeCriticalSection", k32_InitializeCriticalSection);
    rt.register_api("kernel32.dll", "InitializeCriticalSectionAndSpinCount", k32_InitializeCriticalSectionAndSpinCount);
    rt.register_api("kernel32.dll", "EnterCriticalSection", k32_EnterCriticalSection);
    rt.register_api("kernel32.dll", "TryEnterCriticalSection", k32_TryEnterCriticalSection);
    rt.register_api("kernel32.dll", "LeaveCriticalSection", k32_LeaveCriticalSection);
    rt.register_api("kernel32.dll", "DeleteCriticalSection", k32_DeleteCriticalSection);

    rt.register_api("kernel32.dll", "TlsAlloc", k32_TlsAlloc);
    rt.register_api("kernel32.dll", "TlsFree", k32_TlsFree);
    rt.register_api("kernel32.dll", "TlsGetValue", k32_TlsGetValue);
    rt.register_api("kernel32.dll", "TlsSetValue", k32_TlsSetValue);

    rt.register_api("kernel32.dll", "CreateFileA", k32_CreateFileA);
    rt.register_api("kernel32.dll", "CreateFileW", k32_CreateFileW);
    rt.register_api("kernel32.dll", "ReadFile", k32_ReadFile);
    rt.register_api("kernel32.dll", "WriteFile", k32_WriteFile);
    rt.register_api("kernel32.dll", "SetFilePointer", k32_SetFilePointer);
    rt.register_api("kernel32.dll", "GetFileSize", k32_GetFileSize);
    rt.register_api("kernel32.dll", "SetCurrentDirectoryA", k32_SetCurrentDirectoryA);

    // winmm.dll
    rt.register_api("winmm.dll", "timeGetTime", winmm_timeGetTime);
    rt.register_api("winmm.dll", "timeBeginPeriod", winmm_timeBeginEndPeriod);
    rt.register_api("winmm.dll", "timeEndPeriod", winmm_timeBeginEndPeriod);

    // xinput1_3.dll (por nome e por ordinal 2/3 usados pelo MGR PC!)
    rt.register_api("xinput1_3.dll", "XInputGetState", xinput_GetState);
    rt.register_api("xinput1_3.dll", "XInputSetState", xinput_SetState);
    rt.register_api_ordinal("xinput1_3.dll", 2, xinput_GetState);
    rt.register_api_ordinal("xinput1_3.dll", 3, xinput_SetState);

    // msvcrt.dll
    rt.register_api("msvcrt.dll", "malloc", msvcrt_malloc);
    rt.register_api("msvcrt.dll", "free", msvcrt_free);
}

} // namespace dfd::rt
