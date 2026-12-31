#include "dfd/rt/kernel.hpp"
#include "dfd/rt/env.hpp"
#include "dfd/rt/ops.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>

#if !defined(_WIN32)
#include <unistd.h>
#endif

namespace dfd::rt {

namespace {

thread_local uint32_t tl_tid = 1u;
thread_local uint32_t tl_last_error = 0u;
thread_local std::vector<uint32_t> tl_tls_values;

const auto g_start_time = std::chrono::steady_clock::now();

constexpr uint32_t kWaitObject0  = 0x00000000u;
constexpr uint32_t kWaitTimeout  = 0x00000102u;
constexpr uint32_t kWaitFailed   = 0xFFFFFFFFu;
constexpr uint32_t kInfinite     = 0xFFFFFFFFu;

} // namespace

KernelObject::~KernelObject() {
    if (host_thread.joinable()) {
        host_thread.detach();
    }
#if !defined(_WIN32)
    if (fd >= 0 && fd > 2) {
        ::close(fd);
        fd = -1;
    }
#endif
}

KernelState& KernelState::instance() {
    static KernelState k;
    return k;
}

bool KernelState::init(GuestMemory& mem, uint32_t image_base) {
    mem_ = &mem;
    image_base_ = image_base;
    exit_requested_.store(false);
    exit_code_.store(0u);
    tl_tid = 1u;
    tl_last_error = 0u;
    tl_tls_values.clear();

    {
        std::lock_guard<std::mutex> lk(dir_mtx_);
        current_dir_ = RuntimeConfig::get().game_dir;
    }

    // Reserva 512 MB de heap guest na faixa 0x20000000..0x40000000 (acima da imagem PE e abaixo das pilhas)
    return heap_.init(mem, 0x20000000u, 0x20000000u);
}

void KernelState::shutdown() {
    std::lock_guard<std::mutex> lk(obj_mtx_);
    objects_.clear();
    named_objects_.clear();
}

void KernelState::set_current_dir(const std::filesystem::path& dir) {
    std::lock_guard<std::mutex> lk(dir_mtx_);
    current_dir_ = dir;
}

std::filesystem::path KernelState::current_dir() const {
    std::lock_guard<std::mutex> lk(dir_mtx_);
    return current_dir_;
}

std::filesystem::path KernelState::resolve_guest_path(const std::string& win_path) const {
    const std::filesystem::path p = map_guest_path(win_path);
    return path_filter_ ? path_filter_(p) : p;
}

std::filesystem::path KernelState::map_guest_path(const std::string& win_path) const {
    std::string p = win_path;
    std::replace(p.begin(), p.end(), '\\', '/');

    // Remove prefixo UNC longo "\\?\" -> "//?/"
    if (p.rfind("//?/", 0) == 0) {
        p = p.substr(4);
    }

    const auto& cfg = RuntimeConfig::get();

    // Redireciona caminhos "C:/Users/.../Documents/..." para save_dir
    std::string lower = p;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (auto pos = lower.find("documents/"); pos != std::string::npos) {
        return cfg.save_dir / p.substr(pos + 10);
    }

    // Remove letra de drive Windows ("C:/..." ou "D:/...") e redireciona para a pasta do jogo
    if (p.size() >= 2 && std::isalpha(static_cast<unsigned char>(p[0])) && p[1] == ':') {
        p = p.substr(2);
        while (!p.empty() && p[0] == '/') p.erase(p.begin());
        return cfg.game_dir / p;
    }

    if (!p.empty() && p[0] == '/') {
        if (p.rfind("/storage/", 0) == 0 || p.rfind("/data/", 0) == 0 ||
            p.rfind("/sdcard/", 0) == 0 || p.rfind("/home/", 0) == 0) {
            return std::filesystem::path(p);
        }
        while (!p.empty() && p[0] == '/') p.erase(p.begin());
        return cfg.game_dir / p;
    }

    // Caminho relativo: tenta current_dir primeiro e faz fallback para game_dir (case-insensitive simples)
    std::filesystem::path base_dir = current_dir();
    std::filesystem::path direct = base_dir / p;
    if (std::filesystem::exists(direct)) return direct;
    std::filesystem::path from_root = cfg.game_dir / p;
    if (std::filesystem::exists(from_root)) return from_root;
    return direct;
}

uint32_t KernelState::add_object(std::shared_ptr<KernelObject> obj) {
    std::lock_guard<std::mutex> lk(obj_mtx_);
    const uint32_t h = next_handle_;
    next_handle_ += 4u;
    objects_.emplace(h, std::move(obj));
    return h;
}

std::shared_ptr<KernelObject> KernelState::get_object(uint32_t handle) const {
    std::lock_guard<std::mutex> lk(obj_mtx_);
    auto it = objects_.find(handle);
    return (it != objects_.end()) ? it->second : nullptr;
}

bool KernelState::close_handle(uint32_t handle) {
    std::lock_guard<std::mutex> lk(obj_mtx_);
    auto it = objects_.find(handle);
    if (it == objects_.end()) return false;
    objects_.erase(it);
    return true;
}

uint32_t KernelState::create_event(bool manual_reset, bool initial_state, const std::string& name) {
    if (!name.empty()) {
        std::lock_guard<std::mutex> lk(obj_mtx_);
        if (auto it = named_objects_.find(name); it != named_objects_.end()) {
            set_last_error(183u); // ERROR_ALREADY_EXISTS
            return it->second;
        }
    }
    auto obj = std::make_shared<KernelObject>();
    obj->kind         = HandleKind::Event;
    obj->manual_reset = manual_reset;
    obj->signaled     = initial_state;
    const uint32_t h  = add_object(obj);
    if (!name.empty()) {
        std::lock_guard<std::mutex> lk(obj_mtx_);
        named_objects_[name] = h;
    }
    set_last_error(0u);
    return h;
}

bool KernelState::set_event(uint32_t handle) {
    auto obj = get_object(handle);
    if (!obj || obj->kind != HandleKind::Event) return false;
    {
        std::lock_guard<std::mutex> lk(obj->mtx);
        obj->signaled = true;
    }
    if (obj->manual_reset) obj->cv.notify_all();
    else obj->cv.notify_one();
    return true;
}

bool KernelState::reset_event(uint32_t handle) {
    auto obj = get_object(handle);
    if (!obj || obj->kind != HandleKind::Event) return false;
    std::lock_guard<std::mutex> lk(obj->mtx);
    obj->signaled = false;
    return true;
}

uint32_t KernelState::create_mutex(bool initial_owner, const std::string& name) {
    auto obj = std::make_shared<KernelObject>();
    obj->kind       = HandleKind::Mutex;
    obj->owner_tid  = initial_owner ? current_thread_id() : 0u;
    obj->lock_depth = initial_owner ? 1u : 0u;
    const uint32_t h = add_object(obj);
    if (!name.empty()) {
        std::lock_guard<std::mutex> lk(obj_mtx_);
        named_objects_[name] = h;
    }
    return h;
}

bool KernelState::release_mutex(uint32_t handle) {
    auto obj = get_object(handle);
    if (!obj || obj->kind != HandleKind::Mutex) return false;
    {
        std::lock_guard<std::mutex> lk(obj->mtx);
        if (obj->owner_tid != current_thread_id() || obj->lock_depth == 0) return false;
        --obj->lock_depth;
        if (obj->lock_depth == 0) obj->owner_tid = 0u;
    }
    obj->cv.notify_one();
    return true;
}

uint32_t KernelState::create_semaphore(int32_t initial_count, int32_t max_count, const std::string& name) {
    auto obj = std::make_shared<KernelObject>();
    obj->kind      = HandleKind::Semaphore;
    obj->sem_count = initial_count;
    obj->sem_max   = max_count;
    const uint32_t h = add_object(obj);
    if (!name.empty()) {
        std::lock_guard<std::mutex> lk(obj_mtx_);
        named_objects_[name] = h;
    }
    return h;
}

bool KernelState::release_semaphore(uint32_t handle, int32_t release_count, int32_t* prev_count) {
    auto obj = get_object(handle);
    if (!obj || obj->kind != HandleKind::Semaphore || release_count <= 0) return false;
    {
        std::lock_guard<std::mutex> lk(obj->mtx);
        if (prev_count) *prev_count = obj->sem_count;
        if (obj->sem_count + release_count > obj->sem_max) return false;
        obj->sem_count += release_count;
    }
    for (int32_t i = 0; i < release_count; ++i) obj->cv.notify_one();
    return true;
}

uint32_t KernelState::wait_for_single(uint32_t handle, uint32_t timeout_ms) {
    auto obj = get_object(handle);
    if (!obj) return kWaitFailed;

    std::unique_lock<std::mutex> lk(obj->mtx);
    auto ready = [&]() -> bool {
        switch (obj->kind) {
            case HandleKind::Event:
                return obj->signaled;
            case HandleKind::Mutex:
                return obj->owner_tid == 0 || obj->owner_tid == current_thread_id();
            case HandleKind::Semaphore:
                return obj->sem_count > 0;
            case HandleKind::Thread:
                return obj->thread_done;
            default:
                return true;
        }
    };

    bool ok = false;
    if (timeout_ms == kInfinite) {
        if (!obj->cv.wait_for(lk, std::chrono::seconds(4), ready)) {
            std::fprintf(stderr, "[DFD-WAIT-STUCK] tid=%u h=0x%X kind=%u signaled=%d sem=%d owner=%u\n",
                         current_thread_id(), handle, static_cast<unsigned>(obj->kind),
                         obj->signaled ? 1 : 0, obj->sem_count, obj->owner_tid);
            obj->cv.wait(lk, ready);
        }
        ok = true;
    } else if (timeout_ms == 0) {
        ok = ready();
    } else {
        ok = obj->cv.wait_for(lk, std::chrono::milliseconds(timeout_ms), ready);
    }

    if (!ok) return kWaitTimeout;

    // Consome o estado sinalizado conforme semantica Win32
    if (obj->kind == HandleKind::Event && !obj->manual_reset) {
        obj->signaled = false;
    } else if (obj->kind == HandleKind::Mutex) {
        obj->owner_tid = current_thread_id();
        ++obj->lock_depth;
    } else if (obj->kind == HandleKind::Semaphore) {
        --obj->sem_count;
    }
    return kWaitObject0;
}

uint32_t KernelState::wait_for_multiple(const std::vector<uint32_t>& handles, bool wait_all, uint32_t timeout_ms) {
    if (handles.empty()) return kWaitFailed;
    if (handles.size() == 1) return wait_for_single(handles[0], timeout_ms);

    const auto deadline = (timeout_ms == kInfinite)
        ? std::chrono::steady_clock::time_point::max()
        : (std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms));

    if (wait_all) {
        for (uint32_t h : handles) {
            uint32_t rem = kInfinite;
            if (timeout_ms != kInfinite) {
                auto now = std::chrono::steady_clock::now();
                if (now >= deadline) return kWaitTimeout;
                rem = static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            }
            uint32_t r = wait_for_single(h, rem);
            if (r != kWaitObject0) return r;
        }
        return kWaitObject0;
    }

    // WaitAny: polling leve com backoff curto entre verificacoes nao-bloqueantes
    auto t0 = std::chrono::steady_clock::now();
    bool logged = false;
    while (true) {
        for (size_t i = 0; i < handles.size(); ++i) {
            if (wait_for_single(handles[i], 0) == kWaitObject0) {
                return kWaitObject0 + static_cast<uint32_t>(i);
            }
        }
        if (timeout_ms == 0 || std::chrono::steady_clock::now() >= deadline) {
            return kWaitTimeout;
        }
        if (!logged && std::chrono::steady_clock::now() - t0 > std::chrono::seconds(4)) {
            logged = true;
            std::fprintf(stderr, "[DFD-WAITMULT-STUCK] tid=%u count=%zu h0=0x%X\n",
                         current_thread_id(), handles.size(), handles[0]);
        }
        std::this_thread::sleep_for(std::chrono::microseconds(250));
    }
}

uint32_t KernelState::alloc_tib_for_thread(uint32_t stack_base, uint32_t stack_size) {
    if (!mem_ || !mem_->base()) return 0;
    const uint32_t tib_va = mem_->alloc_virtual(0, 0x3000u);
    if (!tib_va) return 0;

    uint8_t* base = mem_->base();
    std::memset(base + tib_va, 0, 0x3000u);
    mem_w32(base, tib_va + 0x00u, 0xFFFFFFFFu);               // SEH chain vazia
    mem_w32(base, tib_va + 0x04u, stack_base + stack_size);   // StackBase
    mem_w32(base, tib_va + 0x08u, stack_base);                // StackLimit
    mem_w32(base, tib_va + 0x18u, tib_va);                    // Self (TEB*)
    mem_w32(base, tib_va + 0x20u, 0x1000u);                   // PID
    mem_w32(base, tib_va + 0x24u, current_thread_id());       // TID
    // Array TLS estatico em tib_va + 0x1000 (slot 0 -> bloco de dados em tib_va + 0x2000)
    mem_w32(base, tib_va + 0x2Cu, tib_va + 0x1000u);
    mem_w32(base, tib_va + 0x1000u, tib_va + 0x2000u);
    return tib_va;
}

uint32_t KernelState::create_guest_thread(uint32_t start_va, uint32_t param, uint32_t stack_size,
                                          uint32_t creation_flags, uint32_t* out_tid) {
    if (!mem_ || !mem_->base()) return 0;
    const uint32_t sz = std::max<uint32_t>(stack_size, 0x100000u); // minimo 1 MB
    const uint32_t stack_va = mem_->alloc_virtual(0, sz);
    if (!stack_va) return 0;

    auto obj = std::make_shared<KernelObject>();
    obj->kind      = HandleKind::Thread;
    obj->thread_id = next_tid_.fetch_add(1u);
    obj->suspended = ((creation_flags & 0x4u) != 0); // CREATE_SUSPENDED
    if (out_tid) *out_tid = obj->thread_id;

    const uint32_t h = add_object(obj);
    uint8_t* base = mem_->base();
    const uint32_t real_fn = (param >= 0x1000u && param < 0x70000000u) ? mem_r32(base, param + 0x54u) : 0u;
    if (dfd::rt::RuntimeConfig::get().log_level >= 2)
        std::fprintf(stderr, "[DFD-THREAD-CREATE] tid=%u h=0x%X start=0x%08X real_fn=0x%08X flags=0x%X\n",
                 obj->thread_id, h, start_va, real_fn, creation_flags);

    obj->host_thread = std::thread([this, obj, base, start_va, param, stack_va, sz]() {
        tl_tid = obj->thread_id;
        tl_last_error = 0u;
        {
            std::unique_lock<std::mutex> lk(obj->mtx);
            if (obj->suspended) {
                if (!obj->cv.wait_for(lk, std::chrono::seconds(4), [&]() { return !obj->suspended; })) {
                    std::fprintf(stderr, "[DFD-THREAD-STILL-SUSPENDED] tid=%u start=0x%08X\n", obj->thread_id, start_va);
                    obj->cv.wait(lk, [&]() { return !obj->suspended; });
                }
            }
        }
        const uint32_t tib_va = alloc_tib_for_thread(stack_va, sz);

        X86Context ctx{};
        ctx.fs_base = tib_va;
        ctx.esp = stack_va + sz - 0x100u;
        mem_w32(base, ctx.esp + 0u, 0xDEADBEEFu); // retorno sentinela
        mem_w32(base, ctx.esp + 4u, param);       // lpParameter (stdcall)

        uint32_t exit_code = 0;
        try {
            Runtime::instance().dispatch_icall(ctx, base, start_va);
            exit_code = ctx.eax;
        } catch (const GuestThreadExit& ex) {
            exit_code = ex.exit_code;
        }

        if (dfd::rt::RuntimeConfig::get().log_level >= 2)
            std::fprintf(stderr, "[DFD-THREAD-EXIT] tid=%u start=0x%08X exit=0x%X\n",
                     obj->thread_id, start_va, exit_code);
        {
            std::lock_guard<std::mutex> lk(obj->mtx);
            obj->exit_code   = exit_code;
            obj->thread_done = true;
        }
        obj->cv.notify_all();
    });

    return h;
}

uint32_t KernelState::resume_guest_thread(uint32_t handle) {
    auto obj = get_object(handle);
    if (!obj || obj->kind != HandleKind::Thread) return 0;
    uint32_t prev = 0;
    {
        std::lock_guard<std::mutex> lk(obj->mtx);
        if (obj->suspended) {
            prev = 1;
            obj->suspended = false;
        }
    }
    obj->cv.notify_all();
    return prev;
}

uint32_t KernelState::tls_alloc() {
    std::lock_guard<std::mutex> lk(tls_mtx_);
    for (uint32_t i = 0; i < tls_used_.size(); ++i) {
        if (!tls_used_[i]) {
            tls_used_[i] = true;
            return i;
        }
    }
    const uint32_t idx = static_cast<uint32_t>(tls_used_.size());
    tls_used_.push_back(true);
    return idx;
}

bool KernelState::tls_free(uint32_t idx) {
    std::lock_guard<std::mutex> lk(tls_mtx_);
    if (idx >= tls_used_.size()) return false;
    tls_used_[idx] = false;
    return true;
}

uint32_t KernelState::tls_get(uint32_t idx) const {
    return (idx < tl_tls_values.size()) ? tl_tls_values[idx] : 0u;
}

bool KernelState::tls_set(uint32_t idx, uint32_t val) {
    if (idx >= tl_tls_values.size()) tl_tls_values.resize(idx + 1, 0u);
    tl_tls_values[idx] = val;
    return true;
}

uint32_t KernelState::current_thread_id() { return tl_tid; }
uint32_t KernelState::get_last_error()    { return tl_last_error; }
void KernelState::set_last_error(uint32_t err) { tl_last_error = err; }

uint64_t KernelState::qpc_now() {
    auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                  std::chrono::steady_clock::now() - g_start_time).count();
    return static_cast<uint64_t>(ns) / 100ULL; // 10 MHz (padrao Windows QPC)
}

uint64_t KernelState::qpc_freq() {
    return 10000000ULL; // 10 MHz
}

uint32_t KernelState::tick_count_ms() {
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                  std::chrono::steady_clock::now() - g_start_time).count();
    return static_cast<uint32_t>(ms);
}

void KernelState::request_exit(uint32_t code) {
    exit_code_.store(code);
    exit_requested_.store(true);
}

} // namespace dfd::rt
