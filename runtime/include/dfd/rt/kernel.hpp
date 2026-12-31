#pragma once

#include "dfd/rt/context.hpp"
#include "dfd/rt/heap.hpp"
#include "dfd/rt/runtime.hpp"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace dfd::rt {

enum class HandleKind : uint8_t {
    Event,
    Mutex,
    Semaphore,
    Thread,
    File,
    FileMapping,
    FindDir,
};

struct KernelObject {
    HandleKind kind = HandleKind::Event;
    std::mutex mtx;
    std::condition_variable cv;

    // Event
    bool manual_reset = false;
    bool signaled = false;

    // Mutex
    uint32_t owner_tid = 0;
    uint32_t lock_depth = 0;

    // Semaphore
    int32_t sem_count = 0;
    int32_t sem_max = 0;

    // Thread
    uint32_t thread_id = 0;
    uint32_t exit_code = 0;
    bool thread_done = false;
    bool suspended = false;
    std::thread host_thread;

    // File / FileMapping
    int fd = -1;
    std::filesystem::path file_path;
    uint64_t map_size = 0;

    // FindFirstFile / FindNextFile
    std::vector<std::filesystem::path> find_entries;
    size_t find_cursor = 0;

    ~KernelObject();
};

// Nucleo do kernel Win32 emulado (threads reais, eventos, mutex, semaforos, TLS, timers, arquivos, paths)
struct GuestThreadExit {
    uint32_t exit_code = 0;
};

class KernelState {
public:
    static KernelState& instance();

    bool init(GuestMemory& mem, uint32_t image_base);
    void shutdown();

    GuestHeap& process_heap() { return heap_; }
    uint32_t process_heap_handle() const { return 0x00010000u; }

    // Redireciona caminhos Windows ("C:\\...", "GameData\\...") para DFD_GAME_DIR / DFD_SAVE_DIR
    std::filesystem::path resolve_guest_path(const std::string& win_path) const;
    void set_current_dir(const std::filesystem::path& dir);
    // Ultima palavra sobre o arquivo do host que um caminho do guest abre (ex.: pasta de saves do port). Definir antes do jogo.
    using PathFilter = std::filesystem::path (*)(const std::filesystem::path&);
    void set_path_filter(PathFilter filter) { path_filter_ = filter; }
    std::filesystem::path current_dir() const;

    // Gerenciamento de handles (0x1000+)
    uint32_t add_object(std::shared_ptr<KernelObject> obj);
    std::shared_ptr<KernelObject> get_object(uint32_t handle) const;
    bool close_handle(uint32_t handle);

    // Sincronizacao
    uint32_t create_event(bool manual_reset, bool initial_state, const std::string& name);
    bool set_event(uint32_t handle);
    bool reset_event(uint32_t handle);
    uint32_t create_mutex(bool initial_owner, const std::string& name);
    bool release_mutex(uint32_t handle);
    uint32_t create_semaphore(int32_t initial_count, int32_t max_count, const std::string& name);
    bool release_semaphore(uint32_t handle, int32_t release_count, int32_t* prev_count);
    uint32_t wait_for_single(uint32_t handle, uint32_t timeout_ms);
    uint32_t wait_for_multiple(const std::vector<uint32_t>& handles, bool wait_all, uint32_t timeout_ms);

    // Threads & TIB/TLS
    uint32_t alloc_tib_for_thread(uint32_t stack_base, uint32_t stack_size);
    uint32_t create_guest_thread(uint32_t start_va, uint32_t param, uint32_t stack_size, uint32_t creation_flags, uint32_t* out_tid);
    uint32_t resume_guest_thread(uint32_t handle);
    uint32_t tls_alloc();
    bool tls_free(uint32_t idx);
    uint32_t tls_get(uint32_t idx) const;
    bool tls_set(uint32_t idx, uint32_t val);

    static uint32_t current_thread_id();
    static uint32_t get_last_error();
    static void set_last_error(uint32_t err);

    // Tempo de alta resolucao
    static uint64_t qpc_now();
    static uint64_t qpc_freq();
    static uint32_t tick_count_ms();

    bool exit_requested() const { return exit_requested_.load(); }
    uint32_t exit_code() const { return exit_code_.load(); }
    void request_exit(uint32_t code);

private:
    KernelState() = default;

    GuestMemory* mem_ = nullptr;
    GuestHeap heap_{};
    uint32_t image_base_ = 0x00400000u;

    mutable std::mutex obj_mtx_;
    uint32_t next_handle_ = 0x00001000u;
    std::unordered_map<uint32_t, std::shared_ptr<KernelObject>> objects_;
    std::unordered_map<std::string, uint32_t> named_objects_;

    mutable std::mutex dir_mtx_;
    std::filesystem::path current_dir_;
    PathFilter path_filter_ = nullptr;
    std::filesystem::path map_guest_path(const std::string& win_path) const;

    mutable std::mutex tls_mtx_;
    std::vector<bool> tls_used_;

    std::atomic<uint32_t> next_tid_{100u};
    std::atomic<bool> exit_requested_{false};
    std::atomic<uint32_t> exit_code_{0u};
};

} // namespace dfd::rt
