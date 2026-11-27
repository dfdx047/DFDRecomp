#pragma once

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <sys/stat.h>

#if defined(__ANDROID__)
#include <android/log.h>
#endif

// ============================================================================
// Coletor PGO seguro contra SIGKILL no Android (am force-stop ignora atexit!)
//   Em builds compilados com -fprofile-generate, o runtime LLVM
//   (libclang_rt.profile-aarch64-android.a) exporta __llvm_profile_set_filename
//   e __llvm_profile_write_file. Chamar dfd::rt::pgo_tick_frame() no Present()
//   grava automaticamente <files_dir>/pgo/<nome>.profraw apos N quadros reais
//   de gameplay, sem depender de encerramento limpo do processo Android.
// ============================================================================
namespace dfd::rt {

#if defined(__clang__)
extern "C" {
__attribute__((weak)) void __llvm_profile_set_filename(const char* name);
__attribute__((weak)) int  __llvm_profile_write_file(void);
}
#endif

inline bool pgo_instrumentation_active() {
#if defined(__clang__)
    return __llvm_profile_write_file != nullptr;
#else
    return false;
#endif
}

// Chamar 1 vez por quadro apresentado (Present). Grava o perfil no quadro
// alvo (DFD_PGO_DUMP_FRAME, padrao 900) e depois a cada 600 quadros.
inline void pgo_tick_frame(uint64_t frame_index, const std::string& files_dir,
                           const char* prefix = "dfd") {
#if defined(__clang__)
    if (!__llvm_profile_write_file || !__llvm_profile_set_filename) return;
    static const uint64_t target_frame = []() -> uint64_t {
        if (const char* v = std::getenv("DFD_PGO_DUMP_FRAME")) {
            unsigned long long n = std::strtoull(v, nullptr, 10);
            if (n > 0) return static_cast<uint64_t>(n);
        }
        return 900ull;
    }();
    static std::atomic<uint64_t> last_dump{0};
    if (frame_index < target_frame) return;
    uint64_t prev = last_dump.load(std::memory_order_relaxed);
    if (prev != 0 && frame_index - prev < 600ull) return;
    if (!last_dump.compare_exchange_strong(prev, frame_index, std::memory_order_acq_rel)) return;

    std::string dir = files_dir + "/pgo";
    ::mkdir(dir.c_str(), 0755);
    std::string out = dir + "/" + prefix + ".profraw";
    __llvm_profile_set_filename(out.c_str());
    int rc = __llvm_profile_write_file();
#if defined(__ANDROID__)
    __android_log_print(ANDROID_LOG_INFO, "DFDRecomp",
                        "PGO dump frame=%llu -> %s (rc=%d)",
                        static_cast<unsigned long long>(frame_index), out.c_str(), rc);
#else
    std::fprintf(stderr, "[DFDRecomp] PGO dump frame=%llu -> %s (rc=%d)\n",
                 static_cast<unsigned long long>(frame_index), out.c_str(), rc);
#endif
#else
    (void)frame_index; (void)files_dir; (void)prefix;
#endif
}

} // namespace dfd::rt
