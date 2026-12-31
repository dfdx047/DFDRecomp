<p align="center">
  <img src="docs/assets/banner.png" alt="DFDRecomp — Static Binary Recompiler for 32-bit (x86) & 64-bit (x64) PC Games" width="100%">
</p>

<h1 align="center">DFDRecomp</h1>

<p align="center">
  <strong>Ahead-of-time static binary recompiler and native ARM64 / Linux runtime for 32-bit (x86 PE32) and 64-bit (x64 PE32+) Windows PC games.</strong>
</p>

<p align="center">
  <a href="https://github.com/dfdx047/DFDRecomp/releases/latest"><img alt="Latest Release" src="https://img.shields.io/github/v/release/dfdx047/DFDRecomp?include_prereleases&style=for-the-badge&color=06B6D4&labelColor=0F172A"></a>
  <a href="https://github.com/dfdx047/DFDRecomp/releases"><img alt="Total Downloads" src="https://img.shields.io/github/downloads/dfdx047/DFDRecomp/total?style=for-the-badge&color=0891B2&labelColor=0F172A"></a>
  <a href="https://github.com/dfdx047/DFDRecomp/stargazers"><img alt="GitHub Stars" src="https://img.shields.io/github/stars/dfdx047/DFDRecomp?style=for-the-badge&color=818CF8&labelColor=0F172A"></a>
  <a href="LICENSE"><img alt="License MIT" src="https://img.shields.io/badge/License-MIT-1E293B?style=for-the-badge&labelColor=0F172A"></a>
  <img alt="Architecture" src="https://img.shields.io/badge/Arch-x86%20%7C%20x64%20%E2%86%92%20ARM64%20C%2B%2B20-4F46E5?style=for-the-badge&labelColor=0F172A">
</p>

<p align="center">
  <a href="https://discord.gg/nXSANX9V6k"><img alt="Discord" src="https://img.shields.io/badge/Discord-Join%20Community-5865F2?style=for-the-badge&logo=discord&logoColor=white"></a>
  <a href="https://www.youtube.com/@DFDX47"><img alt="YouTube" src="https://img.shields.io/badge/YouTube-DFDX47-FF0000?style=for-the-badge&logo=youtube&logoColor=white"></a>
  <a href="https://ko-fi.com/dfdx047"><img alt="Ko-fi" src="https://img.shields.io/badge/Ko--fi-Support-FF5E5B?style=for-the-badge&logo=ko-fi&logoColor=white"></a>
  <a href="https://github.com/dfdx047"><img alt="GitHub" src="https://img.shields.io/badge/GitHub-dfdx047-181717?style=for-the-badge&logo=github&logoColor=white"></a>
</p>

<p align="center">
  <strong>English</strong> | <a href="README.pt-BR.md">Português (Brasil)</a> | <a href="README.es.md">Español</a>
</p>

---

## 1. Overview and Architecture (x86 32-bit and x64 64-bit)

**DFDRecomp** translates Windows PC game executables statically into portable C++20 source files (`dfd_gen_*.cpp`) compiled ahead of time with Clang/GCC for **Linux x64** and **Android ARM64** (`ARMv8.0-a` and `ARMv8.2-a+rcpc`), running without a JIT or CPU emulator on top of a lightweight Win32/COM HLE runtime and **DXVK/Vulkan**.

> **Legal Notice:** DFDRecomp distributes zero game executables, DLLs, or assets. Every port requires the user's own legally acquired copy of the game.

```mermaid
flowchart LR
    A["Windows PE32 (x86) / PE32+ (x64)"] --> B["PE Loader & Zydis v4.1 Decoder"]
    B --> C["Static Analyzer (CFG, .pdata, .reloc, RTTI VTables, Switches)"]
    C --> D["C++20 Codegen (Flag Liveness, x87, SSE→NEON, Guest setjmp/longjmp)"]
    D --> E["DFD Runtime (Memory, GuestHeap, Kernel, Win32 HLE, Path Filter)"]
    E --> F["Target Builds: Linux x64 Host / Android ARM64 (.so + JNI + DXVK)"]
```

### Validated Implementation Status (x86 32-bit vs. x64 64-bit)

| Subsystem | x86 32-bit (`PE32`) | x64 64-bit (`PE32+`) | Source Reference |
|---|---|---|---|
| PE Loader, Imports & Relocations | **Production** (PE32, IAT, `.reloc`, TLS, LoadConfig `/GS`, SafeSEH) | **Validated** (Machine `0x8664`, `0x20B`, 8-byte IAT/ordinal, DIR64 reloc rebase to `0x10000000`) | [`recompiler/src/pe_image.cpp`](recompiler/src/pe_image.cpp) |
| Instruction Decoding (Zydis v4.1.1) | **Production** (`LEGACY_32`) | **Validated** (`LONG_64`, RIP-relative resolution, indirect import calls) | [`recompiler/src/analyzer.cpp`](recompiler/src/analyzer.cpp) |
| Function & Switch Discovery | **Production** (Entry, exports, TLS, SafeSEH, `.pdata`, calls, RTTI + heuristic vtables, 1/2-level switches) | **Validated** (`.pdata` non-leaf function seeds, `lea [rip+X] + movsxd + add + jmp` relative switches with proved bounds) | [`recompiler/src/analyzer.cpp`](recompiler/src/analyzer.cpp), [`tests/run_x64_frontend.sh`](tests/run_x64_frontend.sh) |
| C++20 Code Generation (`--emit`) | **Production** (sharded `dfd_gen_*.cpp`, cross-call/ret flag liveness, x87, SSE/SSE2/SSE3 via `sse2neon`, MMX, SEH `fs:[0]`, guest `setjmp`/`longjmp`) | **In Progress** (`--emit` currently blocks PE32+ cleanly; design and roadmap in [`docs/x64.md`](docs/x64.md)) | [`recompiler/src/codegen.cpp`](recompiler/src/codegen.cpp), [`recompiler/src/codegen_fp_simd.cpp`](recompiler/src/codegen_fp_simd.cpp), [`docs/x64.md`](docs/x64.md) |
| Native Runtime & Win32 HLE | **Production** (4 GB virtual map, O(1) `GuestHeap`, real threads/TIB/TLS, host path filter, Unicorn diff/fallback, ARM64 pinned ABI `x20..x28`, ADPF, KGSL) | **Planned** (32-bit-bounded x64 memory model + `X86Context64` + Win64 ABI/HLE per [`docs/x64.md`](docs/x64.md)) | [`runtime/src/`](runtime/src/) |
| Real Commercial Games Validated | **Dark Souls: Prepare to Die Edition (PC)** (91,941 functions, Bonfire Android) & **Metal Gear Rising: Revengeance (PC)** (Mi A3 +140% FPS) | Front-end regression verified (`tests/sample_guest_x64.c`) | [`docs/RELATORIO_DESEMPENHO_MIA3.md`](docs/RELATORIO_DESEMPENHO_MIA3.md) |

---

## 2. Complete Repository Map

| Path | Role |
|---|---|
| [`recompiler/`](recompiler/) | Host C++20 static recompiler (`dfd_recomp`): PE32/PE32+ loader, Zydis analyzer, C++20 code generator, profile DB, and report/JSON exporter |
| [`runtime/`](runtime/) | Linkable C++20 + ARM64 assembly runtime: 4 GB virtual memory, `GuestHeap`, kernel/threads, Win32 HLE, guest `setjmp`/`longjmp`, `sse2neon` SIMD ops, DXT→ETC2/RGBA8 transcoder, Unicorn fallback, Android JNI/ADPF, and FP16 upscaler shaders (`runtime/shaders/`) |
| [`android/`](android/) | Android Kotlin reference launcher app with SAF game folder import and runtime ARMv8.0 / ARMv8.2 library selection |
| [`databases/`](databases/) | Unified 267-game profile database (`game_profiles.toml`) and upstream Box64/FEX/GPU reference tables |
| [`docs/`](docs/) | Technical architecture and engineering reports: [`x64.md`](docs/x64.md), [`RELATORIO_DESEMPENHO_MIA3.md`](docs/RELATORIO_DESEMPENHO_MIA3.md), and [`knowledge_base/`](docs/knowledge_base/) (`DFDRECOMP_MASTER_PLAYBOOK.md`, Box64/FEX/Winlator optimization studies) |
| [`games/mgr/mgr.toml`](games/mgr/mgr.toml) | Complete reference `.toml` game manifest (Metal Gear Rising: Revengeance PC x86) |
| [`tests/`](tests/) | Unit tests, Unicorn differential test suites (Phases 2–5), x64/x86 front-end regression script ([`run_x64_frontend.sh`](tests/run_x64_frontend.sh)), and ARM64 microbenchmarks |
| [`tools/`](tools/) | Dual-ABI Android NDK build script ([`build_android_libs.sh`](tools/build_android_libs.sh)) and Android PGO profile collector ([`pgo_collect_android.sh`](tools/pgo_collect_android.sh)) |
| [`third_party/`](third_party/) | Git submodules: `zydis` (v4.1.1), `sse2neon`, and optional host `unicorn` |
| [`CMakeLists.txt`](CMakeLists.txt) & [`CMakePresets.json`](CMakePresets.json) | Root build system and presets (`linux-release`, `linux-debug`, `win-x64`, `android-armv8`, `android-armv8.2`) |

---

## 3. End-to-End Guide: Recompiling and Porting a PC Game (32-bit & 64-bit)

### Phase 1 — Prerequisites and Building DFDRecomp

**Requirements:** CMake 3.24+, Ninja, Clang/GCC with C++20 support (or MSVC on Windows x64), Git submodules initialized, and Android NDK r28+ (for Android ARM64 targets).

```bash
# 1. Clone with submodules (Zydis, sse2neon, Unicorn)
git clone --recursive https://github.com/dfdx047/DFDRecomp.git
cd DFDRecomp

# 2. Build recompiler + runtime + tests on Linux (or --preset win-x64 on Windows)
cmake --preset linux-release
cmake --build --preset linux-release -j$(nproc)

# 3. Run unit tests and the x64/x86 front-end verification suite
ctest --test-dir build/linux-release --output-on-failure
bash tests/run_x64_frontend.sh

# 4. Cross-compile both Android ARM64 runtime libraries (ARMv8.0-a & ARMv8.2-a+rcpc)
export ANDROID_NDK_HOME=/path/to/android-ndk-r28
bash tools/build_android_libs.sh
```

---

### Phase 2 — Inspecting the Target Executable (PE32 x86 or PE32+ x64)

Run `dfd_recomp` in analysis-only mode (`--report` and `--json`) before generating code. This works for **both 32-bit PE32 (x86) and 64-bit PE32+ (x64)** executables:

```bash
./build/linux-release/recompiler/dfd_recomp \
    --pe /path/to/Game.exe \
    --report build/game_report.txt \
    --json build/game_catalog.json
```

Inspect `build/game_report.txt` to verify:
- Architecture (`PE32 x86` or `PE32+ x64`), ImageBase (rebased to `0x10000000` for PE32+), entry point, and section permissions;
- Imported DLLs/APIs (IAT thunks and ordinals) to plan Win32/D3D/audio HLE stubs;
- Function discovery coverage (`.pdata`, `.reloc` callbacks, RTTI/heuristic vtables, tail calls) and jump-table switch resolution (`cmp`/`and` bounds proved).

---

### Phase 3 — Configuring the Game Manifest (`.toml`)

Create a game manifest modeled on [`games/mgr/mgr.toml`](games/mgr/mgr.toml). Every option below is parsed by [`recompiler/src/config.cpp`](recompiler/src/config.cpp) and defined in [`recompiler/include/dfd/config.hpp`](recompiler/include/dfd/config.hpp):

```toml
[game]
name = "My PC Game"
pe_path = "path/to/Game.exe"

[analysis]
scan_relocations = true
scan_vtables_rtti = true
scan_vtables_heuristic = true
scan_jump_tables = true
follow_tail_jumps = true
max_vtable_slots = 512
min_vtable_slots = 2
max_jump_table_entries = 512

[codegen]
functions_per_file = 2000
output_dir = "generated/mygame"
x87_80bit_functions = []          # Functions requiring strict 80-bit x87 precision
setjmp_address = "0x00000000"     # Optional guest CRT _setjmp3 VA (0 = disabled)
longjmp_address = "0x00000000"    # Optional guest CRT longjmp VA

[functions]
extra = []                        # Extra function VAs discovered via Unicorn fallback logs
exclude = []                      # Known data regions inside .text to skip

[functions.names]
"0x00401000" = "WinMainCRTStartup"

# Optional manual jump-table override when compiler pattern cannot be auto-proved:
# [[jump_tables]]
# branch_va = "0x00401234"
# table_va = "0x00405000"
# entry_count = 8
# entry_size = 4
# targets = ["0x00401300", "0x00401340"]
```

---

### Phase 4 — Code Generation and Runtime Integration

1. **Generate optimized C++20 shards (x86 PE32):**
   ```bash
   ./build/linux-release/recompiler/dfd_recomp \
       --config games/mygame/mygame.toml \
       --profile-db databases/game_profiles.toml \
       --report build/mygame_report.txt \
       --emit build/mygame_gen \
       --flag-liveness \
       --abi-dead-flags \
       --no-comments
   ```
   *(For PE32+ x64 executables, `--report` and `--json` run full front-end analysis; `--emit` returns an explicit diagnostic while the x64 emitter in [`docs/x64.md`](docs/x64.md) is completed.)*

2. **Link generated code with `runtime/`:**
   - Compile all emitted `dfd_gen_*.cpp` shards into a static library linked against `runtime/src/` (`memory.cpp`, `heap.cpp`, `runtime.cpp`, `guest_setjmp.cpp`, `kernel.cpp`, `win32_hle.cpp`, `env.cpp`, `dxt_etc2.cpp`, and `android_platform.cpp` / `android_jni.cpp` on Android).
   - Register game-specific Win32, audio, input, and graphics (D3D9/DXVK COM bridge) thunks via `RegisterApi("dll", "func", handler)` and override any CRT/hot functions by defining strong symbols matching `sub_XXXXXXXX` (emitted with weak aliases).
   - Use the built-in host path filter (`kernel.hpp`) to redirect guest file opens cleanly (e.g., mapping saves into Android app storage).
   - On Android, package both `libdfd_runtime_v8.so` (`-march=armv8-a`) and `libdfd_runtime_v82.so` (`-march=armv8.2-a+rcpc`) as built by [`tools/build_android_libs.sh`](tools/build_android_libs.sh), selecting the right binary at launch via `CpuFeatureDetector.kt`.

3. **Runtime tuning via `DFD_*` environment variables ([`runtime/include/dfd/rt/env.hpp`](runtime/include/dfd/rt/env.hpp)):**
   - `DFD_GAME_DIR`, `DFD_SAVE_DIR` — host path redirection
   - `DFD_WIDTH`, `DFD_HEIGHT`, `DFD_FPS_LIMIT`, `DFD_DYNAMIC_RES`, `DFD_FULLSCREEN` — display & pacing
   - `DFD_USE_TURNIP`, `DFD_TU_AUTOTUNE`, `DFD_DXT_THREADS`, `DFD_DXVK_FI`, `DFD_DXVK_FI_QUALITY` — Vulkan/DXVK & Mali DXT→ETC2/RGBA8
   - `DFD_THREADS`, `DFD_MAX_CPU`, `DFD_TSO_MODE`, `DFD_X87_PRECISION`, `DFD_FAST_ROUND`, `DFD_FAST_NAN`, `DFD_SSE_FLUSHTO0`, `DFD_ADPF` — CPU/SIMD & thermal tuning
   - `DFD_LOG_LEVEL` (`0`–`3`), `DFD_LOG_API`, `DFD_LOG_FALLBACK`, `DFD_LOG_FILE` — diagnostics

---

### Phase 5 — Debugging, Validation, and Mobile Optimization

1. **Missing function triage & Unicorn differential testing:**
   - Enable `DFD_LOG_FALLBACK=1` on Linux host builds (`unicorn_fallback.cpp`) to catch unmapped indirect calls (`x86_icall`) and automatically log exact guest VAs to append under `[functions].extra`.
   - Validate instruction accuracy against Unicorn Engine using the built-in suites (`tests/run_phase3_difftest.cpp`, `tests/run_phase4_difftest.cpp`, `tests/run_phase5_console.cpp`).
2. **Recommended compiler flags for generated shards (`dfd_gen_*.cpp`):**
   ```cmake
   -O2 -fno-strict-aliasing -fwrapv -fno-math-errno -fno-trapping-math
   ```
   - Combine `--flag-liveness` and `--abi-dead-flags` (cross-call/ret flag analysis reduces generated C++ size by ~30%).
3. **ARM64 Pinned ABI, PGO & Mobile Profiling:**
   - Collect SIGKILL-safe Profile-Guided Optimization (PGO) profiles on real Android hardware with [`tools/pgo_collect_android.sh`](tools/pgo_collect_android.sh).
   - Consult [`docs/RELATORIO_DESEMPENHO_MIA3.md`](docs/RELATORIO_DESEMPENHO_MIA3.md) and [`docs/knowledge_base/DFDRECOMP_MASTER_PLAYBOOK.md`](docs/knowledge_base/DFDRECOMP_MASTER_PLAYBOOK.md) for measured ARM64 pinned-register ABI (`x20..x28`), ADPF, Turnip Adreno 610, and KGSL profiling results (e.g., Mi A3 SD665 raised from **12.2 FPS to 27.6–29.7 native FPS**, +140%).

---

## 4. License

DFDRecomp's original source code is released under the [MIT License](LICENSE). Optional third-party submodules in [`third_party/`](third_party/) retain their respective licenses (`zydis`: MIT, `sse2neon`: MIT, `unicorn`: GPL-2.0 — host-only optional dependency, excluded from Android builds by default).
