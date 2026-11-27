# DFDRecomp

Ferramenta de recompilacao estatica de jogos de PC (Windows x86 32-bit, PE32) para Android ARM64, no estilo XenonRecomp/ReXGlue, com foco de validacao no **Metal Gear Rising: Revengeance (PC)** no **Mi A3 (Snapdragon 665)**.

## Arquitetura (3 partes)

1. **`recompiler/` (PC: Linux e Windows x64, C++20 + CMake)**
   - Parser PE32 completo (`pe_image.cpp`): seções, Exports, Imports/IAT, `.reloc`, `.pdata`, TLS e LoadConfig (`/GS` SecurityCookie + SafeSEH).
   - Decodificacao x86-32 via submodulo **Zydis v4.1.1** (`third_party/zydis/`).
   - Descoberta de funcoes: entry point, exports, TLS, SafeSEH, `.pdata`, alvos de `CALL` direto, tail jumps, vtables com RTTI MSVC, varredura heuristica de vtables filtrada por `.reloc`, callbacks em `.reloc` e lista manual/exclusoes no TOML (`games/mgr/mgr.toml`).
   - Deteccao de jump tables de switch (`jmp [reg*4+tabela]` e tabelas de 2 niveis `movzx`) com prova de limite por `cmp` e override manual no TOML.
   - Geracao de C++20 dividido (`2000` funcoes/arquivo) com `__imp__sub_XXXXXXXX` + alias fraco `sub_XXXXXXXX`, registradores locais, memoria `base + (uint32_t)addr`, x87 completo, SSE/SSE2/SSE3 (mapeado para NEON via `third_party/sse2neon` em ARM64 com semantica estrita x86), MMX, SEH `fs:[0]` e analise de vivacidade de flags (`--flag-liveness`, `--abi-dead-flags`).

2. **`runtime/` (PC host e Android `.so` NDK r28 / Clang 19)**
   - `memory.cpp` & `heap.cpp`: espaco virtual de 4 GB, carga PE32 na base original, `GuestHeap` segregado por tamanho O(1), `VirtualAlloc`/`VirtualProtect`.
   - `runtime.cpp`: tabela plana O(1) para `x86_icall`, thunks sinteticos IAT (`0x7F000000+`), registro de APIs HLE por nome `RegisterApi("dll", "func", fn)`, traps explicitos (`x86_trap`).
   - `unicorn_fallback.cpp`: motor de testes diferenciais obrigatorios (Fase 3) e fallback em runtime via **Unicorn Engine** (`third_party/unicorn/`) com GDT 32-bit para `FS:` e log dos VAs nao recompilados.
   - `kernel.cpp` & `win32_hle.cpp`: threads reais (`std::thread` com TIB/TLS proprio), eventos, mutex, semaforos, critical sections, timers QPC, arquivos com redirecionamento `C:\... -> DFD_GAME_DIR`.
   - `dxt_etc2.cpp`: decodificacao/transcodificacao DXT1/3/5 -> RGBA8/ETC2 em threads para GPUs Mali sem BCn.
   - `android_platform.cpp` & `android_jni.cpp`: deteccao `/proc/cpuinfo` (LSE atomics + topologia big/little), `sched_setaffinity`, ADPF (`APerformanceHintManager`), politica normalizada de D3D9 Fullscreen/Janela e variaveis `DFD_*`.

3. **`android/` (App Android Kotlin)**
   - Launcher com importacao da pasta do proprio jogo via Storage Access Framework (nenhum arquivo do jogo e distribuido).
   - Duas builds `.so`: `libdfd_runtime_v8.so` (`-march=armv8-a`, Mi A3 / SD665) e `libdfd_runtime_v82.so` (`-march=armv8.2-a+rcpc`), escolhidas em runtime via `CpuFeatureDetector.kt`.
   - Configuracao de resolucao fixa (360p/480p/540p/720p/1080p) + resolucao dinamica opcional, 60 FPS, Turnip, nucleos big/little, ADPF e overlay de FPS.

## Comandos rapidos

```bash
# 1) Compilar recompilador + runtime no Linux (ou --preset win-x64 no Windows)
cmake --preset linux-release
cmake --build --preset linux-release -j$(nproc)
ctest --test-dir build/linux-release --output-on-failure

# 2) Analisar e gerar C++ otimizado para o MGR PC
./build/linux-release/recompiler/dfd_recomp \
    --config games/mgr/mgr.toml \
    --report build/mgr_report.txt \
    --emit build/mgr_gen \
    --abi-dead-flags --no-comments

# 3) Compilar ambas variantes Android ARM64 com NDK r28
bash tools/build_android_libs.sh
```
