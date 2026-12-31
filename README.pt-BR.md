<p align="center">
  <img src="docs/assets/banner.png" alt="DFDRecomp — Recompilador Binário Estático para Jogos de PC 32-bit (x86) e 64-bit (x64)" width="100%">
</p>

<h1 align="center">DFDRecomp</h1>

<p align="center">
  <strong>Recompilador binário estático (ahead-of-time) e runtime nativo ARM64 / Linux para jogos de PC Windows 32 bits (x86 PE32) e 64 bits (x64 PE32+).</strong>
</p>

<p align="center">
  <a href="https://github.com/dfdx047/DFDRecomp/releases/latest"><img alt="Última Versão" src="https://img.shields.io/github/v/release/dfdx047/DFDRecomp?include_prereleases&style=for-the-badge&color=06B6D4&labelColor=0F172A"></a>
  <a href="https://github.com/dfdx047/DFDRecomp/releases"><img alt="Total de Downloads" src="https://img.shields.io/github/downloads/dfdx047/DFDRecomp/total?style=for-the-badge&color=0891B2&labelColor=0F172A"></a>
  <a href="https://github.com/dfdx047/DFDRecomp/stargazers"><img alt="Estrelas no GitHub" src="https://img.shields.io/github/stars/dfdx047/DFDRecomp?style=for-the-badge&color=818CF8&labelColor=0F172A"></a>
  <a href="LICENSE"><img alt="Licença MIT" src="https://img.shields.io/badge/License-MIT-1E293B?style=for-the-badge&labelColor=0F172A"></a>
  <img alt="Arquitetura" src="https://img.shields.io/badge/Arch-x86%20%7C%20x64%20%E2%86%92%20ARM64%20C%2B%2B20-4F46E5?style=for-the-badge&labelColor=0F172A">
</p>

<p align="center">
  <a href="https://discord.gg/nXSANX9V6k"><img alt="Discord" src="https://img.shields.io/badge/Discord-Comunidade-5865F2?style=for-the-badge&logo=discord&logoColor=white"></a>
  <a href="https://www.youtube.com/@DFDX47"><img alt="YouTube" src="https://img.shields.io/badge/YouTube-DFDX47-FF0000?style=for-the-badge&logo=youtube&logoColor=white"></a>
  <a href="https://ko-fi.com/dfdx047"><img alt="Ko-fi" src="https://img.shields.io/badge/Ko--fi-Apoiar-FF5E5B?style=for-the-badge&logo=ko-fi&logoColor=white"></a>
  <a href="https://github.com/dfdx047"><img alt="GitHub" src="https://img.shields.io/badge/GitHub-dfdx047-181717?style=for-the-badge&logo=github&logoColor=white"></a>
</p>

<p align="center">
  <a href="README.md">English</a> | <strong>Português (Brasil)</strong> | <a href="README.es.md">Español</a>
</p>

---

## 1. Visão Geral e Arquitetura (x86 32-bit e x64 64-bit)

O **DFDRecomp** traduz executáveis de jogos de PC Windows estaticamente para código-fonte C++20 portável (`dfd_gen_*.cpp`), compilado antecipadamente com Clang/GCC para **Linux x64** e **Android ARM64** (`ARMv8.0-a` e `ARMv8.2-a+rcpc`), rodando sem JIT e sem emulador de CPU sobre um runtime enxuto de HLE Win32/COM e **DXVK/Vulkan**.

> **Aviso Legal:** O DFDRecomp não distribui executáveis, DLLs ou assets de jogos comerciais. Todo port exige a cópia própria e legalmente adquirida do jogo pelo usuário.

```mermaid
flowchart LR
    A["Executável PE32 (x86) / PE32+ (x64)"] --> B["Loader PE e Decodificador Zydis v4.1"]
    B --> C["Analisador Estático (CFG, .pdata, .reloc, VTables RTTI, Switches)"]
    C --> D["Codegen C++20 (Vivacidade de Flags, x87, SSE→NEON, setjmp/longjmp)"]
    D --> E["Runtime DFD (Memória, GuestHeap, Kernel, Win32 HLE, Filtro de Caminhos)"]
    E --> F["Alvos: Host Linux x64 / Android ARM64 (.so + JNI + DXVK)"]
```

### Estado Exato e Validado por Arquitetura (x86 32-bit vs. x64 64-bit)

| Módulo | x86 32-bit (`PE32`) | x64 64-bit (`PE32+`) | Referência no Código |
|---|---|---|---|
| Parser PE, Imports e Relocações | **Produção** (PE32, IAT, `.reloc`, TLS, LoadConfig `/GS`, SafeSEH) | **Validado** (Máquina `0x8664`, cabeçalho `0x20B`, thunks 8 bytes/ordinal bit 63, relocações DIR64 rebaseadas em `0x10000000`) | [`recompiler/src/pe_image.cpp`](recompiler/src/pe_image.cpp) |
| Decodificação (Zydis v4.1.1) | **Produção** (`LEGACY_32`) | **Validado** (`LONG_64`, resolução RIP-relative, chamadas indiretas de imports) | [`recompiler/src/analyzer.cpp`](recompiler/src/analyzer.cpp) |
| Descoberta de Funções e Switches | **Produção** (Entry, exports, TLS, SafeSEH, `.pdata`, calls, vtables RTTI + heurística, switches 1 e 2 níveis) | **Validado** (Sementes `.pdata`, switches relativos `lea [rip+X] + movsxd + add + jmp` com limite provado por `cmp`/`and`) | [`recompiler/src/analyzer.cpp`](recompiler/src/analyzer.cpp), [`tests/run_x64_frontend.sh`](tests/run_x64_frontend.sh) |
| Codegen C++20 (`--emit`) | **Produção** (`dfd_gen_*.cpp` particionado, vivacidade de flags cruzando `CALL`/`RET` -30% tamanho, x87, SSE/SSE2/SSE3 via `sse2neon`, MMX, SEH `fs:[0]`, `setjmp`/`longjmp` do guest) | **Em desenvolvimento** (`--emit` recusa PE32+ com aviso explícito; desenho técnico e próximas etapas em [`docs/x64.md`](docs/x64.md)) | [`recompiler/src/codegen.cpp`](recompiler/src/codegen.cpp), [`recompiler/src/codegen_fp_simd.cpp`](recompiler/src/codegen_fp_simd.cpp), [`docs/x64.md`](docs/x64.md) |
| Runtime Nativo e Win32 HLE | **Produção** (espaço virtual 4 GB, `GuestHeap` O(1), threads reais com TIB/TLS, filtro de caminhos do host, fallback Unicorn, ABI fixa ARM64 `x20..x28`, ADPF, KGSL) | **Planejado** (modelo "x64 com endereços de 32 bits" + `X86Context64` + HLE Win64 conforme [`docs/x64.md`](docs/x64.md)) | [`runtime/src/`](runtime/src/) |
| Jogos Comerciais Validados | **Dark Souls: Prepare to Die Edition (PC)** (91.941 funções, Bonfire Android) e **Metal Gear Rising: Revengeance (PC)** (+140% FPS no Mi A3) | Regressão de front-end validada (`tests/sample_guest_x64.c`) | [`docs/RELATORIO_DESEMPENHO_MIA3.md`](docs/RELATORIO_DESEMPENHO_MIA3.md) |

---

## 2. Mapa Completo do Repositório

| Caminho | Função |
|---|---|
| [`recompiler/`](recompiler/) | Recompilador estático host em C++20 (`dfd_recomp`): loader PE32/PE32+, analisador Zydis, codegen C++20, banco de perfis e exportador de relatórios/JSON |
| [`runtime/`](runtime/) | Runtime C++20 + assembly ARM64: memória virtual 4 GB, `GuestHeap`, kernel/threads, Win32 HLE, `setjmp`/`longjmp` do guest, SIMD `sse2neon`, transcodificador DXT→ETC2/RGBA8, fallback Unicorn, JNI/ADPF Android e shaders FP16 (`runtime/shaders/`) |
| [`android/`](android/) | App launcher Android de referência em Kotlin com importação SAF e seleção dinâmica ARMv8.0 / ARMv8.2 |
| [`databases/`](databases/) | Base unificada de 267 perfis de jogos (`game_profiles.toml`) e tabelas upstream Box64/FEX/GPU |
| [`docs/`](docs/) | Documentação técnica e relatórios: [`x64.md`](docs/x64.md), [`RELATORIO_DESEMPENHO_MIA3.md`](docs/RELATORIO_DESEMPENHO_MIA3.md) e [`knowledge_base/`](docs/knowledge_base/) (`DFDRECOMP_MASTER_PLAYBOOK.md`, estudos FEX/Box64/Winlator) |
| [`games/mgr/mgr.toml`](games/mgr/mgr.toml) | Manifesto `.toml` de referência completo (Metal Gear Rising: Revengeance PC x86) |
| [`tests/`](tests/) | Testes unitários, testes diferenciais contra Unicorn (Fases 2–5), validação do front-end x64/x86 ([`run_x64_frontend.sh`](tests/run_x64_frontend.sh)) e benchmarks ARM64 |
| [`tools/`](tools/) | Build dual-ABI Android NDK ([`build_android_libs.sh`](tools/build_android_libs.sh)) e coletor PGO para Android ([`pgo_collect_android.sh`](tools/pgo_collect_android.sh)) |
| [`third_party/`](third_party/) | Submódulos Git: `zydis` (v4.1.1), `sse2neon` e `unicorn` (opcional no host) |
| [`CMakeLists.txt`](CMakeLists.txt) e [`CMakePresets.json`](CMakePresets.json) | Sistema de build e presets (`linux-release`, `linux-debug`, `win-x64`, `android-armv8`, `android-armv8.2`) |

---

## 3. Guia Completo: Como Recompilar e Portar um Jogo de PC (32-bit e 64-bit)

### Fase 1 — Pré-requisitos e Build do DFDRecomp

**Dependências:** CMake 3.24+, Ninja, Clang/GCC com C++20 (ou MSVC no Windows x64), submódulos Git inicializados e Android NDK r28+ (para cross-compile Android ARM64).

```bash
# 1. Clonar com submódulos (Zydis, sse2neon, Unicorn)
git clone --recursive https://github.com/dfdx047/DFDRecomp.git
cd DFDRecomp

# 2. Compilar recompilador + runtime + testes no Linux (ou --preset win-x64 no Windows)
cmake --preset linux-release
cmake --build --preset linux-release -j$(nproc)

# 3. Rodar testes unitários e validação do front-end x64/x86
ctest --test-dir build/linux-release --output-on-failure
bash tests/run_x64_frontend.sh

# 4. Cross-compile das duas variantes Android ARM64 (ARMv8.0-a e ARMv8.2-a+rcpc)
export ANDROID_NDK_HOME=/caminho/para/android-ndk-r28
bash tools/build_android_libs.sh
```

---

### Fase 2 — Inspeção do Executável (PE32 x86 ou PE32+ x64)

Execute o `dfd_recomp` em modo de inspeção (`--report` e `--json`) antes de emitir código. Funciona tanto para **PE32 32-bit (x86)** quanto para **PE32+ 64-bit (x64)**:

```bash
./build/linux-release/recompiler/dfd_recomp \
    --pe /caminho/para/Jogo.exe \
    --report build/jogo_report.txt \
    --json build/jogo_catalog.json
```

Analise `build/jogo_report.txt` para verificar:
- Arquitetura (`PE32 x86` ou `PE32+ x64`), ImageBase (rebaseado em `0x10000000` no PE32+), entry point e seções;
- DLLs/APIs importadas (IAT e ordinais) para planejar os stubs HLE Win32/D3D/áudio;
- Cobertura de descoberta de funções (`.pdata`, callbacks em `.reloc`, vtables RTTI/heurísticas, tail calls) e tabelas de switch com limites provados.

---

### Fase 3 — Configuração do Manifesto `.toml`

Crie o manifesto do jogo seguindo [`games/mgr/mgr.toml`](games/mgr/mgr.toml). Todas as chaves abaixo são lidas por [`recompiler/src/config.cpp`](recompiler/src/config.cpp) e definidas em [`recompiler/include/dfd/config.hpp`](recompiler/include/dfd/config.hpp):

```toml
[game]
name = "Meu Jogo PC"
pe_path = "caminho/para/Jogo.exe"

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
output_dir = "generated/meujogo"
x87_80bit_functions = []          # Funções que exigem precisão x87 de 80 bits
setjmp_address = "0x00000000"     # VA de _setjmp3 do CRT do guest (0 = desligado)
longjmp_address = "0x00000000"    # VA de longjmp do CRT do guest

[functions]
extra = []                        # VAs extras descobertos via log do fallback Unicorn
exclude = []                      # Endereços de dados em .text que não são código

[functions.names]
"0x00401000" = "WinMainCRTStartup"

# Override manual de jump table de switch quando necessário:
# [[jump_tables]]
# branch_va = "0x00401234"
# table_va = "0x00405000"
# entry_count = 8
# entry_size = 4
# targets = ["0x00401300", "0x00401340"]
```

---

### Fase 4 — Geração de Código e Integração do Runtime

1. **Gerar os arquivos C++20 otimizados (x86 PE32):**
   ```bash
   ./build/linux-release/recompiler/dfd_recomp \
       --config games/meujogo/meujogo.toml \
       --profile-db databases/game_profiles.toml \
       --report build/meujogo_report.txt \
       --emit build/meujogo_gen \
       --flag-liveness \
       --abi-dead-flags \
       --no-comments
   ```
   *(Em executáveis PE32+ x64, `--report` e `--json` realizam toda a análise do front-end; `--emit` informa o bloqueio atual enquanto o emissor x64 descrito em [`docs/x64.md`](docs/x64.md) é finalizado.)*

2. **Ligar o código gerado ao `runtime/`:**
   - Compile os arquivos `dfd_gen_*.cpp` gerados como biblioteca estática ligada a `runtime/src/` (`memory.cpp`, `heap.cpp`, `runtime.cpp`, `guest_setjmp.cpp`, `kernel.cpp`, `win32_hle.cpp`, `env.cpp`, `dxt_etc2.cpp`, além de `android_platform.cpp` e `android_jni.cpp` no Android).
   - Registre APIs Win32, áudio, entrada e ponte gráfica (D3D9/DXVK COM) via `RegisterApi("dll", "func", handler)` e substitua funções CRT/quentes definindo símbolos fortes `sub_XXXXXXXX` (o código gerado emite aliases fracos).
   - Utilize o filtro de caminhos do host (`kernel.hpp`) para redirecionar aberturas de arquivo e saves para o armazenamento do app Android.
   - No Android, empacote ambas as bibliotecas geradas por [`tools/build_android_libs.sh`](tools/build_android_libs.sh) (`libdfd_runtime_v8.so` para `ARMv8.0` e `libdfd_runtime_v82.so` para `ARMv8.2+RCPC`), selecionadas em runtime por `CpuFeatureDetector.kt`.

3. **Variáveis de ambiente `DFD_*` do runtime ([`runtime/include/dfd/rt/env.hpp`](runtime/include/dfd/rt/env.hpp)):**
   - `DFD_GAME_DIR`, `DFD_SAVE_DIR` — redirecionamento de pastas do jogo e saves
   - `DFD_WIDTH`, `DFD_HEIGHT`, `DFD_FPS_LIMIT`, `DFD_DYNAMIC_RES`, `DFD_FULLSCREEN` — resolução e pacing
   - `DFD_USE_TURNIP`, `DFD_TU_AUTOTUNE`, `DFD_DXT_THREADS`, `DFD_DXVK_FI`, `DFD_DXVK_FI_QUALITY` — Vulkan/DXVK e transcodificação DXT→ETC2/RGBA8 para Mali
   - `DFD_THREADS`, `DFD_MAX_CPU`, `DFD_TSO_MODE`, `DFD_X87_PRECISION`, `DFD_FAST_ROUND`, `DFD_FAST_NAN`, `DFD_SSE_FLUSHTO0`, `DFD_ADPF` — CPU/SIMD e controle térmico
   - `DFD_LOG_LEVEL` (`0`–`3`), `DFD_LOG_API`, `DFD_LOG_FALLBACK`, `DFD_LOG_FILE` — diagnóstico

---

### Fase 5 — Depuração, Validação e Otimização Mobile

1. **Descoberta de funções faltantes e testes diferenciais com Unicorn:**
   - Ative `DFD_LOG_FALLBACK=1` em builds Desktop Linux (`unicorn_fallback.cpp`) para capturar chamadas indiretas (`x86_icall`) não mapeadas e listar os VAs exatos para `[functions].extra`.
   - Valide a semântica das instruções contra o Unicorn Engine usando `tests/run_phase3_difftest.cpp`, `tests/run_phase4_difftest.cpp` e `tests/run_phase5_console.cpp`.
2. **Flags de compilação recomendadas para `dfd_gen_*.cpp`:**
   ```cmake
   -O2 -fno-strict-aliasing -fwrapv -fno-math-errno -fno-trapping-math
   ```
   - Combine `--flag-liveness` com `--abi-dead-flags` (a análise de flags cruzando `CALL`/`RET` reduz em ~30% o código gerado).
3. **ABI Fixa ARM64, PGO e Profiling Mobile:**
   - Colete perfis PGO (SIGKILL-safe) diretamente no aparelho Android com [`tools/pgo_collect_android.sh`](tools/pgo_collect_android.sh).
   - Consulte [`docs/RELATORIO_DESEMPENHO_MIA3.md`](docs/RELATORIO_DESEMPENHO_MIA3.md) e [`docs/knowledge_base/DFDRECOMP_MASTER_PLAYBOOK.md`](docs/knowledge_base/DFDRECOMP_MASTER_PLAYBOOK.md) para detalhes da ABI fixa ARM64 (`x20..x28`), ADPF, Turnip Adreno 610 e monitor KGSL (Mi A3 SD665 elevado de **12,2 FPS para 27,6–29,7 FPS nativos**, +140%).

---

## 4. Licença

O código-fonte original do DFDRecomp é distribuído sob a [Licença MIT](LICENSE). Submódulos de terceiros em [`third_party/`](third_party/) mantêm suas respectivas licenças (`zydis`: MIT, `sse2neon`: MIT, `unicorn`: GPL-2.0 — dependência opcional apenas no host desktop, excluída por padrão nas builds Android).
