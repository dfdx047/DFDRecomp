<p align="center">
  <img src="docs/assets/banner.png" alt="DFDRecomp — Recompilador Binario Estático para Juegos de PC 32-bit (x86) y 64-bit (x64)" width="100%">
</p>

<h1 align="center">DFDRecomp</h1>

<p align="center">
  <strong>Recompilador binario estático (ahead-of-time) y runtime nativo ARM64 / Linux para juegos de PC Windows de 32 bits (x86 PE32) y 64 bits (x64 PE32+).</strong>
</p>

<p align="center">
  <a href="https://github.com/dfdx047/DFDRecomp/releases/latest"><img alt="Última Versión" src="https://img.shields.io/github/v/release/dfdx047/DFDRecomp?include_prereleases&style=for-the-badge&color=06B6D4&labelColor=0F172A"></a>
  <a href="https://github.com/dfdx047/DFDRecomp/releases"><img alt="Descargas Totales" src="https://img.shields.io/github/downloads/dfdx047/DFDRecomp/total?style=for-the-badge&color=0891B2&labelColor=0F172A"></a>
  <a href="https://github.com/dfdx047/DFDRecomp/stargazers"><img alt="Estrellas en GitHub" src="https://img.shields.io/github/stars/dfdx047/DFDRecomp?style=for-the-badge&color=818CF8&labelColor=0F172A"></a>
  <a href="LICENSE"><img alt="Licencia MIT" src="https://img.shields.io/badge/License-MIT-1E293B?style=for-the-badge&labelColor=0F172A"></a>
  <img alt="Arquitectura" src="https://img.shields.io/badge/Arch-x86%20%7C%20x64%20%E2%86%92%20ARM64%20C%2B%2B20-4F46E5?style=for-the-badge&labelColor=0F172A">
</p>

<p align="center">
  <a href="https://discord.gg/nXSANX9V6k"><img alt="Discord" src="https://img.shields.io/badge/Discord-Comunidad-5865F2?style=for-the-badge&logo=discord&logoColor=white"></a>
  <a href="https://www.youtube.com/@DFDX47"><img alt="YouTube" src="https://img.shields.io/badge/YouTube-DFDX47-FF0000?style=for-the-badge&logo=youtube&logoColor=white"></a>
  <a href="https://ko-fi.com/dfdx047"><img alt="Ko-fi" src="https://img.shields.io/badge/Ko--fi-Apoyar-FF5E5B?style=for-the-badge&logo=ko-fi&logoColor=white"></a>
  <a href="https://github.com/dfdx047"><img alt="GitHub" src="https://img.shields.io/badge/GitHub-dfdx047-181717?style=for-the-badge&logo=github&logoColor=white"></a>
</p>

<p align="center">
  <a href="README.md">English</a> | <a href="README.pt-BR.md">Português (Brasil)</a> | <strong>Español</strong>
</p>

---

## 1. Visión General y Arquitectura (x86 32-bit y x64 64-bit)

**DFDRecomp** traduce ejecutables de juegos de PC Windows de forma estática a archivos fuente C++20 portables (`dfd_gen_*.cpp`), compilados anticipadamente con Clang/GCC para **Linux x64** y **Android ARM64** (`ARMv8.0-a` y `ARMv8.2-a+rcpc`), ejecutándose sin JIT ni emulador de CPU sobre un runtime ligero Win32/COM HLE y **DXVK/Vulkan**.

> **Aviso Legal:** DFDRecomp no distribuye ejecutables, DLLs ni assets de juegos comerciales. Cada port requiere la copia legal propia del usuario.

```mermaid
flowchart LR
    A["Ejecutable PE32 (x86) / PE32+ (x64)"] --> B["Loader PE y Decodificador Zydis v4.1"]
    B --> C["Analizador Estático (CFG, .pdata, .reloc, VTables RTTI, Switches)"]
    C --> D["Codegen C++20 (Vivacidad de Flags, x87, SSE→NEON, setjmp/longjmp)"]
    D --> E["Runtime DFD (Memoria, GuestHeap, Kernel, Win32 HLE, Filtro de Rutas)"]
    E --> F["Destinos: Host Linux x64 / Android ARM64 (.so + JNI + DXVK)"]
```

### Estado Validado por Arquitectura (x86 32-bit vs. x64 64-bit)

| Módulo | x86 32-bit (`PE32`) | x64 64-bit (`PE32+`) | Referencia de Código |
|---|---|---|---|
| Parser PE, Imports y Relocaciones | **Producción** (PE32, IAT, `.reloc`, TLS, LoadConfig `/GS`, SafeSEH) | **Validado** (Máquina `0x8664`, cabecera `0x20B`, thunks de 8 bytes/ordinal, relocaciones DIR64 rebasadas a `0x10000000`) | [`recompiler/src/pe_image.cpp`](recompiler/src/pe_image.cpp) |
| Decodificación (Zydis v4.1.1) | **Producción** (`LEGACY_32`) | **Validado** (`LONG_64`, resolución RIP-relative, llamadas indirectas a imports) | [`recompiler/src/analyzer.cpp`](recompiler/src/analyzer.cpp) |
| Descubrimiento de Funciones y Switches | **Producción** (Entry, exports, TLS, SafeSEH, `.pdata`, calls, vtables RTTI + heurística, switches de 1 y 2 niveles) | **Validado** (Semillas `.pdata`, switches relativos `lea [rip+X] + movsxd + add + jmp` con límite probado) | [`recompiler/src/analyzer.cpp`](recompiler/src/analyzer.cpp), [`tests/run_x64_frontend.sh`](tests/run_x64_frontend.sh) |
| Generación C++20 (`--emit`) | **Producción** (`dfd_gen_*.cpp`, vivacidad de flags entre `CALL`/`RET` -30% tamaño, x87, SSE/SSE2/SSE3 vía `sse2neon`, MMX, SEH `fs:[0]`, `setjmp`/`longjmp`) | **En progreso** (`--emit` rechaza PE32+ con mensaje claro; diseño y hoja de ruta en [`docs/x64.md`](docs/x64.md)) | [`recompiler/src/codegen.cpp`](recompiler/src/codegen.cpp), [`recompiler/src/codegen_fp_simd.cpp`](recompiler/src/codegen_fp_simd.cpp), [`docs/x64.md`](docs/x64.md) |
| Runtime Nativo y Win32 HLE | **Producción** (mapa virtual 4 GB, `GuestHeap` O(1), hilos reales TIB/TLS, filtro de rutas host, fallback Unicorn, ABI fija ARM64 `x20..x28`, ADPF, KGSL) | **Planificado** (modelo x64 con direcciones de 32 bits + `X86Context64` + Win64 HLE según [`docs/x64.md`](docs/x64.md)) | [`runtime/src/`](runtime/src/) |
| Juegos Comerciales Validados | **Dark Souls: Prepare to Die Edition (PC)** (91.941 funciones, Bonfire Android) y **Metal Gear Rising: Revengeance (PC)** (+140% FPS en Mi A3) | Regresión de front-end verificada (`tests/sample_guest_x64.c`) | [`docs/RELATORIO_DESEMPENHO_MIA3.md`](docs/RELATORIO_DESEMPENHO_MIA3.md) |

---

## 2. Mapa Completo del Repositorio

| Ruta | Función |
|---|---|
| [`recompiler/`](recompiler/) | Recompilador estático host en C++20 (`dfd_recomp`): cargador PE32/PE32+, analizador Zydis, generador C++20, base de perfiles y exportador de reportes/JSON |
| [`runtime/`](runtime/) | Runtime C++20 + ensamblador ARM64: memoria virtual 4 GB, `GuestHeap`, kernel/hilos, Win32 HLE, `setjmp`/`longjmp`, SIMD `sse2neon`, DXT→ETC2/RGBA8, fallback Unicorn, JNI/ADPF Android y shaders FP16 (`runtime/shaders/`) |
| [`android/`](android/) | App launcher Android en Kotlin con importación SAF y selección dinámica ARMv8.0 / ARMv8.2 |
| [`databases/`](databases/) | Base unificada de 267 perfiles de juegos (`game_profiles.toml`) y tablas upstream Box64/FEX/GPU |
| [`docs/`](docs/) | Documentación técnica e informes: [`x64.md`](docs/x64.md), [`RELATORIO_DESEMPENHO_MIA3.md`](docs/RELATORIO_DESEMPENHO_MIA3.md) y [`knowledge_base/`](docs/knowledge_base/) (`DFDRECOMP_MASTER_PLAYBOOK.md`) |
| [`games/mgr/mgr.toml`](games/mgr/mgr.toml) | Manifiesto `.toml` de referencia completo (Metal Gear Rising: Revengeance PC x86) |
| [`tests/`](tests/) | Pruebas unitarias, pruebas diferenciales Unicorn (Fases 2–5), script front-end x64/x86 ([`run_x64_frontend.sh`](tests/run_x64_frontend.sh)) y benchmarks ARM64 |
| [`tools/`](tools/) | Compilación dual-ABI Android NDK ([`build_android_libs.sh`](tools/build_android_libs.sh)) y colector PGO ([`pgo_collect_android.sh`](tools/pgo_collect_android.sh)) |
| [`third_party/`](third_party/) | Submódulos Git: `zydis` (v4.1.1), `sse2neon` y `unicorn` (opcional en host) |
| [`CMakeLists.txt`](CMakeLists.txt) y [`CMakePresets.json`](CMakePresets.json) | Sistema de compilación y presets (`linux-release`, `linux-debug`, `win-x64`, `android-armv8`, `android-armv8.2`) |

---

## 3. Guía Completa: Cómo Recompilar y Portar un Juego de PC (32-bit y 64-bit)

### Fase 1 — Prerrequisitos y Compilación de DFDRecomp

**Requisitos:** CMake 3.24+, Ninja, Clang/GCC con C++20 (o MSVC en Windows x64), submódulos Git inicializados y Android NDK r28+ (para compilación cruzada Android ARM64).

```bash
# 1. Clonar con submódulos (Zydis, sse2neon, Unicorn)
git clone --recursive https://github.com/dfdx047/DFDRecomp.git
cd DFDRecomp

# 2. Compilar recompilador + runtime + pruebas en Linux (o --preset win-x64 en Windows)
cmake --preset linux-release
cmake --build --preset linux-release -j$(nproc)

# 3. Ejecutar pruebas unitarias y validación del front-end x64/x86
ctest --test-dir build/linux-release --output-on-failure
bash tests/run_x64_frontend.sh

# 4. Compilación cruzada de ambas variantes Android ARM64 (ARMv8.0-a y ARMv8.2-a+rcpc)
export ANDROID_NDK_HOME=/ruta/a/android-ndk-r28
bash tools/build_android_libs.sh
```

---

### Fase 2 — Inspección del Ejecutable (PE32 x86 o PE32+ x64)

Ejecuta `dfd_recomp` en modo inspección (`--report` y `--json`) antes de generar código. Funciona tanto para **PE32 32-bit (x86)** como para **PE32+ 64-bit (x64)**:

```bash
./build/linux-release/recompiler/dfd_recomp \
    --pe /ruta/a/Juego.exe \
    --report build/juego_report.txt \
    --json build/juego_catalog.json
```

Revisa `build/juego_report.txt` para verificar:
- Arquitectura (`PE32 x86` o `PE32+ x64`), ImageBase (rebasada en `0x10000000` en PE32+), punto de entrada y secciones;
- DLLs/APIs importadas (IAT y ordinales) para planificar los stubs HLE Win32/D3D/audio;
- Cobertura de descubrimiento de funciones (`.pdata`, callbacks en `.reloc`, vtables RTTI/heurísticas, tail calls) y tablas de switch con límites probados.

---

### Fase 3 — Configuración del Manifiesto `.toml`

Crea el manifiesto basado en [`games/mgr/mgr.toml`](games/mgr/mgr.toml). Todas las opciones son cargadas por [`recompiler/src/config.cpp`](recompiler/src/config.cpp) y definidas en [`recompiler/include/dfd/config.hpp`](recompiler/include/dfd/config.hpp):

```toml
[game]
name = "Mi Juego PC"
pe_path = "ruta/a/Juego.exe"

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
output_dir = "generated/mijuego"
x87_80bit_functions = []          # Funciones que requieren precisión x87 de 80 bits
setjmp_address = "0x00000000"     # VA de _setjmp3 del CRT del guest (0 = desactivado)
longjmp_address = "0x00000000"    # VA de longjmp del CRT del guest

[functions]
extra = []                        # VAs adicionales encontrados vía logs de fallback Unicorn
exclude = []                      # Regiones de datos dentro de .text a ignorar

[functions.names]
"0x00401000" = "WinMainCRTStartup"

# Override manual de jump table de switch si es necesario:
# [[jump_tables]]
# branch_va = "0x00401234"
# table_va = "0x00405000"
# entry_count = 8
# entry_size = 4
# targets = ["0x00401300", "0x00401340"]
```

---

### Fase 4 — Generación de Código e Integración del Runtime

1. **Generar archivos C++20 optimizados (x86 PE32):**
   ```bash
   ./build/linux-release/recompiler/dfd_recomp \
       --config games/mijuego/mijuego.toml \
       --profile-db databases/game_profiles.toml \
       --report build/mijuego_report.txt \
       --emit build/mijuego_gen \
       --flag-liveness \
       --abi-dead-flags \
       --no-comments
   ```
   *(En ejecutables PE32+ x64, `--report` y `--json` completan el análisis del front-end; `--emit` devuelve un diagnóstico explícito mientras se completa el emisor x64 detallado en [`docs/x64.md`](docs/x64.md).)*

2. **Enlazar código generado con `runtime/`:**
   - Compila los shards `dfd_gen_*.cpp` como biblioteca estática enlazada con `runtime/src/` (`memory.cpp`, `heap.cpp`, `runtime.cpp`, `guest_setjmp.cpp`, `kernel.cpp`, `win32_hle.cpp`, `env.cpp`, `dxt_etc2.cpp`, más `android_platform.cpp` / `android_jni.cpp` en Android).
   - Registra APIs Win32, audio, entrada y puente gráfico (D3D9/DXVK COM) con `RegisterApi("dll", "func", handler)` y sobrescribe funciones CRT/calientes mediante símbolos fuertes `sub_XXXXXXXX`.
   - Usa el filtro de rutas del host (`kernel.hpp`) para redirigir archivos y partidas guardadas en Android.
   - En Android, empaqueta `libdfd_runtime_v8.so` (`-march=armv8-a`) y `libdfd_runtime_v82.so` (`-march=armv8.2-a+rcpc`) generadas por [`tools/build_android_libs.sh`](tools/build_android_libs.sh).

3. **Variables de entorno `DFD_*` del runtime ([`runtime/include/dfd/rt/env.hpp`](runtime/include/dfd/rt/env.hpp)):**
   - `DFD_GAME_DIR`, `DFD_SAVE_DIR` — redirección de directorios del juego y guardados
   - `DFD_WIDTH`, `DFD_HEIGHT`, `DFD_FPS_LIMIT`, `DFD_DYNAMIC_RES`, `DFD_FULLSCREEN` — resolución y pacing
   - `DFD_USE_TURNIP`, `DFD_TU_AUTOTUNE`, `DFD_DXT_THREADS`, `DFD_DXVK_FI`, `DFD_DXVK_FI_QUALITY` — Vulkan/DXVK y DXT→ETC2/RGBA8 para Mali
   - `DFD_THREADS`, `DFD_MAX_CPU`, `DFD_TSO_MODE`, `DFD_X87_PRECISION`, `DFD_FAST_ROUND`, `DFD_FAST_NAN`, `DFD_SSE_FLUSHTO0`, `DFD_ADPF` — CPU/SIMD y control térmico
   - `DFD_LOG_LEVEL` (`0`–`3`), `DFD_LOG_API`, `DFD_LOG_FALLBACK`, `DFD_LOG_FILE` — diagnóstico

---

### Fase 5 — Depuración, Validación y Optimización Móvil

1. **Funciones faltantes y pruebas diferenciales con Unicorn:**
   - Activa `DFD_LOG_FALLBACK=1` en compilaciones Desktop Linux (`unicorn_fallback.cpp`) para capturar llamadas indirectas (`x86_icall`) y registrar los VAs exactos para `[functions].extra`.
   - Valida la semántica de instrucciones frente a Unicorn Engine con `tests/run_phase3_difftest.cpp`, `tests/run_phase4_difftest.cpp` y `tests/run_phase5_console.cpp`.
2. **Flags de compilación recomendadas para `dfd_gen_*.cpp`:**
   ```cmake
   -O2 -fno-strict-aliasing -fwrapv -fno-math-errno -fno-trapping-math
   ```
   - Combina `--flag-liveness` y `--abi-dead-flags` (el análisis de flags a través de `CALL`/`RET` reduce ~30% el tamaño del código generado).
3. **ABI Fija ARM64, PGO y Profiling Móvil:**
   - Recolecta perfiles PGO en dispositivos Android reales con [`tools/pgo_collect_android.sh`](tools/pgo_collect_android.sh).
   - Consulta [`docs/RELATORIO_DESEMPENHO_MIA3.md`](docs/RELATORIO_DESEMPENHO_MIA3.md) y [`docs/knowledge_base/DFDRECOMP_MASTER_PLAYBOOK.md`](docs/knowledge_base/DFDRECOMP_MASTER_PLAYBOOK.md) para ver resultados de ABI fija ARM64 (`x20..x28`), ADPF, Turnip Adreno 610 y KGSL (Mi A3 SD665 pasó de **12,2 FPS a 27,6–29,7 FPS nativos**, +140%).

---

## 4. Licencia

El código fuente original de DFDRecomp se publica bajo la [Licencia MIT](LICENSE). Los submódulos de terceros en [`third_party/`](third_party/) conservan sus licencias respectivas (`zydis`: MIT, `sse2neon`: MIT, `unicorn`: GPL-2.0 — dependencia opcional solo para host desktop, excluida por defecto en Android).
