# Playbook Mestre DFDRecomp — Portando Qualquer Jogo PC (x86 PE32) para Android ARM64 a 60 FPS

Este documento unifica toda a engenharia extraída do **FEX-Emu**, **Box64**, **Winlator-Ludashi v5.0** e das validações reais do **Metal Gear Rising: Revengeance (PC)** no **Xiaomi Mi A3 (Snapdragon 665 / Adreno 610)**.

---

## 1. Pipeline Completo de Recompilação Estática (do `.exe` ao APK a 60 FPS)

1. **Fase 1 — Análise PE32 + Perfil Automático (`recompiler/`)**:
   - Carregar o `.exe`/`.dll` PE32 e consultar automaticamente `databases/game_profiles.toml` (267 perfis unificados de Box64 + FEX + DFDRecomp) e `databases/arm64_errata.json`.
   - Extrair entry point, exports, IAT, `.reloc`, `.pdata`, TLS, `/GS` SecurityCookie, SafeSEH, **PE `/volatile:metadata`** (tabela de RVAs voláteis para elisão cirúrgica de TSO), RTTI/vtables, jump tables de `switch` e assinaturas de engine (`UnityPlayer`/Mono SPSC `0x80/0x84/0xC0/0xC4`, Intel oneTBB).
2. **Fase 2 — Lifting C++20 Otimizado para ARM64**:
   - **Semântica exata validada contra Unicorn**:
     - `sar` de 8/16 bits com extensão de sinal explícita (`int8_t`/`int16_t`) — evita bugs críticos em `fxam -> xlatb` da CRT x87 (`atan2`/`pow`/`sqrt`/IK de física).
     - `PSHUFB` com máscara `& 0x8F` antes de NEON `vtbl`.
     - `MINPS`/`MAXPS` com `vcltq`/`vcgtq` + `vbslq` (semântica `src2`-wins em NaN e `±0.0`) ou `FEAT_AFP` (`FPCR.AH=1`).
     - `CVTT*2SI`/`CVTPS2DQ` com `0x80000000` (integer indefinite) usando `FEAT_FRINTTS` (`frint32z + fcvtzs`) quando disponível.
   - **Otimizações de CPU (onde nascem os 60 FPS!)**:
     - **Análise de vivacidade de flags de 6 bits (`{V,C,Z,N,P,A}`) + `OP_INVALIDATEFLAGS` (`poison` kills)** + elisão interprocedural (`SAFEFLAGS=0` para C/C++).
     - **ABI ARM64 com registradores fixos (`x19..x28`, preservando `x18` no Android!)**: mantém `EAX..EDI`, `cpu*` e `mem_base` residentes em registradores callee-saved — zera loads/stores de contexto e `mrs TPIDR_EL0` em chamadas diretas (`BL`/`RET` preservando hardware RAS!).
     - **`[[clang::preserve_all]]`** em `x86_icall`, `recomp_dispatch_fast`, `x86_kernel` e helpers lentos — elimina spills de registradores NEON/GPR nas fronteiras.
     - **NEON nativo (`float32x4_t` / `uint32x4_t` / `vzip`/`vuzp`/`__builtin_shufflevector`)** + liveness de upper-lanes (`xmms_unneeded`) + `SSE_FLUSHTO0` (`LDMXCSR -> FPCR.FZ`).
     - **x87 em `double` SSA por função** (`X87DOUBLE=1`, com bypass de cópia bruta `FLD/FSTP` e slow-path `noinline cold` para re-centragem da janela x87; `X87DOUBLE=2` opcional para jogos com CW de 24 bits e softfloat 80-bit opcional via TOML).
     - **`CDQ`/`XOR EDX,EDX` + `IDIV`/`DIV` narrowing** (evita `__divti3`), `PAUSE -> SEVL; WFE`, `REP MOVSB` em 8 bytes.
     - **`-fno-exceptions` (`siglongjmp` nas threads guest)** + eliminação de `RECOMP_BACKEDGE` em modo MT preemptivo.
3. **Fase 3 — Validação Diferencial Obrigatória (Unicorn)**:
   - Testar toda instrução inteira, x87, SSE/SSE2 e função crítica comparando registradores e memória contra **Unicorn Engine** (0 `DIFF` obrigatório antes de otimizar!).
4. **Fase 4 — Compilação ARM64 de Alta Densidade (Cortex-A73 / Cortex-X)**:
   - Dual-build `.so`: `-march=armv8-a` (ARMv8.0, Mi A3/SD665) e `-march=armv8.2-a+rcpc` (respeitando Errata 3877900: sem `LDAPUR` em Cortex-X3/X4/X925!).
   - **`-O2` global + `-O3` seletivo nos shards quentes** (protege o L1 I-cache de 64 KB do Cortex-A73).
   - **PGO (Profile-Guided Optimization) + ThinLTO (`-flto=thin`)**:
     1. Compilar build instrumentada com `-fprofile-generate=/data/data/<pkg>/files/pgo`.
     2. Rodar 60–90 segundos de gameplay real no aparelho alvo -> coletar `.profraw`.
     3. Mesclar com `llvm-profdata merge -o game.profdata *.profraw`.
     4. Recompilar a build final com `-fprofile-use=game.profdata -flto=thin` -> inline automático entre shards das funções quentes e agrupamento hot/cold de páginas na L1 I-cache!
5. **Fase 5 — Runtime Android, Vulkan/DXVK/Turnip e Launcher**:
   - **Memória/Sinais**: espaço virtual de 4 GB + `preserve_highest32()`, proteção `BAD_SIGNAL` (`SEGV_MAPERR -> SEGV_ACCERR`), `SIGBUS` fixup, `mprotect` shadow dirty-page tracking para locks D3D9, `MGR_LUMA_EVERY=16` contra readbacks HDR `SYSTEMMEM`.
   - **Sincronização/Scheduler**: `FastCS` / tabelas O(1) para eventos/semáforos/mutexes, `futex` 3-estados + `WFE` spin-wait, `MAXCPU=4` em SoCs 4+4, afinidade Big.LITTLE (lógica/render nos BIG; áudio/I/O nos LITTLE), **ADPF** dinâmico (`APerformanceHintManager`).
   - **Gráficos**: DXVK 2.7.1 Native + Turnip v27.0.0 (`libadrenotools`) com perfil automático de GPU (`databases/turnip_adreno_profiles.json`), `d3d9.deviceLocalConstantBuffers=False` (UMA), `tu_override_uncached_as_cache_coherent=true`, `TU_AUTOTUNE_ALGO=prefer_gmem` na Adreno 610, upscaler `sgsr_fp16.frag`, `DXVK_FI` opcional e `kgsl_busy` para GPU % real sem root no HUD.
   - **UX Mobile Nativa**: controles contextuais automáticos (menus limpos por toque nativo, botão discreto `START` apenas durante cutscenes, botões de combate apenas no gameplay) + descriptografia paralela ZDT2 (<1 s).
