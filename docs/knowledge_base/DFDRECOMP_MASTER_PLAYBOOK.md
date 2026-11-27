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
      - **ABI ARM64 com 6 registradores fixos (`-ffixed-x23..x28`, mantendo `x19..x22` livres para o Clang e `x18` intacto para Android ShadowCallStack!)**: mantém `EAX/ECX/EDX/ESP` (`w25/w24/w23/w26`), `cpu*` (`x27`) e `mem_base` (`x28`) residentes em registradores — e elide leituras/escritas de `EBX/ESI/EDI/EBP` em compile-time via `__builtin_constant_p`. **Lições críticas validadas no Clang 19 AArch64**: (a) reservar 9 registradores (`-ffixed-x20..x28`) deixa só `x19` callee-saved e explode o `RAGreedy` (3m50s/shard e +12% de spills); 6 fixos compila mais rápido e menor que o baseline! (b) leituras de `w23..w26` **DEVEM** ser `__asm__ volatile` atômico (sem `volatile`, o passe `Sink` do LLVM move `mov w?, w25` para depois de `bl callee`, corrompendo registradores!).
      - **`[[clang::preserve_all]]` folha com ZERO spills** em `x86_icall`, `recomp_dispatch_fast`, `x86_kernel` e helpers lentos — **duas regras de ouro validadas no Clang/LLVM 19 AArch64**:
        1. Nenhuma chamada a funções comuns (inclusive `__cxa_guard_acquire` de `static` local ou fallback `thread_local`) pode ficar no caminho quente da função `preserve_all`, senão o Clang salva `q8..q31` (24 registradores NEON) na pilha.
        2. **Bug real do backend LLVM 19 AArch64 (`AArch64FrameLowering` `stp imm7` overflow):** quando uma função marcada `preserve_all` salva >504 bytes de registradores callee-saved (ex.: `q8..q31` + `x9..x15` + `x19..x30` = `0x220` bytes após inlining guiado por PGO!), o LLVM 19 emite `stp x22, x21, [sp, #-0x200]` / `stp x20, x19, [sp, #-0x1f0]` (overflow de 7 bits com sinal!), corrompendo `x19..x22`! **Contorno definitivo:** despachar o slow-path por um trampolim assembly manual (`preserve_all` em 2 blocos de pilha `<= 384 B`, todos os offsets `<= 0x160`) que chama o C++ normal AAPCS64.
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
     1. Compilar build instrumentada com `-fprofile-generate` (em Android, usar `dfd::rt::pgo_tick_frame()` via `__llvm_profile_set_filename` + `__llvm_profile_write_file()` no `Present()` — nunca depender de `atexit`, pois `am force-stop` mata com `SIGKILL`!).
     2. Rodar 60–90 segundos de gameplay real no aparelho alvo -> coletar `.profraw` via `tools/pgo_collect_android.sh`.
     3. Mesclar com `llvm-profdata merge -o game.profdata *.profraw`.
     4. Recompilar a build final com `-fprofile-use=game.profdata -flto=thin` nos shards quentes + runtime -> inline automático entre shards das funções quentes e agrupamento hot/cold de páginas na L1 I-cache!
5. **Fase 5 — Runtime Android, Vulkan/DXVK/Turnip e Launcher**:
   - **Memória/Sinais**: espaço virtual de 4 GB + `preserve_highest32()`, proteção `BAD_SIGNAL` (`SEGV_MAPERR -> SEGV_ACCERR`), `SIGBUS` fixup, `mprotect` shadow dirty-page tracking para locks D3D9, `MGR_LUMA_EVERY=16` contra readbacks HDR `SYSTEMMEM`.
   - **Sincronização/Scheduler**: `FastCS` / tabelas O(1) para eventos/semáforos/mutexes, `futex` 3-estados + `WFE` spin-wait, `MAXCPU=4` em SoCs 4+4, afinidade Big.LITTLE (lógica/render nos BIG; áudio/I/O nos LITTLE), **ADPF** dinâmico (`APerformanceHintManager`).
   - **Gráficos**: DXVK 2.7.1 Native + Turnip v27.0.0 (`libadrenotools`) com perfil automático de GPU (`databases/turnip_adreno_profiles.json`), `d3d9.deviceLocalConstantBuffers=False` (UMA), `tu_override_uncached_as_cache_coherent=true`, `TU_AUTOTUNE_ALGO=prefer_gmem` na Adreno 610, upscaler `sgsr_fp16.frag`, `DXVK_FI` opcional e `kgsl_busy` para GPU % real sem root no HUD.
   - **UX Mobile Nativa**: controles contextuais automáticos (menus limpos por toque nativo, botão discreto `START` apenas durante cutscenes, botões de combate apenas no gameplay) + descriptografia paralela ZDT2 (<1 s).
