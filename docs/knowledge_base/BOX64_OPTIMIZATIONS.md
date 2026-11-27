# Base de Conhecimento Box64 para o DFDRecomp

> Consolidado a partir da análise completa de [Box64](https://github.com/ptitseb/box64) (v0.4.4+, HEAD `21cf1b4`), incluindo os **275 perfis reais** de `system/box64.box64rc` (importados em `databases/game_profiles.toml` e `databases/upstream/box64.box64rc`).

## 1. Lições da Base de 275 Jogos (`box64.box64rc`)
Padrões reais que mais destravam desempenho e corrigem bugs em jogos de PC no ARM64:
1. **Overrides por DLL (segredo do DXVK)**: `d3d8.dll`, `d3d9.dll`, `d3d10core.dll`, `d3d11.dll` e `dxgi.dll` recebem sempre **`STRONGMEM=0`, `SAFEFLAGS=0`, `BIGBLOCK=3`** — código C++11/Clang moderno já usa atômicos explícitos e nunca depende de TSO implícito nem de flags preservadas após `CALL`.
2. **Instaladores (`*setup*`, `*install*`, `msiexec`, `vcredist`)**: `DYNACACHE=0`, `SAFEFLAGS=2`, `BIGBLOCK=0`, `CALLRET=0` para evitar falhas em descompactadores auto-modificáveis.
3. **Perfis por Engine**:
   - **Unity / Mono / IL2CPP**: `STRONGMEM=1` + detecção automática de `UnityPlayer` (barreiras cirúrgicas apenas em `MOV` com offsets `0x80, 0x84, 0xC0, 0xC4`).
   - **Unreal Engine 4/5**: `SAFEFLAGS=0`, `BIGBLOCK=3`, `CALLRET=1`, `STRONGMEM=1`, `SSE_FLUSHTO0=1`; `SHAEXT=0` para bug antigo do OpenSSL; `FASTNAN=0, FASTROUND=0` se houver travamento de física/IA (`RoboCop`).
   - **Decima (HZD, Death Stranding)**: `RDTSC_1GHZ=1`, `STRONGMEM=1`, `SAFEFLAGS=0`, `AVX=2`.
   - **Ubisoft (Anvil/Dunia/Trackmania)**: `DIV0=1` (jogos que usam SEH `STATUS_INTEGER_DIVIDE_BY_ZERO` intencionalmente!), `SAFEFLAGS=2`, `MAXCPU=8`.
   - **Rockstar (RAGE: GTA5, RDR2)**: `SAFEFLAGS=2`, `STRONGMEM=1`, `DIRTY=2` (+50% em jogos que escrevem próximo ao código como `NeedForSpeedHeat.exe`).
   - **Jogos 32-bit DX9 / x87 / Recomp (`MassEffect.exe`, `gta3.exe`, `UnleashedRecomp.exe`, `MGR:R`)**:
     - `X87DOUBLE=1` (precisão `double` 64 bits em vez de `float` 32 bits) ou `X87DOUBLE=2` (emula precisão 24 bits da Control Word x87 quando D3D9 altera a CW sem `D3DCREATE_FPU_PRESERVE`).
     - `FASTROUND=2` (`UnleashedRecomp.exe`: checagem exata de `0x80000000` em overflow/NaN sem custo de sincronizar MXCSR).
     - `SSE_FLUSHTO0=1` (sincroniza `MXCSR.FZ/DAZ` com `FPCR.FZ`, eliminando stalls de 20–100 ciclos com denormais em física/DSP).
     - `MAXCPU=4` ou `8` (limita threads worker em engines de 2010–2016 que saturam CPUs Android big.LITTLE).

## 2. Pinagem de Registradores ARM64 & Regra Crítica do Android (`x18`)
- No Android ARM64, **`x18` É RESERVADO PARA ShadowCallStack (SCS) / TLS da plataforma** (como no `Box64EC`). O DFDRecomp **NUNCA** usa `x18` como registrador guest!
- Em x86-32 (apenas 8 GPRs, 8 XMMs, 8 x87), **todos os 8 GPRs + `cpu*` + `mem_base` cabem em `x19..x28`** (100% callee-saved no AAPCS64!), eliminando loads/stores de contexto e `mrs TPIDR_EL0` em toda função recompilada!
- **`neoncache` e Liveness de Sub-Lanes (`xmms_unneeded` / `xmmh_unneeded`)**:
  - No ARM64, `FADDS s1, s1, s0` zera bits `[127:32]`, obrigando `FADDS tmp + INS` se os lanes superiores estiverem vivos. Quando a análise backward prova que `[127:32]` estão mortos, emite-se **1 única instrução `FADDS s1, s1, s0`**!
  - `FXCH` vira renomeação em tempo de compilação (**0 instruções emitidas**).

## 3. Idiomas ARM64 / NEON Battle-Tested do Box64
- **`MINPS`/`MAXPS`/`MINPD`/`MAXPD` (semântica exata x86)**: **nunca** `FMIN`/`FMAX` puro sem `FEAT_AFP`! Usar 2 instruções: `FCMGT mask, v1, v0; BIF v0, v1, mask` (retorna `src2` se houver NaN ou `+0.0/-0.0`).
- **`MINSS`/`MAXSS`**: `FCMPS s0, s1; B.CC +8; INS/FMOV` (2–3 instruções, zero registrador de máscara).
- **`UCOMISS`/`FCOMI` sem branch (2 instruções)**: `fcmp s1, s2; fccmp s1, s2, #0b0101, vc` (gera `Z=1, C=0 [CF_inv=1], V=1 [PF=1]` para unordered/NaN).
- **`PSHUFB` (3 instruções)**: `MOVI mask, #0x8F; AND idx, src2, mask; TBL dst, {src1}, idx` (obrigatório mascarar com `0x8F` pois ARM64 `TBL` zera qualquer índice `>= 16`, enquanto x86 ignora bits `[6:4]`!).
- **`SHUFPS`/`PSHUFD` fast-paths**: `0x00/55/AA/FF -> DUP.4s`, `0x44/EE -> DUP.2d`, `0x4E -> EXT #8`, `0xB1 -> REV64.4s`, `0x39 -> EXT #4`, `0x93 -> EXT #12`.
- **`PMOVMSKB` sem branch (6 instruções)**: `USHR #7 -> USHL {0..7} -> UADDLV` (low + high) + `BFI`.
- **`PAUSE=3` (`SEVL; WFE` com `SKIP_SEVL`)**: primeira iteração do spin-loop tem custo 0 (consome evento local); iterações seguintes pulam `SEVL` direto para `WFE`, economizando energia e evitando starvation nos núcleos BIG.
- **`DIV`/`IDIV` 64-bit fast-path**: `SUB x2, xRDX, xRAX, ASR #63; CBZ x2, fast_sdiv` testa em 1 instrução se `RDX:RAX` cabe em 64 bits com sinal; `DIV0` detecta divisor 0 e `INT_MIN / -1` em 2 instruções (`SUB x5, x2, x2, SXTW; CBNZ w5, trap`).
- **`REP MOVSB` desenrolado**: se `DF==0` e `|RDI - RSI| >= 8`, copia em blocos de 8 bytes antes da cauda byte a byte.
- **Bug crítico de `LOCK CMPXCHG` 32-bit em x64**: quando `EAX == [mem]` (match), **NÃO** zerar os 32 bits superiores de `RAX`.
- **Atômicos `LOCK BTS/BTR/BTC`**: dividir índice por 8 (`ASR #3`) e usar `LDSETALB`/`LDCLRALB`/`LDEORALB` de 1 byte (sempre alinhado, nunca dispara `SIGBUS`).
- **`FEAT_LSE2` (`USCAT`)**: alinhamento só exige fallback lento quando `(addr & 0xF) > (16 - size)` (cruzamento de grânulo de 16 bytes).
- **Isolamento Intel oneTBB (`tbb.c`)**: detectar RTTI `N3tbb6detail2r110task_proxyE` e aplicar `STRONGMEM=4` apenas na janela ±128 KB do scheduler TBB.

## 4. Correções de Memória, Sinais, SEH e Timers no Android
- **`BAD_SIGNAL` no Android (`signals.c:1045`)**: kernels Android reportam `SEGV_MAPERR (1)` ao escrever em páginas `PROT_READ` — sempre consultar a tabela interna de VMAs para reclassificar para `SEGV_ACCERR (2)`.
- **`SIGBUS` Fixup (`sigtools.c`)**: decodificar instruções `STLUR`/`LDAPUR`/`STR`/`LDR` desalinhadas no handler e emular byte-a-byte (com blacklist do endereço).
- **`preserve_highest32()` e `RESERVE_HIGH`**: proteger `0xFFFF0000..0xFFFFFFFF` e opcionalmente >4 GB com `PROT_NONE | MAP_NORESERVE` para evitar colisões de ponteiros.
- **Escala de `RDTSC` (`core.c:176-214`)**: deslocar `CNTVCT_EL0` (`19,2 MHz` no Snapdragon) à esquerda (`<< 7` -> `2,4576 GHz`) para manter frequência aparente `>= 2 GHz`, com opção `RDTSC_1GHZ` (fallback `CLOCK_MONOTONIC_COARSE`) para engines tipo Decima.
- **Alinhamento 64 KB**: manter granularidade de 64 KB em `VirtualAlloc` mesmo em Android com páginas de 4 KB ou 16 KB.
