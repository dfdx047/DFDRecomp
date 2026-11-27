# Base de Conhecimento FEX-Emu para o DFDRecomp

> Consolidado a partir da análise completa do código-fonte de [FEX-Emu](https://github.com/FEX-Emu/FEX) (commit `a92baf0`).

## 1. Arquitetura de Passes de Otimização (Apenas 3 Passes + Folding na Construção)
O FEX moderno eliminou passes lentos redundantes (`ConstProp`, `DeadStoreElimination`, `CSE`) e concentra toda a otimização em:
1. **Folding ávido na construção de IR (`IREmitter.h`, `OpcodeDispatcher.h`, `Addressing.cpp`)**:
   - Pool circular de 32 constantes por bloco + inline de imediatos ARM64 (`ADD/SUB imm12`, bitmasks lógicos, `xzr`, `SIMM9`).
   - Cache de registradores por bloco em bitmasks de 64 bits (`Cached`, `Written`, `Partial`) com coalescing automático para `LDP`/`STP` no flush e `STP XZR, XZR` para zeros.
   - Folding de modos de endereçamento `[Segment + Base + Index*Scale + Disp]` direto em `[base, index, uxtw #scale]` / `[base, #imm12<<s]`, com proteção de wraparound 32-bit (`Disp` dentro de `[-16384, +16384)`).
   - Peepholes cruzados de criptografia (`SHA1`/`SHA256`) e máscaras `VPCMPEQ Y, Y` em `AVX2 Gather`.
2. **`X87StackOptimizationPass` (`x87StackOptimizationPass.cpp`)**:
   - Pilha virtual por bloco em **FastPath** (registradores SSA com `TopOffset` estático) + **SlowPath** irreversível quando lê slot de fora do bloco ou executa `FXRSTOR`/`FNINIT`/`FSTENV`.
   - **Bypass de largura de cópia (`Source` metadata)**: sequências `FLD mem32; FSTP mem32` ou `FLD mem64; FSTP mem64` sem operações aritméticas viram cópia bruta `LDR`/`STR` (evitando conversões f80/NaN).
   - **Atualização adiada de `AbridgedFTW`**: acumula `ValidMask`/`InvalidMask` localmente e faz um único `ORR`/`BIC` na saída.
   - **`X87ReducedPrecision=1`** (padrão no template Steam): usa IEEE-754 `double` (64 bits) em NEON nativo; exceções conhecidas documentadas em `databases/upstream/fex_appconfig/` (`AssassinsCreed_Dx9.exe` e `AssassinsCreed_Dx10.exe` exigem `X87ReducedPrecision=0`).
3. **`DeadFlagCalculationElimination` (`RedundantFlagCalculationElimination.cpp`)**:
   - Análise backward global por worklist com máscara de **6 bits** `{V, C, Z, N, P, A}`.
   - **`OP_INVALIDATEFLAGS` (crucial para compiladores estáticos / LLVM)**: marca explicitamente flags indefinidas no x86 (`AF` após `AND`/`OR`/`XOR`, `OF`/`CF` após `MUL`/`IMUL`/shifts) como *kills* na análise backward — elimina >90% das cadeias mortas de flags.
   - Downgrade automático: `AddWithFlags -> Add`, `SubWithFlags -> Sub`, `SubNZCV(x,0)+Jcc -> CBZ/CBNZ`, `TestNZ(8/16-bit) -> TestZ` (sem shift à esquerda de 24/16 bits!), remoção de `AXFLAG` quando `FCMP` alimenta direto um branch.
   - **Otimização global de Paridade (`OptimizeParity`)**: se todo `STOREPF` que alcança `PARITY` só grava `{0,1}` (ex.: `COMISS`), elimina a cascata de 3 `EOR`s.
4. **Peepholes Pós-RA (`RegisterAllocationPass.cpp`)**:
   - **`CDQ`/`CQO`/`XOR EDX,EDX` + `IDIV`/`DIV`**: reduz divisão 64/128 bits para `SDIV`/`UDIV` + `MSUB` nativos (evita `__divti3`).
   - Coalescing de `PUSH+PUSH` -> `STP` e `POP+POP` -> `LDP`.

## 2. ABI ARM64, `preserve_all` e Registradores Fixos
- `x28 = CpuStateFrame*`, `x25 = CallRetSP`, `x26 = PF` (byte bruto adiado), `x27 = AF` (`Src1 ^ Src2` adiado).
- **`RDX:RAX = x5:x4` e `RCX:RBX = x7:x6`** em pares par-ímpar contíguos para `CASPAL` (`CMPXCHG16B`) sem cópias!
- **`[[clang::preserve_all]]` nos helpers C++ de runtime** (`SupportsPreserveAllABI`): no Clang AArch64 (NDK r28 suporta nativamente!), preserva `x9..x15`, `x19..x29` e `v8..v31`, cortando drasticamente spills em chamadas a dispatch/fallback/imports.
- `DF` armazenado como byte assinado `+1`/`-1`: `MOVS`/`STOS` atualizam `ESI`/`EDI` em 1 instrução (`add xRDI, xRDI, xDF, lsl #log2(size)`).
- `CFInvertedABI = true`: mantém `C` invertido após `SUBS`/`CMP` (como o hardware ARM64 gera), invertendo apenas a condição dos branches sem custo extra.

## 3. Extensões ARMv8.x/v9 e Erratas Críticas de Hardware Mobile
- **`FEAT_AFP`** (`FPCR.NEP | AH | FIZ`):
  - `NEP=1`: `fadd s0, s0, s1` preserva os 96 bits superiores (elimina `ins` em toda instrução SSE escalar!).
  - `AH=1`: `fmin`/`fmax` passam a respeitar exatamente a semântica NaN/`±0.0` do x86 em 1 instrução!
  - `FIZ=1`: mapeia `MXCSR.DAZ` direto no hardware.
  - **Regra obrigatória**: limpar `NEP|AH|FIZ` antes de chamar qualquer função C++/Bionic/Vulkan do host!
- **`FEAT_RPRES`** (+ `AH=1`): eleva `frecpe`/`frsqrte` para 12 bits de precisão, igualando `RCPSS`/`RSQRTSS` do x86 em 1 instrução.
- **`FEAT_FRINTTS`**: `frint32z/x + fcvtzs` produzem exatamente `0x80000000` (integer indefinite) em overflow/NaN em 2 instruções sem branch.
- **`FEAT_FlagM` / `FEAT_FlagM2`**: `cfinv`, `setf8`, `setf16`, `rmif`, `axflag` (`fcmp + axflag` em 1 ciclo para `COMISS`/`UCOMISS`).
- **`FEAT_FCMA`**: `ADDSUBPS`/`ADDSUBPD` via `fcadd #90`.
- **`FEAT_ECV`**: `mrs xD, CNTVCTSS_EL0` elimina o `isb` serializante em `RDTSC`.
- **`FEAT_MOPS`**: `REP STOS`/`REP MOVS` -> `setp/setm/sete` e `cpyfp/cpyfm/cpyfe`.
- **Swap sem branch de arredondamento `MXCSR <-> FPCR`**: `rbit wT, wSrc; lsr wT, wT, #30; bfi xFPCR, xT, #22, #2`.
- **ERRATA ARM 3877900 (Cortex-X3 / X4 / X925 / Neoverse-V2/V3)**: `LDAPUR` (`LRCPC2`) executa como `LDAR` pesado — **SEMPRE desativar `LDAPUR` e usar `LDAPR`** se qualquer núcleo da CPU corresponder aos Part Numbers em `databases/arm64_errata.json`.
- **ERRATA Qualcomm Oryon (Snapdragon X / 8 Elite)**: `DC ZVA` gera stall severo e `RNDRRS` falha — desabilitar ambos.

## 4. Modelo de Memória TSO, Unity/Mono, Turnip UMA e SO Android
- **Elisão agressiva de TSO**:
  - `RSP`/pilha nunca precisa de TSO (`IsNonTSOReg`).
  - `VectorTSOEnabled=false` e `MemcpySetTSOEnabled=false` por padrão.
  - Leitura de **PE `/volatile:metadata`** (`LoadConfig`): desliga TSO no módulo inteiro e aplica barreira apenas nos RVAs exatos da `VolatileAccessTable`.
  - **Correção Unity/Mono SPSC (`MonoHacks`)**: mesmo com TSO desligado, força TSO em `MOV` com deslocamentos `0x80`, `0x84`, `0xC0`, `0xC4` (ponteiros de ringbuffer lock-free da Unity 2015+!).
- **Correção Adreno / Mesa Turnip UMA (`EnvironmentVariablesHandling.cpp:11-30`)**:
  - Definir **`tu_override_uncached_as_cache_coherent=true`** evita stalls catastróficos de `LDAPR`/`STLR` sobre buffers UMA sem cache no Adreno.
- **Spinlocks de baixo consumo ARM64 (`SpinWaitLock.h`)**: `ldaxr` + `wfe` + `ldar` em vez de busy-loop puro (reduz throttling térmico e contenção de barramento em big.LITTLE).
- **Sinais adiados sem syscall (`DeferredSignals.md`)**: contador `thread_local` + `mprotect(PROT_NONE)` em uma `InterruptFaultPage` + único `str xzr` ao sair da seção crítica (elimina 2 `rt_sigprocmask` por entrada/saída).
- **Alocador 32-bit**: manter todas as alocações do runtime acima de 4 GB e reservar os 4 GB baixos (ou arena fixa 4 GB) exclusivamente para o jogo x86-32.
- **Aviso `io_uring`**: nunca fazer passthrough de `io_uring` x86->ARM64 (`struct epoll_event` tem 12 bytes empacotados em x86 vs 16 bytes alinhados em ARM64).
