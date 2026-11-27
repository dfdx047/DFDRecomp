# Base de Conhecimento Winlator-Ludashi (Android / Vulkan / Turnip / Adreno) para o DFDRecomp

> Consolidado a partir da análise completa de [StevenMXZ Winlator-Ludashi v5.0](https://github.com/StevenMXZ/Winlator-Ludashi) (commit `1659f3d`).

## 1. Driver Vulkan Turnip 27.0.0 (`FD610` / Adreno 610) & `libadrenotools`
- O Turnip 27.0.0 (`vulkan.ad07xx.so` / `libvulkan_freedreno.so`) suporta explicitamente **Adreno 610 (`FD610`, Snapdragon 665 / Mi A3)**, desbloqueando **Vulkan 1.3/1.4**, **Dynamic Rendering**, **Synchronization2**, **`VK_EXT_graphics_pipeline_library` (GPL)** e o compilador IR3 muito mais rápido que o driver Qualcomm stock (preso em Vulkan 1.1.128).
- **Injeção via `libadrenotools`**: usa `ADRENOTOOLS_DRIVER_CUSTOM`, `ADRENOTOOLS_DRIVER_PATH`, `ADRENOTOOLS_DRIVER_NAME`, `ADRENOTOOLS_HOOKS_PATH` e, para drivers proprietários Qualcomm, `ADRENOTOOLS_REDIRECT_DIR` + `qgl_config.txt` (via `libfile_redirect_hook.so`).
- **ARMADILHA CRÍTICA NA ADRENO 610 (NÃO COPIAR `sysmem` DO DEFAULT DO LUDASHI!)**:
  - O default global do Winlator-Ludashi usa `TU_DEBUG=noconform,sysmem` pensando em Adreno 7xx/8xx com alta largura de banda.
  - Na **Adreno 610** (LPDDR4X compartilhada de apenas ~14,9 GB/s), `sysmem` desliga o binning TBDR/GMEM e LRZ, saturando a banda de memória e derrubando o FPS!
  - **Configuração ótima para Adreno 610 (Mi A3 / SD665)**:
    - `TU_DEBUG=noconform` (ou testar `noconform,gmem`)
    - `TU_AUTOTUNE_ALGO=prefer_gmem` (ou `profiled`)
    - `FD_DEV_FEATURES=has_gmem_fast_clear=1:has_early_preamble=1`
    - `tu_override_uncached_as_cache_coherent=true` (correção UMA do FEX-Emu)
    - `MESA_SHADER_CACHE_DISABLE=false`, `MESA_SHADER_CACHE_MAX_SIZE=512MB`, `MESA_DISK_CACHE_SINGLE_FILE=1`
- **Catálogo completo de flags do Turnip / IR3**:
  - `TU_DEBUG`: `noconform`, `gmem`, `sysmem`, `nobin`, `forcebin`, `noubwc`, `nolrz`, `nolrzfc`, `push_consts_per_stage`, `rast_order`, `unaligned_store`, `dynamic`, `fdm`, `forcecb`, `nocb`, `deck_emu`.
  - `IR3_SHADER_DEBUG`: `nouboopt`, `nopreamble`, `noearlypreamble`, `nofp16`, `nocache`, `nodescprefetch`, `noaliastex`, `noaliasrt`.
  - `FD_DEV_FEATURES`: `has_gmem_fast_clear`, `has_early_preamble`, `has_fs_tex_prefetch`, `has_lrz_dir_tracking`, `has_lrz_feedback`, `has_8bpp_ubwc`, `has_coherent_ubwc_flag_caches`, `has_dp2acc`, `has_dp4acc`.

## 2. Disciplina Vulkan TBDR / GMEM para GPUs Mobile (Adreno & Mali)
Extraído de `VulkanRendererContext.cpp`, `VulkanRendererPipelineOpt.cpp`, `window.vert` e `displayx.cpp`:
1. **Nunca dar `LOAD` ou `STORE` desnecessário em RenderPasses**:
   - Usar `VK_ATTACHMENT_LOAD_OP_DONT_CARE` (ou `CLEAR`, que usa fast-clear na GMEM) sempre que o pass sobrescreve todo o alvo.
   - Usar `VK_ATTACHMENT_STORE_OP_DONT_CARE` em depth/stencil e alvos intermediários descartáveis (evita resolve inteiro GMEM -> LPDDR4X).
2. **Swapchain Pré-Rotacionado no Vertex Shader (`window.vert`)**:
   - Definir `swapchainCI.preTransform = caps.currentTransform` e rotacionar os vértices no VS; evita 1 passe inteiro de rotação de tela no SurfaceFlinger/HWC (economiza ~1–2 ms/quadro na Adreno 610).
3. **`VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR` + `blendEnable = VK_FALSE`** em passes opacos fullscreen.
4. **BCn nativo na Qualcomm (`0x5143`)**: nunca transcodificar DXT1/3/5/BC7 em Adreno (decodificação por hardware reduz 4×–8× a largura de banda); ativar transcodificação em threads (`dxt_etc2.cpp`) apenas em GPUs Mali sem BCn.
5. **Deleção diferida rastreada por fence (`deleteQueue`) + `VkPipelineCache` em disco**: nunca chamar `vkDeviceWaitIdle()` durante o gameplay.
6. **Upscalers de Passe Único em FP16 (`mediump`)** (incluídos em `runtime/shaders/sgsr_fp16.frag` e `fsr1_fp16.frag`):
   - **Qualcomm SGSR (`sgsr_fp16.frag`)**: executa em FP16 (2× ALU na Adreno 6xx) com `textureGather` no canal verde e **early-out (`edgeVote <= 12/255`)** retornando bilinear de hardware em regiões planas (<0,4 ms na Adreno 610!).
   - **FSR1 single-pass (`fsr1_fp16.frag`)**: early-out `edgeVote <= 8/255`, sem render target intermediário.

## 3. CPU, Afinidade Big.LITTLE, ADPF, Áudio e Telemetria KGSL sem Root
1. **Afinidade Big.LITTLE (`Container.java` + `process_helper.c`)**:
   - Para jogos 32-bit/WoW64 em SoCs 4+4 (como Snapdragon 665: cores `0–3` Kryo Silver A53, cores `4–7` Kryo Gold A73): fixar threads críticas (lógica, física, render) nos **4 núcleos BIG (`4–7`)** e relegar áudio (Wwise/Oboe), I/O de disco, compilação assíncrona de shaders e HUD aos **núcleos LITTLE (`0–3`)**.
   - **Atenção à saturação**: limitar o número de CPUs reportadas ao jogo (`MAXCPU=4` em SoCs 4+4) impede que o jogo crie 6–8 job workers disputando apenas 4 núcleos BIG com milhares de `futex` wakeups/s!
2. **ADPF (`APerformanceHintManager` — `displayx.cpp:387-441`)**:
   - Carregado dinamicamente via `dlopen("libandroid.so")` + `dlsym` (`APerformanceHint_getManager`, `createSession`, `reportActualWorkDuration`, `updateTargetWorkDuration`, `closeSession`) com fallback gracioso em Android < 12 (API 30).
   - Reportar a duração real do quadro em nanossegundos contra o alvo (`16.666.667 ns` para 60 FPS) incluindo TIDs das threads de simulação e renderização.
3. **Áudio Direto sem Daemon (`alsa-oboe` / AAudio)**:
   - Usar AAudio (com fallback OpenSL ES) direto no processo em thread LITTLE com ring-buffer lock-free (`AAUDIO_PERFORMANCE_MODE_LOW_LATENCY`).
4. **Input sem Busy-Wait (`fakeinput.cpp`)**:
   - Usar `ppoll` / eventos orientados a mudança de estado (delta diffing), mantendo 0% de CPU em repouso.
5. **Medição Real de Uso da GPU Adreno sem Root (`kgsl_busy.c`)**:
   - Quando o SELinux bloqueia `/sys/class/kgsl/kgsl-3d0/gpubusy`, abrir `/dev/kgsl-3d0` somente leitura, chamar `ioctl(IOCTL_KGSL_DEVICE_GETPROPERTY, KGSL_PROP_DEVICE_SHADOW)` para mapear (`mmap` RO) o memstore KGSL e amostrar timestamps submetidos vs concluídos a 1 ms em thread `nice=+10` — 0 submissões na GPU, 0 interferência no clock, funciona sem root no Mi A3!
6. **Geração de Quadros Vulkan Compute (`WFG` / `DXVK_FI`)**:
   - Fluxo óptico híbrido Farneback + DIS (ou blocos em Vulkan 1.3 via `DXVK_FI` + detecção automática de corte de cena) dobra a taxa exibida mantendo o jogo fluido em 40–60 FPS na tela mesmo quando o teto físico de CPU fica em 25–30 FPS.
