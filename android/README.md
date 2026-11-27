# DFDRecomp Android App (Fase 6)

Este diretorio abrigara o launcher Android em Kotlin na Fase 6:
- Importacao da pasta do proprio jogo pelo utilizador (sem distribuir arquivos do jogo).
- Selecao automatica da biblioteca nativa (`armv8.2-a+rcpc` vs `armv8-a`, ex.: Snapdragon 665 / Mi A3) via `/proc/cpuinfo`.
- ADPF (`PerformanceHintManager`), afinidade big/little, suporte a Turnip via `libadrenotools` e overlay de FPS.
