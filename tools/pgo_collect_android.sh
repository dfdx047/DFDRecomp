#!/usr/bin/env bash
# Coleta automatizada de PGO (Profile-Guided Optimization) em hardware Android real via ADB + NDK r28.
# Uso:
#   ./tools/pgo_collect_android.sh <serial_adb> <package_name> <saida.profdata> [ndk_dir]
set -euo pipefail

SERIAL="${1:?Informe o serial ADB (ex.: 192.168.1.136:5555)}"
PKG="${2:?Informe o pacote Android (ex.: com.dfdx047.zandatsu)}"
OUT_PROFDATA="${3:?Informe o caminho de saida .profdata}"
NDK_DIR="${4:-${ANDROID_NDK_HOME:-$HOME/Android/Sdk/ndk/28.2.13676358}}"
PROFDATA_BIN="${NDK_DIR}/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-profdata"

if [[ ! -x "$PROFDATA_BIN" ]]; then
    echo "[DFD-PGO] ERRO: llvm-profdata nao encontrado em: $PROFDATA_BIN" >&2
    exit 1
fi

TMP_DIR="$(mktemp -d /tmp/dfd_pgo_XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "[DFD-PGO] Listando arquivos .profraw em /data/data/${PKG}/files/pgo/..."
RAW_LIST="$(adb -s "$SERIAL" shell "run-as ${PKG} ls files/pgo 2>/dev/null || true" | tr -d '\r')"
if [[ -z "$RAW_LIST" ]]; then
    echo "[DFD-PGO] Nenhum .profraw encontrado em files/pgo/. Certifique-se de definir LLVM_PROFILE_FILE e encerrar o app." >&2
    exit 1
fi

COUNT=0
for f in $RAW_LIST; do
    [[ "$f" == *.profraw ]] || continue
    echo "[DFD-PGO] Puxando $f..."
    adb -s "$SERIAL" exec-out "run-as ${PKG} cat files/pgo/${f}" > "${TMP_DIR}/${f}"
    if [[ -s "${TMP_DIR}/${f}" ]]; then
        COUNT=$((COUNT + 1))
    else
        rm -f "${TMP_DIR}/${f}"
    fi
done

if [[ "$COUNT" -eq 0 ]]; then
    echo "[DFD-PGO] Nenhum .profraw valido coletado." >&2
    exit 1
fi

mkdir -p "$(dirname "$OUT_PROFDATA")"
"$PROFDATA_BIN" merge -output="$OUT_PROFDATA" "${TMP_DIR}"/*.profraw
echo "[DFD-PGO] Sucesso! ${COUNT} arquivo(s) mesclado(s) em: ${OUT_PROFDATA} ($(du -h "$OUT_PROFDATA" | cut -f1))"
