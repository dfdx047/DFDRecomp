#!/usr/bin/env bash
# Compila as duas variantes ARM64 da biblioteca nativa DFDRecomp (armv8-a e armv8.2-a+rcpc)
# usando Android NDK r28 (Clang 19) e copia para android/app/src/main/jniLibs/arm64-v8a/.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$HOME/Android/Sdk/ndk/28.2.13676358}"
ENABLE_UNICORN="${DFD_ENABLE_UNICORN:-OFF}"

cd "$ROOT_DIR"

echo "[DFDRecomp] NDK: $ANDROID_NDK_HOME | Unicorn: $ENABLE_UNICORN"

cmake --preset android-armv8 -DDFD_ENABLE_UNICORN="$ENABLE_UNICORN" -DDFD_ANDROID_LIB_NAME=dfd_runtime_v8
cmake --build --preset android-armv8 -j"$(nproc)"

cmake --preset android-armv8.2 -DDFD_ENABLE_UNICORN="$ENABLE_UNICORN" -DDFD_ANDROID_LIB_NAME=dfd_runtime_v82
cmake --build --preset android-armv8.2 -j"$(nproc)"

OUT_DIR="$ROOT_DIR/android/app/src/main/jniLibs/arm64-v8a"
mkdir -p "$OUT_DIR"
cp build/android-armv8/runtime/libdfd_runtime_v8.so "$OUT_DIR/"
cp build/android-armv8.2/runtime/libdfd_runtime_v82.so "$OUT_DIR/"

echo "[DFDRecomp] Bibliotecas prontas em: $OUT_DIR"
ls -lh "$OUT_DIR"
