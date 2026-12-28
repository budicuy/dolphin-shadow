#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${SCRIPT_DIR}/build"
mkdir -p "${BUILD_DIR}"

llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/kernel32_minimal.def" -l "${BUILD_DIR}/kernel32_minimal.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/api_ms_win_core.def" -l "${BUILD_DIR}/api_ms_win_core.lib"

for name in hello_minimal hello_missing hello_runtime; do
    clang --target=x86_64-pc-windows-msvc \
        -ffreestanding -fno-stack-protector -mno-stack-arg-probe -O2 \
        -c "${SCRIPT_DIR}/${name}.c" \
        -o "${BUILD_DIR}/${name}.obj"
done

lld-link /subsystem:console /entry:mainCRTStartup /nodefaultlib /dynamicbase /highentropyva:no \
    /out:"${BUILD_DIR}/hello_minimal.exe" \
    "${BUILD_DIR}/hello_minimal.obj" \
    "${BUILD_DIR}/kernel32_minimal.lib"

lld-link /subsystem:console /entry:mainCRTStartup /nodefaultlib /dynamicbase /highentropyva:no \
    /out:"${BUILD_DIR}/hello_missing.exe" \
    "${BUILD_DIR}/hello_missing.obj" \
    "${BUILD_DIR}/kernel32_minimal.lib"

# Tempatkan api_ms_win_core.lib sebelum kernel32_minimal.lib agar GetCurrentProcessId
# pasti diimpor melalui api-ms-win-core-processthreads-l1-1-0.dll.
lld-link /subsystem:console /entry:mainCRTStartup /nodefaultlib /dynamicbase /highentropyva:no \
    /out:"${BUILD_DIR}/hello_runtime.exe" \
    "${BUILD_DIR}/hello_runtime.obj" \
    "${BUILD_DIR}/api_ms_win_core.lib" \
    "${BUILD_DIR}/kernel32_minimal.lib"
