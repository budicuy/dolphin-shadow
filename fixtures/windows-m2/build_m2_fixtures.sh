#!/usr/bin/env bash
# Copyright (c) budicuy by dolphin developer 2026
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
BUILD_DIR="${SCRIPT_DIR}/build"
mkdir -p "${BUILD_DIR}"

python3 "${REPO_ROOT}/scripts/gen_dxbc_shaders.py" \
    --output "${SCRIPT_DIR}/dx11_shaders.h" --verify

for def in kernel32_m2 user32_m2 d3d11_m2 dxgi_m2; do
    llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/${def}.def" -l "${BUILD_DIR}/${def}.lib"
done

clang --target=x86_64-pc-windows-msvc \
    -ffreestanding -fno-stack-protector -mno-stack-arg-probe -O2 \
    -c "${SCRIPT_DIR}/dx11_triangle_test.c" \
    -o "${BUILD_DIR}/dx11_triangle_test.obj"

lld-link /subsystem:console /entry:mainCRTStartup /nodefaultlib /dynamicbase /highentropyva:no \
    /out:"${BUILD_DIR}/dx11_triangle_test.exe" \
    "${BUILD_DIR}/dx11_triangle_test.obj" \
    "${BUILD_DIR}/kernel32_m2.lib" \
    "${BUILD_DIR}/user32_m2.lib" \
    "${BUILD_DIR}/d3d11_m2.lib" \
    "${BUILD_DIR}/dxgi_m2.lib"

ls -lh "${BUILD_DIR}/dx11_triangle_test.exe"
