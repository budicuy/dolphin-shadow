#!/usr/bin/env bash
# Copyright (c) budicuy by dolphin developer 2026
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${SCRIPT_DIR}/build"
mkdir -p "${BUILD_DIR}"

llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/kernel32_m5.def" -l "${BUILD_DIR}/kernel32_m5.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/dinput8_m5.def" -l "${BUILD_DIR}/dinput8_m5.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/shlwapi_m5.def" -l "${BUILD_DIR}/shlwapi_m5.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/user32_m5.def" -l "${BUILD_DIR}/user32_m5.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/ucrt_m5.def" -l "${BUILD_DIR}/ucrt_m5.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/vcruntime140_m5.def" -l "${BUILD_DIR}/vcruntime140_m5.lib"

clang --target=x86_64-pc-windows-msvc \
    -ffreestanding -fno-stack-protector -mno-stack-arg-probe -O2 \
    -c "${SCRIPT_DIR}/vcruntime140_disk_override.c" \
    -o "${BUILD_DIR}/vcruntime140_disk_override.obj"

lld-link /dll /entry:DllMain /nodefaultlib /dynamicbase /highentropyva:no \
    /def:"${SCRIPT_DIR}/vcruntime140_m5.def" \
    /out:"${BUILD_DIR}/vcruntime140_override_probe.dll" \
    "${BUILD_DIR}/vcruntime140_disk_override.obj"

clang --target=x86_64-pc-windows-msvc \
    -ffreestanding -fno-stack-protector -mno-stack-arg-probe -O2 \
    -c "${SCRIPT_DIR}/wave5a_plugins_ucrt_test.c" \
    -o "${BUILD_DIR}/wave5a_plugins_ucrt_test.obj"

lld-link /subsystem:console /entry:mainCRTStartup /nodefaultlib /dynamicbase /highentropyva:no \
    /out:"${BUILD_DIR}/wave5a_plugins_ucrt_test.exe" \
    "${BUILD_DIR}/wave5a_plugins_ucrt_test.obj" \
    "${BUILD_DIR}/kernel32_m5.lib" \
    "${BUILD_DIR}/dinput8_m5.lib" \
    "${BUILD_DIR}/shlwapi_m5.lib" \
    "${BUILD_DIR}/user32_m5.lib" \
    "${BUILD_DIR}/ucrt_m5.lib" \
    "${BUILD_DIR}/vcruntime140_m5.lib"

ls -lh "${BUILD_DIR}/wave5a_plugins_ucrt_test.exe" "${BUILD_DIR}/vcruntime140_override_probe.dll"
