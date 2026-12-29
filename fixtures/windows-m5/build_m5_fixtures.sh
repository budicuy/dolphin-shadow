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

llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/dwmapi_m5b.def" -l "${BUILD_DIR}/dwmapi_m5b.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/winspool_m5b.def" -l "${BUILD_DIR}/winspool_m5b.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/uxtheme_m5b.def" -l "${BUILD_DIR}/uxtheme_m5b.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/shell32_m5b.def" -l "${BUILD_DIR}/shell32_m5b.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/shlwapi_m5b.def" -l "${BUILD_DIR}/shlwapi_m5b.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/oleaut32_m5b.def" -l "${BUILD_DIR}/oleaut32_m5b.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/kernel32_m5b.def" -l "${BUILD_DIR}/kernel32_m5b.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/user32_m5b.def" -l "${BUILD_DIR}/user32_m5b.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/gdi32_m5b.def" -l "${BUILD_DIR}/gdi32_m5b.lib"

clang --target=x86_64-pc-windows-msvc \
    -ffreestanding -fno-stack-protector -mno-stack-arg-probe -O2 \
    -c "${SCRIPT_DIR}/wave5b_cef_ordinals_test.c" \
    -o "${BUILD_DIR}/wave5b_cef_ordinals_test.obj"

lld-link /subsystem:console /entry:mainCRTStartup /nodefaultlib /dynamicbase /highentropyva:no \
    /out:"${BUILD_DIR}/wave5b_cef_ordinals_test.exe" \
    "${BUILD_DIR}/wave5b_cef_ordinals_test.obj" \
    "${BUILD_DIR}/kernel32_m5b.lib" \
    "${BUILD_DIR}/dwmapi_m5b.lib" \
    "${BUILD_DIR}/winspool_m5b.lib" \
    "${BUILD_DIR}/uxtheme_m5b.lib" \
    "${BUILD_DIR}/shell32_m5b.lib" \
    "${BUILD_DIR}/shlwapi_m5b.lib" \
    "${BUILD_DIR}/oleaut32_m5b.lib" \
    "${BUILD_DIR}/user32_m5b.lib" \
    "${BUILD_DIR}/gdi32_m5b.lib"

ls -lh "${BUILD_DIR}/wave5b_cef_ordinals_test.exe"

llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/kernel32_m5c.def" -l "${BUILD_DIR}/kernel32_m5c.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/advapi32_m5c.def" -l "${BUILD_DIR}/advapi32_m5c.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/user32_m5c.def" -l "${BUILD_DIR}/user32_m5c.lib"

clang --target=x86_64-pc-windows-msvc \
    -ffreestanding -fno-stack-protector -mno-stack-arg-probe -O2 \
    -c "${SCRIPT_DIR}/wave5c_token_crypto_format_test.c" \
    -o "${BUILD_DIR}/wave5c_token_crypto_format_test.obj"

lld-link /subsystem:console /entry:mainCRTStartup /nodefaultlib /dynamicbase /highentropyva:no \
    /out:"${BUILD_DIR}/wave5c_token_crypto_format_test.exe" \
    "${BUILD_DIR}/wave5c_token_crypto_format_test.obj" \
    "${BUILD_DIR}/kernel32_m5c.lib" \
    "${BUILD_DIR}/advapi32_m5c.lib" \
    "${BUILD_DIR}/user32_m5c.lib"

ls -lh "${BUILD_DIR}/wave5c_token_crypto_format_test.exe"
