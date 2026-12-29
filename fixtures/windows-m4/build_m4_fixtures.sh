#!/usr/bin/env bash
# Copyright (c) budicuy by dolphin developer 2026
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${SCRIPT_DIR}/build"
mkdir -p "${BUILD_DIR}"

llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/kernel32_m4.def" -l "${BUILD_DIR}/kernel32_m4.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/advapi32_m4.def" -l "${BUILD_DIR}/advapi32_m4.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/bcrypt_m4.def" -l "${BUILD_DIR}/bcrypt_m4.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/winhttp_m4.def" -l "${BUILD_DIR}/winhttp_m4.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/rpcrt4_m4.def" -l "${BUILD_DIR}/rpcrt4_m4.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/psapi_m4.def" -l "${BUILD_DIR}/psapi_m4.lib"

clang --target=x86_64-pc-windows-msvc \
    -ffreestanding -fno-stack-protector -mno-stack-arg-probe -O2 \
    -c "${SCRIPT_DIR}/wave4a_loader_forward_test.c" \
    -o "${BUILD_DIR}/wave4a_loader_forward_test.obj"

lld-link /subsystem:console /entry:mainCRTStartup /nodefaultlib /dynamicbase /highentropyva:no \
    /out:"${BUILD_DIR}/wave4a_loader_forward_test.exe" \
    "${BUILD_DIR}/wave4a_loader_forward_test.obj" \
    "${BUILD_DIR}/kernel32_m4.lib"

clang --target=x86_64-pc-windows-msvc \
    -ffreestanding -fno-stack-protector -mno-stack-arg-probe -fexceptions -O2 \
    -c "${SCRIPT_DIR}/wave4b_seh_scm_devio_test.c" \
    -o "${BUILD_DIR}/wave4b_seh_scm_devio_test.obj"

lld-link /subsystem:console /entry:mainCRTStartup /nodefaultlib /dynamicbase /highentropyva:no \
    /out:"${BUILD_DIR}/wave4b_seh_scm_devio_test.exe" \
    "${BUILD_DIR}/wave4b_seh_scm_devio_test.obj" \
    "${BUILD_DIR}/kernel32_m4.lib" \
    "${BUILD_DIR}/advapi32_m4.lib"

clang --target=x86_64-pc-windows-msvc \
    -ffreestanding -fno-stack-protector -mno-stack-arg-probe -O2 \
    -c "${SCRIPT_DIR}/wave4c_sdk_gameplay_test.c" \
    -o "${BUILD_DIR}/wave4c_sdk_gameplay_test.obj"

lld-link /subsystem:console /entry:mainCRTStartup /nodefaultlib /dynamicbase /highentropyva:no \
    /out:"${BUILD_DIR}/wave4c_sdk_gameplay_test.exe" \
    "${BUILD_DIR}/wave4c_sdk_gameplay_test.obj" \
    "${BUILD_DIR}/kernel32_m4.lib" \
    "${BUILD_DIR}/bcrypt_m4.lib" \
    "${BUILD_DIR}/winhttp_m4.lib" \
    "${BUILD_DIR}/rpcrt4_m4.lib" \
    "${BUILD_DIR}/psapi_m4.lib"

ls -lh "${BUILD_DIR}/wave4a_loader_forward_test.exe" "${BUILD_DIR}/wave4b_seh_scm_devio_test.exe" "${BUILD_DIR}/wave4c_sdk_gameplay_test.exe"
