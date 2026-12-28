#!/usr/bin/env bash
# Copyright (c) budicuy by dolphin developer 2026
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${SCRIPT_DIR}/build"
mkdir -p "${BUILD_DIR}"

for def in kernel32_m3 advapi32_m3 bcrypt_m3 shell32_m3 ntdll_m3 ws2_32_m3 crypt32_m3 wintrust_m3 ole32_m3 winmm_m3 user32_m3 winhttp_m3 xinput_m3; do
    llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/${def}.def" -l "${BUILD_DIR}/${def}.lib"
done

clang --target=x86_64-pc-windows-msvc \
    -ffreestanding -fno-stack-protector -mno-stack-arg-probe -O2 \
    -c "${SCRIPT_DIR}/wave3a_child_helper.c" \
    -o "${BUILD_DIR}/wave3a_child_helper.obj"

lld-link /subsystem:console /entry:mainCRTStartup /nodefaultlib /dynamicbase /highentropyva:no \
    /out:"${BUILD_DIR}/wave3a_child_helper.exe" \
    "${BUILD_DIR}/wave3a_child_helper.obj" \
    "${BUILD_DIR}/kernel32_m3.lib"

clang --target=x86_64-pc-windows-msvc \
    -ffreestanding -fno-stack-protector -mno-stack-arg-probe -O2 \
    -c "${SCRIPT_DIR}/wave3a_prefix_process_test.c" \
    -o "${BUILD_DIR}/wave3a_prefix_process_test.obj"

lld-link /subsystem:console /entry:mainCRTStartup /nodefaultlib /dynamicbase /highentropyva:no \
    /out:"${BUILD_DIR}/wave3a_prefix_process_test.exe" \
    "${BUILD_DIR}/wave3a_prefix_process_test.obj" \
    "${BUILD_DIR}/kernel32_m3.lib" \
    "${BUILD_DIR}/advapi32_m3.lib" \
    "${BUILD_DIR}/bcrypt_m3.lib" \
    "${BUILD_DIR}/shell32_m3.lib" \
    "${BUILD_DIR}/ntdll_m3.lib"

clang --target=x86_64-pc-windows-msvc \
    -ffreestanding -fno-stack-protector -mno-stack-arg-probe -O2 \
    -c "${SCRIPT_DIR}/wave3b_net_win_audio_test.c" \
    -o "${BUILD_DIR}/wave3b_net_win_audio_test.obj"

lld-link /subsystem:console /entry:mainCRTStartup /nodefaultlib /dynamicbase /highentropyva:no \
    /out:"${BUILD_DIR}/wave3b_net_win_audio_test.exe" \
    "${BUILD_DIR}/wave3b_net_win_audio_test.obj" \
    "${BUILD_DIR}/kernel32_m3.lib" \
    "${BUILD_DIR}/ws2_32_m3.lib" \
    "${BUILD_DIR}/crypt32_m3.lib" \
    "${BUILD_DIR}/wintrust_m3.lib" \
    "${BUILD_DIR}/ole32_m3.lib" \
    "${BUILD_DIR}/winmm_m3.lib" \
    "${BUILD_DIR}/user32_m3.lib" \
    "${BUILD_DIR}/winhttp_m3.lib"

clang --target=x86_64-pc-windows-msvc \
    -ffreestanding -fno-stack-protector -mno-stack-arg-probe -O2 \
    -c "${SCRIPT_DIR}/wave3c_xinput_pointer_test.c" \
    -o "${BUILD_DIR}/wave3c_xinput_pointer_test.obj"

lld-link /subsystem:console /entry:mainCRTStartup /nodefaultlib /dynamicbase /highentropyva:no \
    /out:"${BUILD_DIR}/wave3c_xinput_pointer_test.exe" \
    "${BUILD_DIR}/wave3c_xinput_pointer_test.obj" \
    "${BUILD_DIR}/kernel32_m3.lib" \
    "${BUILD_DIR}/xinput_m3.lib" \
    "${BUILD_DIR}/user32_m3.lib"

ls -lh "${BUILD_DIR}/wave3a_child_helper.exe" "${BUILD_DIR}/wave3a_prefix_process_test.exe" "${BUILD_DIR}/wave3b_net_win_audio_test.exe" "${BUILD_DIR}/wave3c_xinput_pointer_test.exe"
