#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${SCRIPT_DIR}/build"
mkdir -p "${BUILD_DIR}"

llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/kernel32_m1.def" -l "${BUILD_DIR}/kernel32_m1.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/msvcrt_m1.def" -l "${BUILD_DIR}/msvcrt_m1.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/plugin_core.def" -l "${BUILD_DIR}/plugin_core.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/advapi32_m1.def" -l "${BUILD_DIR}/advapi32_m1.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/setupapi_m1.def" -l "${BUILD_DIR}/setupapi_m1.lib"
llvm-dlltool -m i386:x86-64 -d "${SCRIPT_DIR}/version_m1.def" -l "${BUILD_DIR}/version_m1.lib"

for name in plugin_core plugin_forwarder module_loader_test crt_fs_tls_test threads_sync_vm_test wave2a_dxvk_prep_test; do
    clang --target=x86_64-pc-windows-msvc \
        -ffreestanding -fno-stack-protector -mno-stack-arg-probe -O2 \
        -c "${SCRIPT_DIR}/${name}.c" \
        -o "${BUILD_DIR}/${name}.obj"
done

# Kompilasi fixture SEH tanpa -fno-unwind-tables agar clang memancarkan .pdata/.xdata nyata.
clang --target=x86_64-pc-windows-msvc \
    -ffreestanding -fno-stack-protector -mno-stack-arg-probe -funwind-tables -O2 \
    -c "${SCRIPT_DIR}/seh_unwind_test.c" \
    -o "${BUILD_DIR}/seh_unwind_test.obj"

lld-link /dll /entry:DllMain /nodefaultlib /dynamicbase /highentropyva:no \
    /def:"${SCRIPT_DIR}/plugin_core.def" \
    /out:"${BUILD_DIR}/plugin_core.dll" \
    "${BUILD_DIR}/plugin_core.obj" \
    "${BUILD_DIR}/kernel32_m1.lib"

lld-link /dll /entry:DllMain /nodefaultlib /dynamicbase /highentropyva:no \
    /def:"${SCRIPT_DIR}/plugin_forwarder.def" \
    /out:"${BUILD_DIR}/plugin_forwarder.dll" \
    "${BUILD_DIR}/plugin_forwarder.obj" \
    "${BUILD_DIR}/plugin_core.lib" \
    "${BUILD_DIR}/kernel32_m1.lib"

lld-link /subsystem:console /entry:mainCRTStartup /nodefaultlib /dynamicbase /highentropyva:no \
    /out:"${BUILD_DIR}/module_loader_test.exe" \
    "${BUILD_DIR}/module_loader_test.obj" \
    "${BUILD_DIR}/kernel32_m1.lib"

lld-link /subsystem:console /entry:mainCRTStartup /nodefaultlib /dynamicbase /highentropyva:no \
    /out:"${BUILD_DIR}/crt_fs_tls_test.exe" \
    "${BUILD_DIR}/crt_fs_tls_test.obj" \
    "${BUILD_DIR}/kernel32_m1.lib" \
    "${BUILD_DIR}/msvcrt_m1.lib"

lld-link /subsystem:console /entry:mainCRTStartup /nodefaultlib /dynamicbase /highentropyva:no \
    /out:"${BUILD_DIR}/threads_sync_vm_test.exe" \
    "${BUILD_DIR}/threads_sync_vm_test.obj" \
    "${BUILD_DIR}/kernel32_m1.lib"

lld-link /subsystem:console /entry:mainCRTStartup /nodefaultlib /dynamicbase /highentropyva:no \
    /out:"${BUILD_DIR}/seh_unwind_test.exe" \
    "${BUILD_DIR}/seh_unwind_test.obj" \
    "${BUILD_DIR}/kernel32_m1.lib"

lld-link /subsystem:console /entry:mainCRTStartup /nodefaultlib /dynamicbase /highentropyva:no \
    /out:"${BUILD_DIR}/wave2a_dxvk_prep_test.exe" \
    "${BUILD_DIR}/wave2a_dxvk_prep_test.obj" \
    "${BUILD_DIR}/kernel32_m1.lib" \
    "${BUILD_DIR}/msvcrt_m1.lib" \
    "${BUILD_DIR}/advapi32_m1.lib" \
    "${BUILD_DIR}/setupapi_m1.lib" \
    "${BUILD_DIR}/version_m1.lib"
