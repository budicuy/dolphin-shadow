#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
OUT="$DIR/build"
mkdir -p "$OUT"

llvm-dlltool -m i386:x86-64 -d "$DIR/kernel32.def" -l "$OUT/kernel32.lib"
llvm-dlltool -m i386:x86-64 -d "$DIR/user32.def" -l "$OUT/user32.lib"
rustc --target x86_64-pc-windows-msvc --edition 2024 --crate-type bin -O \
    -C linker=lld-link \
    -C panic=abort -C opt-level=z -C codegen-units=1 \
    -C link-arg=/NODEFAULTLIB \
    -C link-arg=/ENTRY:mainCRTStartup \
    -C link-arg=/SUBSYSTEM:CONSOLE \
    -L "$OUT" \
    "$DIR/main.rs" -o "$OUT/dx12_smoke.exe"
ls -la "$OUT/dx12_smoke.exe"
