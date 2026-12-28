// Copyright (c) budicuy by dolphin developer 2026
//! Build script untuk menautkan binary `win64-runner` secara murni tanpa `libc` atau `crt1.o`.

fn main() {
    println!("cargo:rustc-link-arg-bin=win64-runner=-nostartfiles");
    println!("cargo:rustc-link-arg-bin=win64-runner=-nostdlib");
    println!("cargo:rustc-link-arg-bin=win64-runner=-static");
    println!("cargo:rustc-link-arg-bin=win64-runner=-no-pie");
    println!("cargo:rustc-link-arg-bin=win64-runner=-Wl,-e,_start");
}
