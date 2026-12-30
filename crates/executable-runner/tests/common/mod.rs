// Copyright (c) budicuy by dolphin developer 2026
//! Helper bersama untuk suite integration test end-to-end `win64-runner`.

/// runner_binary - Mengembalikan path biner `win64-runner` hasil build Cargo.
pub fn runner_binary() -> &'static str {
    env!("CARGO_BIN_EXE_win64-runner")
}
