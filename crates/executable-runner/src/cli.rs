// Copyright (c) budicuy by dolphin developer 2026
//! Parser argumen CLI bebas `std` untuk binary `win64-runner`.

use linux_host::SymbolTraceMode;

/// Pesan penggunaan ringkas CLI `win64-runner`.
pub const USAGE_TEXT: &str =
    "Usage:\n  win64-runner inspect <path.exe>\n  win64-runner run [--trace-symbols] <path.exe>\n";

/// Command - Perintah CLI yang sudah tervalidasi.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command<'a> {
    /// Audit statis header dan Import Directory PE32+.
    Inspect {
        /// Path berkas null-terminated untuk `openat`.
        path_nul: &'a [u8],
    },
    /// Eksekusi PE32+ x86-64 dengan `/dev/ntsync`.
    Run {
        /// Path berkas null-terminated untuk `openat`.
        path_nul: &'a [u8],
        /// Pilihan pencatatan `[CALL]` pada `stderr`.
        trace_mode: SymbolTraceMode,
    },
}

fn strip_nul(arg: &[u8]) -> &[u8] {
    match arg.strip_suffix(&[0]) {
        Some(trimmed) => trimmed,
        None => arg,
    }
}

/// parse_args - Mem-parse slice argumen `argv[1..]` null-terminated menjadi `Command`.
///
/// # Parameters
/// - `args`: Daftar argumen CLI setelah nama program.
///
/// # Returns
/// `Ok(Command)` bila kombinasi subcommand dan flag valid.
///
/// # Errors
/// Mengembalikan `Err(USAGE_TEXT)` bila argumen kurang, berlebih, atau tidak dikenal.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap.
pub fn parse_args<'a>(args: &[&'a [u8]]) -> Result<Command<'a>, &'static str> {
    match args {
        [cmd, path] if strip_nul(cmd) == b"inspect" => Ok(Command::Inspect { path_nul: path }),
        [cmd, path] if strip_nul(cmd) == b"run" && strip_nul(path) != b"--trace-symbols" => {
            Ok(Command::Run {
                path_nul: path,
                trace_mode: SymbolTraceMode::Disabled,
            })
        }
        [cmd, flag, path]
            if strip_nul(cmd) == b"run" && strip_nul(flag) == b"--trace-symbols" =>
        {
            Ok(Command::Run {
                path_nul: path,
                trace_mode: SymbolTraceMode::Enabled,
            })
        }
        [cmd, path, flag]
            if strip_nul(cmd) == b"run" && strip_nul(flag) == b"--trace-symbols" =>
        {
            Ok(Command::Run {
                path_nul: path,
                trace_mode: SymbolTraceMode::Enabled,
            })
        }
        _ => Err(USAGE_TEXT),
    }
}
