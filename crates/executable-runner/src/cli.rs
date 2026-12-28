// Copyright (c) budicuy by dolphin developer 2026
//! Parser argumen CLI bebas `std` untuk binary `win64-runner`.

use linux_host::TraceFilter;

/// Pesan penggunaan ringkas CLI `win64-runner`.
pub const USAGE_TEXT: &str =
    "Usage:\n  win64-runner inspect <path.exe>\n  win64-runner run [--trace-symbols | --trace-module=<list>] [--prefix <dir>] <path.exe>\n";

/// Command - Perintah CLI yang sudah tervalidasi.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command<'a> {
    /// Audit statis header dan Import Directory PE32+.
    Inspect {
        /// Path berkas null-terminated untuk `openat`.
        path_nul: &'a [u8],
    },
    /// Eksekusi PE32+ x86-64 dengan `/dev/ntsync` dan prefix Windows.
    Run {
        /// Path berkas null-terminated untuk `openat`.
        path_nul: &'a [u8],
        /// Direktori prefix opsional (`None` = direktori induk `path_nul`).
        prefix_nul: Option<&'a [u8]>,
        /// Kebijakan pelacakan panggilan API Win64 pada `stderr`.
        trace_filter: TraceFilter,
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
/// Mengembalikan `Err(USAGE_TEXT)` bila argumen kurang, berlebih, duplikat, atau tidak dikenal.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap untuk `Disabled`/`All`.
pub fn parse_args<'a>(args: &[&'a [u8]]) -> Result<Command<'a>, &'static str> {
    let Some((cmd, rest)) = args.split_first() else {
        return Err(USAGE_TEXT);
    };
    match strip_nul(cmd) {
        b"inspect" => match rest {
            [path] => Ok(Command::Inspect { path_nul: path }),
            _ => Err(USAGE_TEXT),
        },
        b"run" => {
            let mut trace_filter = TraceFilter::Disabled;
            let mut saw_trace = false;
            let mut prefix_nul: Option<&'a [u8]> = None;
            let mut target_path: Option<&'a [u8]> = None;
            let mut index = 0usize;
            while index < rest.len() {
                let raw = rest[index];
                let token = strip_nul(raw);
                if token == b"--trace-symbols" {
                    if saw_trace {
                        return Err(USAGE_TEXT);
                    }
                    saw_trace = true;
                    trace_filter = TraceFilter::All;
                    index += 1;
                } else if let Some(csv_bytes) = token.strip_prefix(b"--trace-module=") {
                    if saw_trace {
                        return Err(USAGE_TEXT);
                    }
                    let Ok(csv_str) = core::str::from_utf8(csv_bytes) else {
                        return Err(USAGE_TEXT);
                    };
                    let Ok(parsed) = TraceFilter::parse_modules(csv_str) else {
                        return Err(USAGE_TEXT);
                    };
                    saw_trace = true;
                    trace_filter = parsed;
                    index += 1;
                } else if token == b"--prefix" {
                    if prefix_nul.is_some() || index + 1 >= rest.len() {
                        return Err(USAGE_TEXT);
                    }
                    prefix_nul = Some(rest[index + 1]);
                    index += 2;
                } else if token.starts_with(b"--") || target_path.is_some() {
                    return Err(USAGE_TEXT);
                } else {
                    target_path = Some(raw);
                    index += 1;
                }
            }
            let Some(path_nul) = target_path else {
                return Err(USAGE_TEXT);
            };
            Ok(Command::Run {
                path_nul,
                prefix_nul,
                trace_filter,
            })
        }
        _ => Err(USAGE_TEXT),
    }
}
