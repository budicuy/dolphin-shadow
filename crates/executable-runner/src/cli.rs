// Copyright (c) budicuy by dolphin developer 2026
//! Parser argumen CLI bebas `std` untuk binary `win64-runner`.

extern crate alloc;

use alloc::vec::Vec;
use linux_host::{
    DriveLetter, DriverMode, LoaderTraceMode, TraceFilter, parse_drive_spec, parse_driver_mode,
};
use smallvec::SmallVec;

/// Pesan penggunaan ringkas CLI `win64-runner`.
pub const USAGE_TEXT: &str =
    "Usage:\n  win64-runner inspect <path.exe>\n  win64-runner run [--trace-symbols | --trace-module=<list>] [--trace-loader] [--prefix <dir> | --prefix=<dir>] [--drive=<L>=<path>] [--emulate-parent-process=<name>] [--block-first-net-req] [--stub-wintrust] [--compat-builtin-dos-stub] [--driver-mode=safe|host] [--] <path.exe> [guest-args...]\n";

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
        /// Direktori prefix opsional (`None` = mode flat legacy di direktori induk `path_nul`).
        prefix_nul: Option<&'a [u8]>,
        /// Daftar pemetaan drive tambahan non-`Z:`.
        drives: SmallVec<[(DriveLetter, &'a [u8]); 4]>,
        /// Nama proses induk sintetis opsional (`--emulate-parent-process`).
        parent_process: Option<&'a [u8]>,
        /// Flag opt-in `BLOCK_FIRST_REQ`.
        block_first_net_req: bool,
        /// Flag opt-in `STUB_WINTRUST`.
        stub_wintrust: bool,
        /// Flag eksperimen opt-in `COMPAT_BUILTIN_DOS_STUB`.
        compat_builtin_dos_stub: bool,
        /// Flag opt-in token terelevasi (`--elevated-token`).
        elevated_token: bool,
        /// Mode Virtual SCM / perangkat virtual (`safe` atau `host`).
        driver_mode: DriverMode,
        /// Kebijakan pelacakan panggilan API Win64 pada `stderr`.
        trace_filter: TraceFilter,
        /// Kebijakan pelacakan kegagalan `LoadLibrary`/`GetProcAddress` pada `stderr`.
        loader_trace: LoaderTraceMode,
        /// Argumen CLI yang diteruskan mentah ke guest (`GetCommandLineA/W`).
        guest_args: Vec<&'a [u8]>,
    },
}

fn strip_nul(arg: &[u8]) -> &[u8] {
    match arg.strip_suffix(&[0]) {
        Some(trimmed) => trimmed,
        None => arg,
    }
}

/// parse_args - Mem-parse slice argumen `argv[1..]` null-terminated menjadi `Command`.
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
            let mut loader_trace = LoaderTraceMode::Disabled;
            let mut saw_trace = false;
            let mut prefix_nul: Option<&'a [u8]> = None;
            let mut drives: SmallVec<[(DriveLetter, &'a [u8]); 4]> = SmallVec::new();
            let mut parent_process: Option<&'a [u8]> = None;
            let mut block_first_net_req = false;
            let mut stub_wintrust = false;
            let mut compat_builtin_dos_stub = false;
            let mut elevated_token = false;
            let mut driver_mode = DriverMode::Safe;
            let mut target_path: Option<&'a [u8]> = None;
            let mut guest_args: Vec<&'a [u8]> = Vec::new();
            let mut after_double_dash = false;
            let mut index = 0usize;
            while index < rest.len() {
                let raw = rest[index];
                let token = strip_nul(raw);
                if target_path.is_some() {
                    guest_args.push(raw);
                    index += 1;
                    continue;
                }
                if after_double_dash {
                    target_path = Some(raw);
                    index += 1;
                    continue;
                }
                if token == b"--" {
                    after_double_dash = true;
                    index += 1;
                } else if token == b"--trace-symbols" {
                    if saw_trace {
                        return Err(USAGE_TEXT);
                    }
                    saw_trace = true;
                    trace_filter = TraceFilter::All;
                    loader_trace = LoaderTraceMode::MissesOnly;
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
                } else if token == b"--trace-loader" {
                    loader_trace = LoaderTraceMode::MissesOnly;
                    index += 1;
                } else if token == b"--prefix" {
                    if prefix_nul.is_some() || index + 1 >= rest.len() {
                        return Err(USAGE_TEXT);
                    }
                    prefix_nul = Some(rest[index + 1]);
                    index += 2;
                } else if let Some(pfx_bytes) = token.strip_prefix(b"--prefix=") {
                    if prefix_nul.is_some() || pfx_bytes.is_empty() {
                        return Err(USAGE_TEXT);
                    }
                    prefix_nul = Some(pfx_bytes);
                    index += 1;
                } else if let Some(spec_bytes) = token.strip_prefix(b"--drive=") {
                    let Ok(spec_str) = core::str::from_utf8(spec_bytes) else {
                        return Err(USAGE_TEXT);
                    };
                    let Ok((letter, host_path)) = parse_drive_spec(spec_str) else {
                        return Err(USAGE_TEXT);
                    };
                    drives.push((letter, host_path));
                    index += 1;
                } else if let Some(parent_bytes) = token.strip_prefix(b"--emulate-parent-process=") {
                    if parent_bytes.is_empty() {
                        return Err(USAGE_TEXT);
                    }
                    parent_process = Some(parent_bytes);
                    index += 1;
                } else if token == b"--block-first-net-req" {
                    block_first_net_req = true;
                    index += 1;
                } else if token == b"--stub-wintrust" {
                    stub_wintrust = true;
                    index += 1;
                } else if token == b"--compat-builtin-dos-stub" {
                    compat_builtin_dos_stub = true;
                    index += 1;
                } else if token == b"--elevated-token" {
                    elevated_token = true;
                    index += 1;
                } else if let Some(mode_bytes) = token.strip_prefix(b"--driver-mode=") {
                    let Ok(mode_str) = core::str::from_utf8(mode_bytes) else {
                        return Err(USAGE_TEXT);
                    };
                    let Ok(parsed_mode) = parse_driver_mode(mode_str) else {
                        return Err(USAGE_TEXT);
                    };
                    driver_mode = parsed_mode;
                    index += 1;
                } else if token.starts_with(b"--") {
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
                drives,
                parent_process,
                block_first_net_req,
                stub_wintrust,
                compat_builtin_dos_stub,
                elevated_token,
                driver_mode,
                trace_filter,
                loader_trace,
                guest_args,
            })
        }
        _ => Err(USAGE_TEXT),
    }
}
