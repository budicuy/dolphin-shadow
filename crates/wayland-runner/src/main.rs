// Copyright (c) budicuy by dolphin developer 2026
//! Binary grafis Wayland-only `win64-wayland-runner` (`USER32.dll`, `GDI32.dll`, `PosixThreadSpawner`).

mod ffi;
mod gdi32_api;
mod posix_spawner;
mod user32_api;
mod vulkan_bridge;
mod vulkan_thunks;
mod wayland_client;
mod wayland_protocol;

use std::path::Path;
use std::process::ExitCode;

use linux_host::{
    BuiltinRegistration, FileDescriptor, RunnerOptions, TraceFilter,
    inspect_executable_with_registry, load_and_run_executable_with_options,
};
use windows_runtime::symbol_registry::SymbolRegistry;

const USAGE: &str = "usage: win64-wayland-runner <inspect <file> | run [--prefix=<dir>] [--trace-symbols | --trace-module=<csv>] <exe> | --wayland-check>\n";

fn run_cli() -> Result<i32, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err(USAGE.to_string());
    };
    match cmd {
        "--wayland-check" if args.len() == 1 => {
            let mut conn = wayland_client::WaylandConnection::connect()?;
            let (w, h) = conn.output_dimensions();
            let mut win = conn.create_window("win64-wayland-check", 64, 64)?;
            conn.resize_window(&mut win, 64, 64);
            let _ = conn.dispatch_pending();
            println!(
                "wayland ok: display={:?}/{:?} surface={:?} output={}x{} win={}x{} configured={} closed={}",
                conn.display_ptr(),
                win.display,
                win.surface,
                w,
                h,
                win.width(),
                win.height(),
                win.configured(),
                win.closed()
            );
            conn.destroy_window(win);
            Ok(0)
        }
        "inspect" if args.len() == 2 => {
            let bytes =
                std::fs::read(&args[1]).map_err(|err| format!("failed to read {}: {err}", args[1]))?;
            inspect_executable_with_registry(
                &bytes,
                FileDescriptor::STANDARD_OUTPUT,
                &SymbolRegistry::wave_two_b(),
            )
            .map_err(|err| format!("inspect failed: {err:?}"))?;
            Ok(0)
        }
        "run" => {
            let mut prefix_override: Option<String> = None;
            let mut trace_symbols = false;
            let mut trace_module: Option<String> = None;
            let mut exe_path: Option<String> = None;

            for arg in &args[1..] {
                if let Some(prefix) = arg.strip_prefix("--prefix=") {
                    if prefix.is_empty() || prefix_override.is_some() {
                        return Err(USAGE.to_string());
                    }
                    prefix_override = Some(prefix.to_string());
                } else if arg == "--trace-symbols" {
                    if trace_symbols || trace_module.is_some() {
                        return Err(USAGE.to_string());
                    }
                    trace_symbols = true;
                } else if let Some(csv) = arg.strip_prefix("--trace-module=") {
                    if trace_symbols || trace_module.is_some() || csv.is_empty() {
                        return Err(USAGE.to_string());
                    }
                    trace_module = Some(csv.to_string());
                } else if arg.starts_with("--") || exe_path.is_some() {
                    return Err(USAGE.to_string());
                } else {
                    exe_path = Some(arg.clone());
                }
            }

            let Some(path) = exe_path else {
                return Err(USAGE.to_string());
            };
            let trace_filter = if trace_symbols {
                TraceFilter::All
            } else if let Some(csv) = trace_module {
                TraceFilter::parse_modules(&csv).map_err(|_| USAGE.to_string())?
            } else {
                TraceFilter::Disabled
            };
            let prefix_dir = prefix_override.unwrap_or_else(|| {
                Path::new(&path)
                    .parent()
                    .and_then(|p| p.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(".")
                    .to_string()
            });
            let bytes =
                std::fs::read(&path).map_err(|err| format!("failed to read {path}: {err}"))?;
            let extras = [
                BuiltinRegistration {
                    name: "user32.dll",
                    handle: user32_api::BUILTIN_USER32_HANDLE,
                    resolver: user32_api::resolve_user32_symbol,
                },
                BuiltinRegistration {
                    name: "gdi32.dll",
                    handle: gdi32_api::BUILTIN_GDI32_HANDLE,
                    resolver: gdi32_api::resolve_gdi32_symbol,
                },
                BuiltinRegistration {
                    name: "vulkan-1.dll",
                    handle: vulkan_bridge::BUILTIN_VULKAN1_HANDLE,
                    resolver: vulkan_bridge::resolve_vulkan1_symbol,
                },
            ];
            let options = RunnerOptions {
                trace_filter,
                thread_spawner: Some(&posix_spawner::POSIX_THREAD_SPAWNER),
                extra_builtins: &extras,
                ..RunnerOptions::default()
            };
            load_and_run_executable_with_options(&bytes, prefix_dir.as_bytes(), options)
                .map_err(|err| format!("execution failed: {err:?}"))
        }
        _ => Err(USAGE.to_string()),
    }
}

fn main() -> ExitCode {
    match run_cli() {
        Ok(code) => {
            let clamped = u8::try_from(code.clamp(0, 255)).unwrap_or(1);
            ExitCode::from(clamped)
        }
        Err(msg) => {
            eprint!("{msg}");
            if !msg.ends_with('\n') {
                eprintln!();
            }
            ExitCode::from(2)
        }
    }
}
