// Copyright (c) budicuy by dolphin developer 2026
//! Infrastruktur pelacakan simbol `[CALL]` dan loader `[LOAD-MISS]`/`[PROC-MISS]` lock-free.

use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use portable_executable::SymbolLookup;
use smallvec::SmallVec;
use windows_runtime::core::diagnostics::format_symbol_call;
use windows_runtime::core::nt_types::ModuleHandle;
use windows_runtime::core::trace_filter::{LoaderTraceMode, TraceFilter};

use crate::platform::syscall::{FileDescriptor, sys_write};
use crate::runtime::state::{RuntimeState, StackWriter, with_current_thread, with_runtime};

static TRACE_ALL: AtomicBool = AtomicBool::new(false);
static TRACE_ENABLED: AtomicBool = AtomicBool::new(false);
static LOADER_TRACE_ENABLED: AtomicBool = AtomicBool::new(false);
static TRACE_MODULE_CSV_LEN: AtomicUsize = AtomicUsize::new(0);
static TRACE_MODULE_CSV: [AtomicU8; 256] = [const { AtomicU8::new(0) }; 256];

/// set_trace_enabled - Menyetel flag `TRACE_ENABLED` saat `ActiveRuntimeGuard` dipasang/dilepas.
pub(crate) fn set_trace_enabled(enabled: bool) {
    TRACE_ENABLED.store(enabled, Ordering::Release);
}

/// should_record_call_ring - Menentukan apakah `trace_named_call` perlu merekam entri ke `CallRing`.
///
/// # Returns
/// `true` hanya apabila `DEBUG_INFO=1` atau filter `--trace-symbols`/`--trace-module` aktif.
#[inline]
pub(crate) fn should_record_call_ring() -> bool {
    crate::debug::is_enabled() || TRACE_ENABLED.load(Ordering::Relaxed)
}

/// should_emit_call_line - Menentukan apakah baris `[CALL]` untuk `library` harus dicetak ke `stderr`.
///
/// # Parameters
/// - `library`: Nama DLL kanonis (mis. `"kernel32.dll"`).
///
/// # Returns
/// `true` hanya bila `TRACE_ENABLED` aktif dan `library` cocok dengan `TraceFilter`.
#[inline]
pub(crate) fn should_emit_call_line(library: &str) -> bool {
    TRACE_ENABLED.load(Ordering::Relaxed) && trace_filter_matches_library(library)
}

/// install_loader_trace_mode - Mengaktifkan atau mematikan log `[LOAD-MISS]`/`[PROC-MISS]`.
///
/// # Parameters
/// - `mode`: Kebijakan `LoaderTraceMode` dari CLI runner.
pub fn install_loader_trace_mode(mode: LoaderTraceMode) {
    LOADER_TRACE_ENABLED.store(mode.is_enabled(), Ordering::Release);
}

/// loader_trace_enabled - Mengembalikan `true` bila `[LOAD-MISS]`/`[PROC-MISS]` harus dicetak.
///
/// # Returns
/// `true` jika `DEBUG_INFO=1` atau flag eksplisit `--trace-loader` aktif.
#[inline]
pub fn loader_trace_enabled() -> bool {
    crate::debug::is_enabled() || LOADER_TRACE_ENABLED.load(Ordering::Relaxed)
}

pub(crate) fn format_load_miss(writer: &mut StackWriter, name: &str) -> core::fmt::Result {
    writeln!(writer, "[LOAD-MISS] LoadLibrary(\"{name}\")")
}

pub(crate) fn format_proc_miss(
    writer: &mut StackWriter,
    module_name: &str,
    lookup: SymbolLookup<'_>,
) -> core::fmt::Result {
    match lookup {
        SymbolLookup::Name(sym) => {
            writeln!(writer, "[PROC-MISS] GetProcAddress({module_name}, \"{sym}\")")
        }
        SymbolLookup::Ordinal(ord) => {
            writeln!(writer, "[PROC-MISS] GetProcAddress({module_name}, #{ord})")
        }
    }
}

/// emit_load_miss - Mencetak baris `[LOAD-MISS]` ke `stderr` bila `loader_trace_enabled()` aktif.
///
/// # Parameters
/// - `name`: Nama DLL yang gagal ditemukan oleh `LoadLibrary*`.
#[cold]
#[inline(never)]
pub fn emit_load_miss(name: &str) {
    if !loader_trace_enabled() {
        return;
    }
    let mut writer = StackWriter::new();
    if format_load_miss(&mut writer, name).is_ok() {
        let _ = sys_write(FileDescriptor::STANDARD_ERROR, writer.as_bytes());
    }
}

/// emit_proc_miss - Mencetak baris `[PROC-MISS]` ke `stderr` bila `loader_trace_enabled()` aktif.
///
/// # Parameters
/// - `module_handle`: Handle modul target `GetProcAddress`.
/// - `lookup`: Nama simbol atau ordinal yang tidak ditemukan.
#[cold]
#[inline(never)]
pub fn emit_proc_miss(module_handle: ModuleHandle, lookup: SymbolLookup<'_>) {
    if !loader_trace_enabled() {
        return;
    }
    let mut mod_name_buf = SmallVec::<[u8; 64]>::new();
    let _ = with_runtime(|state| {
        if let Some(name) = state.module_loader.module_name_for_handle(module_handle) {
            mod_name_buf.extend_from_slice(name.as_bytes());
        }
    });
    let mod_name = core::str::from_utf8(&mod_name_buf).unwrap_or("unknown");
    let mut writer = StackWriter::new();
    if format_proc_miss(&mut writer, mod_name, lookup).is_ok() {
        let _ = sys_write(FileDescriptor::STANDARD_ERROR, writer.as_bytes());
    }
}

/// install_trace_filter - Mengonfigurasi kebijakan filter `[CALL]` lock-free sebelum eksekusi.
///
/// # Parameters
/// - `filter`: Kebijakan `TraceFilter` (`Disabled`, `All`, atau `Modules`).
///
/// # Context
/// Aman dipanggil sebelum thread sekunder aktif; tidak mengambil `FutexLock`.
pub fn install_trace_filter(filter: &TraceFilter) {
    match filter {
        TraceFilter::Disabled => {
            TRACE_ALL.store(false, Ordering::Release);
            TRACE_MODULE_CSV_LEN.store(0, Ordering::Release);
            TRACE_ENABLED.store(false, Ordering::Release);
        }
        TraceFilter::All => {
            TRACE_ALL.store(true, Ordering::Release);
            TRACE_MODULE_CSV_LEN.store(0, Ordering::Release);
            TRACE_ENABLED.store(true, Ordering::Release);
        }
        TraceFilter::Modules(list) => {
            let mut buf = [0u8; 256];
            let mut pos = 0usize;
            for (idx, item) in list.iter().enumerate() {
                if idx > 0 && pos < buf.len() {
                    buf[pos] = b',';
                    pos += 1;
                }
                let count = buf.len().saturating_sub(pos).min(item.len());
                buf[pos..pos + count].copy_from_slice(&item[..count]);
                pos += count;
            }
            for (idx, dst) in TRACE_MODULE_CSV.iter().enumerate().take(pos) {
                dst.store(buf[idx], Ordering::Relaxed);
            }
            TRACE_MODULE_CSV_LEN.store(pos, Ordering::Release);
            TRACE_ALL.store(false, Ordering::Release);
            TRACE_ENABLED.store(true, Ordering::Release);
        }
    }
}

fn trace_filter_matches_library(library: &str) -> bool {
    if TRACE_ALL.load(Ordering::Relaxed) {
        return true;
    }
    let csv_len = TRACE_MODULE_CSV_LEN
        .load(Ordering::Acquire)
        .min(TRACE_MODULE_CSV.len());
    if csv_len == 0 {
        return false;
    }
    let mut csv_buf = [0u8; 256];
    for (idx, dst) in csv_buf.iter_mut().enumerate().take(csv_len) {
        *dst = TRACE_MODULE_CSV[idx].load(Ordering::Relaxed);
    }
    let target = windows_runtime::core::module_table::normalize_ascii_lower(library);
    let stem = target.strip_suffix(b".dll").unwrap_or(&target);
    csv_buf[..csv_len]
        .split(|&b| b == b',')
        .any(|entry| entry == stem)
}

/// trace_matches_module - Mengecek apakah filter pelacakan aktif mencakup modul `library`.
///
/// # Parameters
/// - `library`: Nama DLL kanonis (mis. `"wldap32.dll"`).
///
/// # Returns
/// `true` jika pelacakan `[CALL]`/`[STUB]` aktif untuk modul ini.
pub fn trace_matches_module(library: &str) -> bool {
    should_emit_call_line(library)
}

/// trace_named_call - Merekam panggilan ke `CallRing` bila `DEBUG_INFO=1`/trace aktif dan mencetak `[CALL]` bila filter cocok.
///
/// # Parameters
/// - `library`: Nama DLL kanonis (mis. `"user32.dll"`).
/// - `name`: Nama fungsi Win64.
/// - `result_hex`: Nilai kembali 64-bit yang ditampilkan dalam heksadesimal.
///
/// # Context
/// Saat `DEBUG_INFO` mati dan `TraceFilter::Disabled`, langsung kembali tanpa menyentuh `gs:[0x30]` atau `CallRing`.
#[inline]
pub fn trace_named_call(library: &str, name: &str, result_hex: u64) {
    if !should_record_call_ring() {
        return;
    }
    trace_named_call_cold(library, name, result_hex);
}

#[cold]
#[inline(never)]
fn trace_named_call_cold(library: &str, name: &str, result_hex: u64) {
    let _ = with_current_thread(|ctx| ctx.record_api_call(library, name, result_hex));
    if !should_emit_call_line(library) {
        return;
    }
    let mut writer = StackWriter::new();
    if format_symbol_call(&mut writer, library, name, result_hex).is_ok() {
        let _ = sys_write(FileDescriptor::STANDARD_ERROR, writer.as_bytes());
    }
}

/// trace_hot_call - Jalur cepat tracing untuk primitif ultra-panas yang tidak dicatat ke `call_ring`.
///
/// Ketika `TRACE_ENABLED` bernilai `false`, fungsi ini langsung kembali lewat satu load atomik `Relaxed`.
#[inline]
pub fn trace_hot_call(library: &str, name: &str, result_hex: u64) {
    if !TRACE_ENABLED.load(Ordering::Relaxed) {
        return;
    }
    trace_named_call_cold(library, name, result_hex);
}

/// trace_call - Pembungkus ringkas `trace_named_call` untuk simbol `kernel32.dll`.
#[inline]
pub(crate) fn trace_call(_state: &RuntimeState, name: &str, result_hex: u64) {
    trace_named_call("kernel32.dll", name, result_hex);
}

#[cfg(test)]
pub(super) struct TraceStateSnapshot {
    trace_all: bool,
    trace_enabled: bool,
    loader_trace: bool,
    csv_len: usize,
    csv: [u8; 256],
}

#[cfg(test)]
impl TraceStateSnapshot {
    pub(super) fn capture() -> Self {
        let csv_len = TRACE_MODULE_CSV_LEN
            .load(Ordering::Acquire)
            .min(TRACE_MODULE_CSV.len());
        let mut csv = [0u8; 256];
        for (idx, dst) in csv.iter_mut().enumerate().take(csv_len) {
            *dst = TRACE_MODULE_CSV[idx].load(Ordering::Relaxed);
        }
        Self {
            trace_all: TRACE_ALL.load(Ordering::Acquire),
            trace_enabled: TRACE_ENABLED.load(Ordering::Acquire),
            loader_trace: LOADER_TRACE_ENABLED.load(Ordering::Acquire),
            csv_len,
            csv,
        }
    }

    pub(super) fn restore(&self) {
        for (idx, dst) in TRACE_MODULE_CSV.iter().enumerate().take(self.csv_len) {
            dst.store(self.csv[idx], Ordering::Relaxed);
        }
        TRACE_MODULE_CSV_LEN.store(self.csv_len, Ordering::Release);
        TRACE_ALL.store(self.trace_all, Ordering::Release);
        TRACE_ENABLED.store(self.trace_enabled, Ordering::Release);
        LOADER_TRACE_ENABLED.store(self.loader_trace, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use windows_runtime::core::trace_filter::{LoaderTraceMode, TraceFilter};

    use super::*;
    use crate::debug::with_debug_flag_for_test;

    #[test]
    fn debug_disabled_skips_call_ring_recording_in_trace_named_call() {
        with_debug_flag_for_test(false, || {
            install_trace_filter(&TraceFilter::Disabled);
            assert!(!should_record_call_ring());
            assert!(!should_emit_call_line("kernel32.dll"));
        });
    }

    #[test]
    fn debug_enabled_records_call_ring_without_emitting_call_lines_unless_filtered() {
        with_debug_flag_for_test(true, || {
            install_trace_filter(&TraceFilter::Disabled);
            assert!(should_record_call_ring());
            assert!(!should_emit_call_line("kernel32.dll"));
            assert!(loader_trace_enabled());
        });
    }

    #[test]
    fn loader_trace_flag_does_not_enable_general_debug_emit() {
        with_debug_flag_for_test(false, || {
            install_loader_trace_mode(LoaderTraceMode::MissesOnly);
            assert!(loader_trace_enabled());
            assert!(!crate::debug::is_enabled());
            install_loader_trace_mode(LoaderTraceMode::Disabled);
        });
    }

    #[test]
    fn debug_with_flag_for_test_restores_trace_and_loader_globals() {
        with_debug_flag_for_test(true, || {
            install_trace_filter(&TraceFilter::All);
            install_loader_trace_mode(LoaderTraceMode::MissesOnly);
            assert!(should_emit_call_line("kernel32.dll"));
            assert!(loader_trace_enabled());
        });
        with_debug_flag_for_test(false, || {
            assert!(!should_record_call_ring());
            assert!(!should_emit_call_line("kernel32.dll"));
            assert!(!loader_trace_enabled());
        });
    }
}
