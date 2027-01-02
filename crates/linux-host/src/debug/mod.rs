// Copyright (c) budicuy by dolphin developer 2026
//! Infrastruktur diagnostik opt-in (`DEBUG_INFO=1`) terpusat untuk `linux-host`.

pub mod call_ring;
pub mod crash;
pub mod crash_format;
pub mod stub_log;
pub mod trace;

use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};
use smallvec::SmallVec;

use crate::platform::syscall::{FileDescriptor, sys_write};

static DEBUG_INFO_ENABLED: AtomicBool = AtomicBool::new(false);
static WINE_DBG_OVERRIDE_ENABLED: AtomicBool = AtomicBool::new(false);

/// is_enabled - Mengembalikan status aktif kanal diagnostik opt-in `DEBUG_INFO=1`.
///
/// # Returns
/// `true` apabila runtime diinisialisasi dengan `DEBUG_INFO=1`, `false` secara default.
///
/// # Context
/// Jalur panas: satu load atomik `Relaxed` tanpa lock dan tanpa alokasi.
#[inline]
pub fn is_enabled() -> bool {
    DEBUG_INFO_ENABLED.load(Ordering::Relaxed)
}

/// set_enabled - Menyetel status global diagnostik `DEBUG_INFO=1`.
///
/// # Parameters
/// - `enabled`: Nilai boolean baru untuk switch diagnostik global.
///
/// # Context
/// Dipanggil sekali saat inisialisasi runner sebelum thread guest dijalankan.
pub fn set_enabled(enabled: bool) {
    DEBUG_INFO_ENABLED.store(enabled, Ordering::Release);
}

/// is_wine_dbg_enabled - Mengembalikan `true` bila `__wine_dbg_output` aktif via `DEBUG_INFO=1` atau override eksplisit user.
#[inline]
pub fn is_wine_dbg_enabled() -> bool {
    is_enabled() || WINE_DBG_OVERRIDE_ENABLED.load(Ordering::Relaxed)
}

/// set_wine_dbg_override - Mengaktifkan atau mematikan override eksplisit `DXVK_LOG_LEVEL`/`VKD3D_DEBUG` user pada `__wine_dbg_output`.
///
/// # Parameters
/// - `enabled`: `true` bila user eksplisit menyetel level log DXVK/vkd3d non-`none` tanpa `DEBUG_INFO=1`.
pub fn set_wine_dbg_override(enabled: bool) {
    WINE_DBG_OVERRIDE_ENABLED.store(enabled, Ordering::Release);
}

/// emit_wine_dbg_bytes - Menulis baris `__wine_dbg_output` ke `stderr` bila `DEBUG_INFO=1` atau override eksplisit aktif.
#[cold]
#[inline(never)]
pub fn emit_wine_dbg_bytes(bytes: &[u8]) {
    if is_wine_dbg_enabled() && !bytes.is_empty() {
        let _ = sys_write(FileDescriptor::STANDARD_ERROR, bytes);
    }
}

/// parse_debug_info_env - Memvalidasi apakah nilai env `DEBUG_INFO` tepat `"1"`.
///
/// # Parameters
/// - `value`: Nilai mentah variabel lingkungan `DEBUG_INFO` dalam byte ASCII/UTF-8.
///
/// # Returns
/// `true` hanya apabila `value == b"1"`; nilai lain (`""`, `"0"`, `"true"`, spasi) mengembalikan `false`.
pub fn parse_debug_info_env(value: &[u8]) -> bool {
    value == b"1"
}

/// env_entries_enable_debug - Memeriksa apakah daftar entri `envp` (`KEY=VAL` / `KEY=VAL\0`) mengaktifkan `DEBUG_INFO=1`.
///
/// # Parameters
/// - `entries`: Potongan entri variabel lingkungan (boleh berakhiran byte null `\0`).
///
/// # Returns
/// `true` apabila entri `DEBUG_INFO=` pertama bernilai tepat `"1"`, `false` selain itu.
pub fn env_entries_enable_debug(entries: &[&[u8]]) -> bool {
    for entry in entries {
        let trimmed = entry.strip_suffix(&[0]).unwrap_or(entry);
        if let Some(val) = trimmed.strip_prefix(b"DEBUG_INFO=") {
            return parse_debug_info_env(val);
        }
    }
    false
}

/// emit_bytes - Menulis byte diagnostik ke `stderr` hanya bila `DEBUG_INFO=1` aktif.
///
/// # Parameters
/// - `bytes`: Potongan byte yang akan ditulis ke `FileDescriptor::STANDARD_ERROR`.
///
/// # Context
/// Jalur dingin (`#[cold] #[inline(never)]`) agar tidak membebani icache jalur normal.
#[cold]
#[inline(never)]
pub fn emit_bytes(bytes: &[u8]) {
    if is_enabled() && !bytes.is_empty() {
        let _ = sys_write(FileDescriptor::STANDARD_ERROR, bytes);
    }
}

/// emit_fatal_bytes - Menulis pesan fatal crash/abort ke `stderr` tanpa syarat `DEBUG_INFO`.
///
/// # Parameters
/// - `bytes`: Potongan byte pesan fatal yang akan ditulis ke `FileDescriptor::STANDARD_ERROR`.
///
/// # Context
/// 100% async-signal-safe tanpa alokasi heap dan tanpa lock; khusus crash/trap fatal.
#[cold]
#[inline(never)]
pub fn emit_fatal_bytes(bytes: &[u8]) {
    if !bytes.is_empty() {
        let _ = sys_write(FileDescriptor::STANDARD_ERROR, bytes);
    }
}

struct StackDebugWriter {
    bytes: SmallVec<[u8; 256]>,
}

impl StackDebugWriter {
    fn new() -> Self {
        Self {
            bytes: SmallVec::new(),
        }
    }
}

impl core::fmt::Write for StackDebugWriter {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.bytes.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

/// emit_fmt - Memformat argumen diagnostik ke buffer stack-first lalu menulis ke `stderr` bila `DEBUG_INFO=1` aktif.
///
/// # Parameters
/// - `args`: Argumen `core::fmt::Arguments` hasil `format_args!`.
///
/// # Context
/// Jalur dingin (`#[cold] #[inline(never)]`); gunakan melalui `debug_emit!` agar `format_args!`
/// tidak dievaluasi sama sekali ketika `DEBUG_INFO` mati.
#[cold]
#[inline(never)]
pub fn emit_fmt(args: core::fmt::Arguments<'_>) {
    if !is_enabled() {
        return;
    }
    let mut writer = StackDebugWriter::new();
    let _ = writer.write_fmt(args);
    if !writer.bytes.is_empty() {
        let _ = sys_write(FileDescriptor::STANDARD_ERROR, &writer.bytes);
    }
}

/// debug_emit - Mencetak baris diagnostik terformat ke `stderr` hanya bila `DEBUG_INFO=1` aktif.
#[macro_export]
macro_rules! debug_emit {
    ($($arg:tt)*) => {
        if $crate::debug::is_enabled() {
            $crate::debug::emit_fmt(core::format_args!($($arg)*));
        }
    };
}

/// with_debug_flag_for_test - Menjalankan closure test dengan `DEBUG_INFO_ENABLED` terserialisasi dan dipulihkan via RAII.
///
/// # Parameters
/// - `enabled`: Status sementara `DEBUG_INFO_ENABLED` selama closure berjalan.
/// - `f`: Closure test yang akan dieksekusi di bawah lock serialisasi.
///
/// # Returns
/// Nilai kembalian closure `f`.
///
/// # Context
/// Khusus `#[cfg(test)]`; mencegah data race paralel antar unit test di `cargo test -p linux-host`.
#[cfg(test)]
pub(crate) fn with_debug_flag_for_test<R>(enabled: bool, f: impl FnOnce() -> R) -> R {
    static TEST_DEBUG_LOCK: crate::runtime::sync_primitives::FutexLock<()> =
        crate::runtime::sync_primitives::FutexLock::new(());

    struct DebugFlagRestore {
        debug_enabled: bool,
        wine_dbg_override: bool,
        trace_snapshot: trace::TraceStateSnapshot,
    }
    impl Drop for DebugFlagRestore {
        fn drop(&mut self) {
            self.trace_snapshot.restore();
            set_wine_dbg_override(self.wine_dbg_override);
            set_enabled(self.debug_enabled);
        }
    }

    let _guard = TEST_DEBUG_LOCK.lock();
    let previous = DEBUG_INFO_ENABLED.swap(enabled, Ordering::AcqRel);
    let previous_wine = WINE_DBG_OVERRIDE_ENABLED.swap(false, Ordering::AcqRel);
    let trace_snapshot = trace::TraceStateSnapshot::capture();
    let _restore = DebugFlagRestore {
        debug_enabled: previous,
        wine_dbg_override: previous_wine,
        trace_snapshot,
    };
    f()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_parse_env_accepts_only_literal_one() {
        assert!(parse_debug_info_env(b"1"));
        assert!(!parse_debug_info_env(b""));
        assert!(!parse_debug_info_env(b"0"));
        assert!(!parse_debug_info_env(b"2"));
        assert!(!parse_debug_info_env(b"true"));
        assert!(!parse_debug_info_env(b"1 "));
        assert!(!parse_debug_info_env(b" 1"));
    }

    #[test]
    fn debug_disabled_suppresses_stub_log_without_mutating_seen() {
        let seen = core::sync::atomic::AtomicBool::new(false);
        assert!(!stub_log::log_traced_stub_once_with_enabled(
            false,
            false,
            "wldap32.dll",
            "#14",
            0,
            &seen,
        ));
        assert!(!seen.load(core::sync::atomic::Ordering::Acquire));
        assert!(stub_log::log_traced_stub_once_with_enabled(
            true,
            false,
            "wldap32.dll",
            "#14",
            0,
            &seen,
        ));
        assert!(seen.load(core::sync::atomic::Ordering::Acquire));
        assert!(!stub_log::log_traced_stub_once_with_enabled(
            true,
            false,
            "wldap32.dll",
            "#14",
            0,
            &seen,
        ));
    }

    #[test]
    fn call_ring_formats_entries_and_returns_zero_when_empty() {
        let mut ring = call_ring::CallRing::new();
        let mut out = [0u8; 256];
        assert_eq!(ring.format_into(&mut out), 0);
        ring.record("kernel32.dll", "CreateFileW", 0x42);
        let n = ring.format_into(&mut out);
        let text = core::str::from_utf8(&out[..n]).unwrap_or("");
        assert!(text.contains("[RING] recent Win32 calls:\n"));
        assert!(text.contains("kernel32.dll!CreateFileW -> 0x42\n"));
    }

    #[test]
    fn executable_runner_envp_parser_handles_empty_missing_and_debug_info_one() {
        assert!(!env_entries_enable_debug(&[]));
        assert!(!env_entries_enable_debug(&[b"PATH=/usr/bin", b"DEBUG_INFO=0"]));
        assert!(!env_entries_enable_debug(&[b"DEBUG_INFO=true\0"]));
        assert!(env_entries_enable_debug(&[b"FOO=bar\0", b"DEBUG_INFO=1\0"]));
    }
}
