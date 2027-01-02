// Copyright (c) budicuy by dolphin developer 2026
//! Infrastruktur `TracedStub` opt-in dengan deduplikasi panggilan pertama per simbol.

use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};
use windows_runtime::core::fmt_buf::StackLineBuf;

use crate::platform::syscall::{FileDescriptor, sys_write};

/// StubReturnKind - Nilai kembalian aman untuk stub API dingin terinstrumentasi.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StubReturnKind {
    /// Mengembalikan `0` (`FALSE` / `NULL` / `ERROR_SUCCESS`).
    Zero,
    /// Mengembalikan `1` (`TRUE`).
    One,
    /// Mengeset `SetLastError(code)` dan mengembalikan `0`.
    Win32Error(u32),
    /// Mengembalikan kode `HRESULT` 32-bit (mis. `E_NOTIMPL = 0x8000_4001`).
    Hresult(u32),
    /// Mengembalikan kode `NTSTATUS` 32-bit (mis. `STATUS_NOT_IMPLEMENTED = 0xC000_0002`).
    NtStatus(u32),
    /// Mengembalikan nilai integer mentah 64-bit tanpa efek samping `SetLastError` (mis. `MMSYSERR_NOTSUPPORTED`, `JET_ERR`, `ERROR_CANCELLED`).
    Raw(u64),
    /// Mengeset `SetLastError(code)` dan mengembalikan `SOCKET_ERROR` (`u32::MAX`).
    SocketError(u32),
}

impl StubReturnKind {
    /// apply_and_value - Menerapkan efek `SetLastError` bila ada lalu mengembalikan nilai ABI 64-bit.
    ///
    /// # Returns
    /// Nilai `u64` yang dikembalikan ke pemanggil Win64.
    ///
    /// # Context
    /// Dipanggil dari trampoline `define_traced_stub!`.
    pub fn apply_and_value(self) -> u64 {
        match self {
            Self::Zero => 0,
            Self::One => 1,
            Self::Win32Error(code) => {
                crate::win32::kernel32::set_last_error_code(code);
                0
            }
            Self::Hresult(hr) => u64::from(hr),
            Self::NtStatus(status) => u64::from(status),
            Self::Raw(val) => val,
            Self::SocketError(code) => {
                crate::win32::kernel32::set_last_error_code(code);
                u64::from(u32::MAX)
            }
        }
    }
}

/// log_traced_stub_once_with_enabled - Inti pencetak `[STUB] <dll>!<symbol>` dengan gate eksplisit untuk jalur produksi dan unit test.
///
/// # Parameters
/// - `debug_enabled`: Apakah `DEBUG_INFO=1` sedang aktif.
/// - `trace_matches`: Apakah modul `dll` cocok dengan filter `--trace-module` aktif.
/// - `dll`: Nama modul DLL lowercase.
/// - `symbol`: Nama simbol atau ordinal (`"#14"`).
/// - `return_value`: Nilai kembalian heksadesimal untuk diagnostik.
/// - `seen`: Flag deduplikasi atomik milik simbol bersangkutan.
///
/// # Returns
/// `true` jika ini panggilan pertama yang tercetak, `false` jika debug mati atau sudah pernah dicetak.
///
/// # Context
/// Saat `debug_enabled == false && trace_matches == false`, langsung kembali tanpa memutasi `seen`.
pub fn log_traced_stub_once_with_enabled(
    debug_enabled: bool,
    trace_matches: bool,
    dll: &str,
    symbol: &str,
    return_value: u64,
    seen: &AtomicBool,
) -> bool {
    if !debug_enabled && !trace_matches {
        return false;
    }
    let was_seen = seen.swap(true, Ordering::AcqRel);
    if was_seen && !trace_matches {
        return false;
    }
    emit_stub_line(dll, symbol, was_seen, return_value);
    !was_seen
}

#[cold]
#[inline(never)]
fn emit_stub_line(dll: &str, symbol: &str, was_seen: bool, return_value: u64) {
    let mut buf = StackLineBuf::new();
    let label = if was_seen { "call" } else { "first call" };
    let _ = writeln!(
        buf,
        "[STUB] {dll}!{symbol} ({label}, returning 0x{return_value:x})"
    );
    let _ = sys_write(FileDescriptor::STANDARD_ERROR, buf.as_bytes());
}

/// log_traced_stub_once - Mencetak `[STUB] <dll>!<symbol>` ke `stderr` sekali per simbol bila `DEBUG_INFO=1` atau filter modul aktif.
///
/// # Parameters
/// - `dll`: Nama modul DLL lowercase.
/// - `symbol`: Nama simbol atau ordinal (`"#14"`).
/// - `return_value`: Nilai kembalian heksadesimal untuk diagnostik.
/// - `seen`: Flag deduplikasi atomik milik simbol bersangkutan.
///
/// # Returns
/// `true` jika ini panggilan pertama dan log dicetak, `false` jika debug mati atau sudah pernah dicetak.
///
/// # Context
/// Bebas lock; 0 syscall dan 0 mutasi `seen` saat `DEBUG_INFO` mati.
pub fn log_traced_stub_once(dll: &str, symbol: &str, return_value: u64, seen: &AtomicBool) -> bool {
    let debug_enabled = crate::debug::is_enabled();
    let trace_matches = crate::win32::kernel32::trace_matches_module(dll);
    log_traced_stub_once_with_enabled(debug_enabled, trace_matches, dll, symbol, return_value, seen)
}

/// define_traced_stub - Mendefinisikan fungsi `extern "win64"` unik untuk satu stub dingin terinstrumentasi.
#[macro_export]
macro_rules! define_traced_stub {
    ($fn_name:ident, $dll:literal, $sym:expr, $kind:expr) => {
        extern "win64" fn $fn_name() -> u64 {
            static SEEN: core::sync::atomic::AtomicBool =
                core::sync::atomic::AtomicBool::new(false);
            let value = $crate::debug::stub_log::StubReturnKind::apply_and_value($kind);
            let _ = $crate::debug::stub_log::log_traced_stub_once($dll, $sym, value, &SEEN);
            value
        }
    };
}

/// define_stub_resolver - Mendeklarasikan tabel stub dan fungsi resolver dalam satu blok.
///
/// Mendukung tiga bentuk tanda tangan:
/// - `fn resolve(lookup: SymbolLookup) for "dll" { custom {..} traced {..} ordinal {..} fallback {..} }`
/// - `fn resolve(name: &str) -> VirtualAddress for "dll" { custom {..} traced {..} fallback {..} }`
/// - `fn resolve(name: &str) -> usize for "dll" { custom {..} traced {..} fallback {..} }`
#[macro_export]
macro_rules! define_stub_resolver {
    (@fallback $name:expr, $fb:path) => {
        $fb($name)
    };
    (@fallback $name:expr) => {
        None
    };
    (
        $(#[$meta:meta])*
        $vis:vis fn $resolver:ident ($lookup:ident : SymbolLookup) for $dll:literal {
            $(custom { $( $($cname:literal)|+ => $cfn:expr ),* $(,)? })?
            $(traced { $( $tname:literal => $tfn:ident => $tkind:expr ),* $(,)? })?
            $(ordinal { $( $ord:literal => $ofn:ident => $okind:expr ),* $(,)? })?
            $(fallback { $fb:path })?
        }
    ) => {
        $($( $crate::define_traced_stub!($tfn, $dll, $tname, $tkind); )*)?
        $($( $crate::define_traced_stub!($ofn, $dll, core::concat!("#", core::stringify!($ord)), $okind); )*)?
        $(#[$meta])*
        $vis fn $resolver($lookup: portable_executable::SymbolLookup<'_>) -> Option<portable_executable::VirtualAddress> {
            let addr: usize = match $lookup {
                $($( portable_executable::SymbolLookup::Name($($cname)|+) => ($cfn as *const ()).addr(), )*)?
                $($( portable_executable::SymbolLookup::Name($tname) => ($tfn as *const ()).addr(), )*)?
                $($( portable_executable::SymbolLookup::Ordinal($ord) => ($ofn as *const ()).addr(), )*)?
                portable_executable::SymbolLookup::Name(_fallback_name) => {
                    return $crate::define_stub_resolver!(@fallback _fallback_name $(, $fb)?);
                }
                portable_executable::SymbolLookup::Ordinal(_) => return None,
            };
            $crate::win32::guest_mem::fn_addr_to_va(addr)
        }
    };
    (
        $(#[$meta:meta])*
        $vis:vis fn $resolver:ident ($name:ident : &str) -> VirtualAddress for $dll:literal {
            $(custom { $( $($cname:literal)|+ => $cfn:expr ),* $(,)? })?
            $(traced { $( $tname:literal => $tfn:ident => $tkind:expr ),* $(,)? })?
            $(fallback { $fb:path })?
        }
    ) => {
        $($( $crate::define_traced_stub!($tfn, $dll, $tname, $tkind); )*)?
        $(#[$meta])*
        $vis fn $resolver($name: &str) -> Option<portable_executable::VirtualAddress> {
            let addr: usize = match $name {
                $($( $($cname)|+ => ($cfn as *const ()).addr(), )*)?
                $($( $tname => ($tfn as *const ()).addr(), )*)?
                _fallback_name => {
                    return $crate::define_stub_resolver!(@fallback _fallback_name $(, $fb)?);
                }
            };
            $crate::win32::guest_mem::fn_addr_to_va(addr)
        }
    };
    (
        $(#[$meta:meta])*
        $vis:vis fn $resolver:ident ($name:ident : &str) -> usize for $dll:literal {
            $(custom { $( $($cname:literal)|+ => $cfn:expr ),* $(,)? })?
            $(traced { $( $tname:literal => $tfn:ident => $tkind:expr ),* $(,)? })?
            $(fallback { $fb:path })?
        }
    ) => {
        $($( $crate::define_traced_stub!($tfn, $dll, $tname, $tkind); )*)?
        $(#[$meta])*
        $vis fn $resolver($name: &str) -> Option<usize> {
            let addr: usize = match $name {
                $($( $($cname)|+ => ($cfn as *const ()).addr(), )*)?
                $($( $tname => ($tfn as *const ()).addr(), )*)?
                _fallback_name => {
                    return $crate::define_stub_resolver!(@fallback _fallback_name $(, $fb)?);
                }
            };
            Some(addr)
        }
    };
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    #[test]
    fn traced_stub_first_call_flag_and_return_values_behave_deterministically() {
        crate::debug::with_debug_flag_for_test(true, || {
            let first = AtomicBool::new(false);
            assert!(log_traced_stub_once("wldap32.dll", "#14", 0, &first));
            assert!(first.load(Ordering::Acquire));
            assert!(!log_traced_stub_once("wldap32.dll", "#14", 0, &first));

            define_traced_stub!(probe_zero, "test.dll", "ProbeZero", StubReturnKind::Zero);
            define_traced_stub!(probe_one, "test.dll", "ProbeOne", StubReturnKind::One);
            define_traced_stub!(
                probe_enotimpl,
                "test.dll",
                "ProbeENotImpl",
                StubReturnKind::Hresult(0x8000_4001)
            );
            assert_eq!(probe_zero(), 0);
            assert_eq!(probe_one(), 1);
            assert_eq!(probe_enotimpl(), 0x8000_4001);
        });
    }

    #[test]
    fn define_stub_resolver_dispatches_custom_traced_ordinal_fallback_and_unknown_symbols() {
        extern "win64" fn custom_fn() -> u64 {
            0xCAFE
        }
        fn fb_resolver(name: &str) -> Option<portable_executable::VirtualAddress> {
            (name == "FallbackSym").then(|| portable_executable::VirtualAddress::new(0xBEEF))
        }

        crate::define_stub_resolver! {
            fn resolve_demo_lookup(lookup: SymbolLookup) for "demo.dll" {
                custom {
                    "CustomA" | "CustomAlias" => custom_fn,
                }
                traced {
                    "TracedZero" => demo_traced_zero => StubReturnKind::Zero,
                    "TracedHr" => demo_traced_hr => StubReturnKind::Hresult(0x8000_4001),
                }
                ordinal {
                    47 => demo_ord_47 => StubReturnKind::One,
                }
                fallback { fb_resolver }
            }
        }
        crate::define_stub_resolver! {
            fn resolve_demo_va(name: &str) -> VirtualAddress for "demo.dll" {
                traced { "VaSym" => demo_va_sym => StubReturnKind::One, }
            }
        }
        crate::define_stub_resolver! {
            fn resolve_demo_usize(name: &str) -> usize for "demo.dll" {
                custom { "RawCustom" => custom_fn, }
                traced { "RawTraced" => demo_raw_traced => StubReturnKind::Zero, }
            }
        }

        assert_eq!(
            resolve_demo_lookup(portable_executable::SymbolLookup::Name("CustomA")),
            resolve_demo_lookup(portable_executable::SymbolLookup::Name("CustomAlias"))
        );
        assert!(resolve_demo_lookup(portable_executable::SymbolLookup::Name("TracedZero")).is_some());
        assert!(resolve_demo_lookup(portable_executable::SymbolLookup::Name("TracedHr")).is_some());
        assert!(resolve_demo_lookup(portable_executable::SymbolLookup::Ordinal(47)).is_some());
        assert_eq!(
            resolve_demo_lookup(portable_executable::SymbolLookup::Name("FallbackSym")),
            Some(portable_executable::VirtualAddress::new(0xBEEF))
        );
        assert!(resolve_demo_lookup(portable_executable::SymbolLookup::Name("Unknown")).is_none());
        assert!(resolve_demo_va("VaSym").is_some());
        assert!(resolve_demo_va("Nope").is_none());
        assert!(resolve_demo_usize("RawCustom").is_some());
        assert!(resolve_demo_usize("RawTraced").is_some());
        assert!(resolve_demo_usize("Nope").is_none());
    }
}
