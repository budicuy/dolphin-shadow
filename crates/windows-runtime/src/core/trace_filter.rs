// Copyright (c) budicuy by dolphin developer 2026
//! Filter pelacakan panggilan API Win64 per modul (`--trace-module=<csv>`) murni `no_std`.

extern crate alloc;

use alloc::boxed::Box;
use smallvec::SmallVec;

use crate::core::module_table::normalize_ascii_lower;

/// LoaderTraceMode - Kebijakan pencatatan kegagalan `LoadLibrary*` / `GetProcAddress`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LoaderTraceMode {
    /// Tidak mencetak baris `[LOAD-MISS]` maupun `[PROC-MISS]`.
    #[default]
    Disabled,
    /// Mencetak `[LOAD-MISS]` dan `[PROC-MISS]` ke `stderr` saat resolusi gagal.
    MissesOnly,
}

impl LoaderTraceMode {
    /// is_enabled - Mengembalikan `true` jika pencatatan kegagalan loader aktif.
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::MissesOnly)
    }
}

/// TraceFilter - Kebijakan pencatatan `[CALL]` lintas seluruh modul DLL runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TraceFilter {
    /// Tidak mencetak baris `[CALL]`.
    Disabled,
    /// Mencetak seluruh panggilan API Win64 (`--trace-symbols`).
    All,
    /// Mencetak hanya panggilan API untuk nama modul yang cocok (lowercase, tanpa `.dll`).
    Modules(Box<SmallVec<[SmallVec<[u8; 32]>; 8]>>),
}

fn canonical_stem(raw: &str) -> SmallVec<[u8; 32]> {
    let trimmed = raw.trim();
    let lower = normalize_ascii_lower(trimmed);
    let mut out = SmallVec::<[u8; 32]>::new();
    let stem = lower.strip_suffix(b".dll").unwrap_or(&lower);
    out.extend_from_slice(stem);
    out
}

impl TraceFilter {
    /// parse_modules - Mengurai daftar nama modul dipisah koma (mis. `"DXGI,d3d11.dll"`).
    ///
    /// # Parameters
    /// - `csv`: String daftar nama modul dipisah koma.
    ///
    /// # Returns
    /// `Ok(TraceFilter::Modules(...))` berisi nama modul kanonis lowercase tanpa sufiks `.dll`.
    ///
    /// # Errors
    /// Mengembalikan pesan error statis bila string kosong atau terdapat elemen kosong.
    ///
    /// # Context
    /// Fungsi `no_std` murni; menyimpan hingga 8 modul secara inline di stack.
    pub fn parse_modules(csv: &str) -> Result<Self, &'static str> {
        if csv.trim().is_empty() {
            return Err("module list must not be empty");
        }
        let mut modules = SmallVec::<[SmallVec<[u8; 32]>; 8]>::new();
        for part in csv.split(',') {
            let stem = canonical_stem(part);
            if stem.is_empty() {
                return Err("module list contains an empty entry");
            }
            if !modules.contains(&stem) {
                modules.push(stem);
            }
        }
        if modules.is_empty() {
            return Err("module list must not be empty");
        }
        Ok(Self::Modules(Box::new(modules)))
    }

    /// matches - Menentukan apakah panggilan pada `library` harus dicetak ke `stderr`.
    ///
    /// # Parameters
    /// - `library`: Nama DLL asal (mis. `"kernel32.dll"` atau `"DXGI.DLL"`).
    ///
    /// # Returns
    /// `true` jika filter mengizinkan pencatatan untuk modul ini.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn matches(&self, library: &str) -> bool {
        match self {
            Self::Disabled => false,
            Self::All => true,
            Self::Modules(list) => {
                let target = canonical_stem(library);
                list.iter().any(|item| item == &target)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_filter_matches_case_insensitive_with_or_without_dll_suffix() {
        let filter = match TraceFilter::parse_modules("DXGI, d3d11.dll ,ADVAPI32") {
            Ok(f) => f,
            Err(err) => panic!("expected valid TraceFilter, got: {err}"),
        };
        assert!(filter.matches("dxgi.dll"));
        assert!(filter.matches("DXGI.DLL"));
        assert!(filter.matches("dxgi"));
        assert!(filter.matches("d3d11.dll"));
        assert!(filter.matches("advapi32.dll"));
        assert!(!filter.matches("kernel32.dll"));
        assert!(!filter.matches("msvcrt.dll"));

        assert!(!TraceFilter::Disabled.matches("dxgi.dll"));
        assert!(TraceFilter::All.matches("kernel32.dll"));
    }

    #[test]
    fn trace_filter_rejects_empty_or_blank_module_list() {
        assert!(TraceFilter::parse_modules("").is_err());
        assert!(TraceFilter::parse_modules("   ").is_err());
        assert!(TraceFilter::parse_modules("dxgi,").is_err());
        assert!(TraceFilter::parse_modules("dxgi,,d3d11").is_err());
    }

    #[test]
    fn loader_trace_mode_defaults_to_disabled_and_distinguishes_misses_only() {
        assert_eq!(LoaderTraceMode::default(), LoaderTraceMode::Disabled);
        assert_ne!(LoaderTraceMode::Disabled, LoaderTraceMode::MissesOnly);
        assert!(!LoaderTraceMode::Disabled.is_enabled());
        assert!(LoaderTraceMode::MissesOnly.is_enabled());
    }
}
