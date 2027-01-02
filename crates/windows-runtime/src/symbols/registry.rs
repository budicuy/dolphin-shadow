// Copyright (c) budicuy by dolphin developer 2026
//! Registri simbol host dan auditor impor PE32+ berbasis katalog domain.

use portable_executable::{ImportTable, SymbolLookup};
use smallvec::SmallVec;

use super::aliases;
use super::catalog_base::{CRT_CORE_SYMBOLS, MINIMAL_SYMBOLS, SEH_CORE_SYMBOLS, THREADS_VM_SYMBOLS};
use super::catalog_graphics::{DXVK_PREP_SYMBOLS, GRAPHICS_BASE_SYMBOLS};
use super::types::{
    AuditedSymbol, ImportAuditReport, OrdinalSymbolEntry, SymbolEntry, SymbolId, SymbolStatus,
    is_bundled_sidecar_dll,
};

const OS_CORE_TOTAL_NAMED: usize =
    GRAPHICS_BASE_SYMBOLS.len() + super::catalog_os_core::OS_CORE_EXTRA_COUNT;

const fn build_os_core_symbols() -> [SymbolEntry; OS_CORE_TOTAL_NAMED] {
    let mut out = [SymbolEntry {
        id: SymbolId::GetStdHandle,
        library: "kernel32.dll",
        name: "GetStdHandle",
    }; OS_CORE_TOTAL_NAMED];
    let mut idx = 0usize;
    while idx < GRAPHICS_BASE_SYMBOLS.len() {
        out[idx] = GRAPHICS_BASE_SYMBOLS[idx];
        idx += 1;
    }
    let mut extra = 0usize;
    while extra < super::catalog_os_core::OS_CORE_EXTRA_SYMBOLS.len() {
        out[GRAPHICS_BASE_SYMBOLS.len() + extra] =
            super::catalog_os_core::OS_CORE_EXTRA_SYMBOLS[extra];
        extra += 1;
    }
    out
}

/// OS_CORE_SYMBOLS - Daftar statis seluruh 602 simbol bernama M0 + M1 + M2 + Wave 3A.
pub static OS_CORE_SYMBOLS: [SymbolEntry; OS_CORE_TOTAL_NAMED] =
    build_os_core_symbols();

const NET_MEDIA_TOTAL_NAMED: usize =
    OS_CORE_TOTAL_NAMED + super::catalog_net_media::NET_MEDIA_EXTRA_COUNT;
const NET_MEDIA_TOTAL_ORDINALS: usize =
    super::catalog_os_core::OS_CORE_ORDINAL_COUNT
        + super::catalog_net_media::NET_MEDIA_ORDINAL_COUNT;

const fn build_net_media_symbols() -> [SymbolEntry; NET_MEDIA_TOTAL_NAMED] {
    let mut out = [SymbolEntry {
        id: SymbolId::GetStdHandle,
        library: "kernel32.dll",
        name: "GetStdHandle",
    }; NET_MEDIA_TOTAL_NAMED];
    let mut idx = 0usize;
    while idx < GRAPHICS_BASE_SYMBOLS.len() {
        out[idx] = GRAPHICS_BASE_SYMBOLS[idx];
        idx += 1;
    }
    let mut extra_a = 0usize;
    while extra_a < super::catalog_os_core::OS_CORE_EXTRA_SYMBOLS.len() {
        out[GRAPHICS_BASE_SYMBOLS.len() + extra_a] =
            super::catalog_os_core::OS_CORE_EXTRA_SYMBOLS[extra_a];
        extra_a += 1;
    }
    let base_b = GRAPHICS_BASE_SYMBOLS.len() + super::catalog_os_core::OS_CORE_EXTRA_SYMBOLS.len();
    let mut extra_b = 0usize;
    while extra_b < super::catalog_net_media::NET_MEDIA_EXTRA_SYMBOLS.len() {
        out[base_b + extra_b] = super::catalog_net_media::NET_MEDIA_EXTRA_SYMBOLS[extra_b];
        extra_b += 1;
    }
    out
}

const fn build_net_media_ordinals() -> [OrdinalSymbolEntry; NET_MEDIA_TOTAL_ORDINALS] {
    let mut out = [OrdinalSymbolEntry {
        id: SymbolId::OsCoreOrdinal(0),
        library: "wldap32.dll",
        ordinal: 0,
        canonical_name: "",
    }; NET_MEDIA_TOTAL_ORDINALS];
    let mut i = 0usize;
    while i < super::catalog_os_core::OS_CORE_ORDINALS.len() {
        out[i] = super::catalog_os_core::OS_CORE_ORDINALS[i];
        i += 1;
    }
    let base = super::catalog_os_core::OS_CORE_ORDINALS.len();
    let mut j = 0usize;
    while j < super::catalog_net_media::NET_MEDIA_ORDINALS.len() {
        out[base + j] = super::catalog_net_media::NET_MEDIA_ORDINALS[j];
        j += 1;
    }
    out
}

/// NET_MEDIA_SYMBOLS - Daftar statis seluruh 861 simbol bernama M0–M2 + Wave 3A + Wave 3B.
pub static NET_MEDIA_SYMBOLS: [SymbolEntry; NET_MEDIA_TOTAL_NAMED] =
    build_net_media_symbols();

/// NET_MEDIA_ALL_ORDINALS - Daftar statis seluruh 60 entri ordinal (`wldap32`, `ws2_32`, `oleaut32`).
pub static NET_MEDIA_ALL_ORDINALS: [OrdinalSymbolEntry; NET_MEDIA_TOTAL_ORDINALS] =
    build_net_media_ordinals();

const INPUT_XINPUT_TOTAL_NAMED: usize =
    NET_MEDIA_TOTAL_NAMED + super::catalog_input_xinput::INPUT_XINPUT_EXTRA_COUNT;
const INPUT_XINPUT_TOTAL_ORDINALS: usize =
    NET_MEDIA_TOTAL_ORDINALS + super::catalog_input_xinput::INPUT_XINPUT_ORDINAL_COUNT;

const fn build_input_xinput_symbols() -> [SymbolEntry; INPUT_XINPUT_TOTAL_NAMED] {
    let mut out = [SymbolEntry {
        id: SymbolId::GetStdHandle,
        library: "kernel32.dll",
        name: "GetStdHandle",
    }; INPUT_XINPUT_TOTAL_NAMED];
    let mut i = 0usize;
    while i < GRAPHICS_BASE_SYMBOLS.len() {
        out[i] = GRAPHICS_BASE_SYMBOLS[i];
        i += 1;
    }
    let base_a = GRAPHICS_BASE_SYMBOLS.len();
    let mut j = 0usize;
    while j < super::catalog_os_core::OS_CORE_EXTRA_SYMBOLS.len() {
        out[base_a + j] = super::catalog_os_core::OS_CORE_EXTRA_SYMBOLS[j];
        j += 1;
    }
    let base_b = base_a + super::catalog_os_core::OS_CORE_EXTRA_SYMBOLS.len();
    let mut k = 0usize;
    while k < super::catalog_net_media::NET_MEDIA_EXTRA_SYMBOLS.len() {
        out[base_b + k] = super::catalog_net_media::NET_MEDIA_EXTRA_SYMBOLS[k];
        k += 1;
    }
    let base_c = base_b + super::catalog_net_media::NET_MEDIA_EXTRA_SYMBOLS.len();
    let mut m = 0usize;
    while m < super::catalog_input_xinput::INPUT_XINPUT_EXTRA_SYMBOLS.len() {
        out[base_c + m] = super::catalog_input_xinput::INPUT_XINPUT_EXTRA_SYMBOLS[m];
        m += 1;
    }
    out
}

const fn build_input_xinput_ordinals() -> [OrdinalSymbolEntry; INPUT_XINPUT_TOTAL_ORDINALS] {
    let mut out = [OrdinalSymbolEntry {
        id: SymbolId::OsCoreOrdinal(0),
        library: "wldap32.dll",
        ordinal: 0,
        canonical_name: "",
    }; INPUT_XINPUT_TOTAL_ORDINALS];
    let mut i = 0usize;
    while i < super::catalog_os_core::OS_CORE_ORDINALS.len() {
        out[i] = super::catalog_os_core::OS_CORE_ORDINALS[i];
        i += 1;
    }
    let base_b = super::catalog_os_core::OS_CORE_ORDINALS.len();
    let mut j = 0usize;
    while j < super::catalog_net_media::NET_MEDIA_ORDINALS.len() {
        out[base_b + j] = super::catalog_net_media::NET_MEDIA_ORDINALS[j];
        j += 1;
    }
    let base_c = base_b + super::catalog_net_media::NET_MEDIA_ORDINALS.len();
    let mut k = 0usize;
    while k < super::catalog_input_xinput::INPUT_XINPUT_ORDINALS.len() {
        out[base_c + k] = super::catalog_input_xinput::INPUT_XINPUT_ORDINALS[k];
        k += 1;
    }
    out
}

/// INPUT_XINPUT_SYMBOLS - Daftar statis seluruh 888 simbol bernama M0–M2 + Wave 3A/3B/3C.
pub static INPUT_XINPUT_SYMBOLS: [SymbolEntry; INPUT_XINPUT_TOTAL_NAMED] =
    build_input_xinput_symbols();

/// INPUT_XINPUT_ALL_ORDINALS - Daftar statis seluruh 78 entri ordinal (`wldap32`, `ws2_32`, `oleaut32`, `xinput*`).
pub static INPUT_XINPUT_ALL_ORDINALS: [OrdinalSymbolEntry; INPUT_XINPUT_TOTAL_ORDINALS] =
    build_input_xinput_ordinals();

const LOADER_EXT_TOTAL_NAMED: usize =
    INPUT_XINPUT_TOTAL_NAMED + super::catalog_sdk_crypto::LOADER_EXT_EXTRA_COUNT;

const fn build_loader_ext_symbols() -> [SymbolEntry; LOADER_EXT_TOTAL_NAMED] {
    let mut out = [SymbolEntry {
        id: SymbolId::GetStdHandle,
        library: "kernel32.dll",
        name: "GetStdHandle",
    }; LOADER_EXT_TOTAL_NAMED];
    let mut i = 0usize;
    while i < GRAPHICS_BASE_SYMBOLS.len() {
        out[i] = GRAPHICS_BASE_SYMBOLS[i];
        i += 1;
    }
    let base_a = GRAPHICS_BASE_SYMBOLS.len();
    let mut j = 0usize;
    while j < super::catalog_os_core::OS_CORE_EXTRA_SYMBOLS.len() {
        out[base_a + j] = super::catalog_os_core::OS_CORE_EXTRA_SYMBOLS[j];
        j += 1;
    }
    let base_b = base_a + super::catalog_os_core::OS_CORE_EXTRA_SYMBOLS.len();
    let mut k = 0usize;
    while k < super::catalog_net_media::NET_MEDIA_EXTRA_SYMBOLS.len() {
        out[base_b + k] = super::catalog_net_media::NET_MEDIA_EXTRA_SYMBOLS[k];
        k += 1;
    }
    let base_c = base_b + super::catalog_net_media::NET_MEDIA_EXTRA_SYMBOLS.len();
    let mut m = 0usize;
    while m < super::catalog_input_xinput::INPUT_XINPUT_EXTRA_SYMBOLS.len() {
        out[base_c + m] = super::catalog_input_xinput::INPUT_XINPUT_EXTRA_SYMBOLS[m];
        m += 1;
    }
    let base_4a = base_c + super::catalog_input_xinput::INPUT_XINPUT_EXTRA_SYMBOLS.len();
    let mut n = 0usize;
    while n < super::catalog_sdk_crypto::LOADER_EXT_EXTRA_SYMBOLS.len() {
        out[base_4a + n] = super::catalog_sdk_crypto::LOADER_EXT_EXTRA_SYMBOLS[n];
        n += 1;
    }
    out
}

/// LOADER_EXT_SYMBOLS - Daftar statis seluruh 890 simbol bernama M0–M3 + Wave 4A.
pub static LOADER_EXT_SYMBOLS: [SymbolEntry; LOADER_EXT_TOTAL_NAMED] =
    build_loader_ext_symbols();

const SDK_CRYPTO_TOTAL_NAMED: usize =
    LOADER_EXT_TOTAL_NAMED + super::catalog_sdk_crypto::SDK_CRYPTO_EXTRA_COUNT;
const SDK_CRYPTO_TOTAL_ORDINALS: usize =
    INPUT_XINPUT_TOTAL_ORDINALS + super::catalog_sdk_crypto::SDK_CRYPTO_ORDINAL_COUNT;

const fn build_sdk_crypto_symbols() -> [SymbolEntry; SDK_CRYPTO_TOTAL_NAMED] {
    let mut out = [SymbolEntry {
        id: SymbolId::GetStdHandle,
        library: "kernel32.dll",
        name: "GetStdHandle",
    }; SDK_CRYPTO_TOTAL_NAMED];
    let mut i = 0usize;
    while i < LOADER_EXT_TOTAL_NAMED {
        out[i] = LOADER_EXT_SYMBOLS[i];
        i += 1;
    }
    let mut j = 0usize;
    while j < super::catalog_sdk_crypto::SDK_CRYPTO_EXTRA_SYMBOLS.len() {
        out[LOADER_EXT_TOTAL_NAMED + j] = super::catalog_sdk_crypto::SDK_CRYPTO_EXTRA_SYMBOLS[j];
        j += 1;
    }
    out
}

const fn build_sdk_crypto_ordinals() -> [OrdinalSymbolEntry; SDK_CRYPTO_TOTAL_ORDINALS] {
    let mut out = [OrdinalSymbolEntry {
        id: SymbolId::OsCoreOrdinal(0),
        library: "wldap32.dll",
        ordinal: 0,
        canonical_name: "",
    }; SDK_CRYPTO_TOTAL_ORDINALS];
    let mut i = 0usize;
    while i < INPUT_XINPUT_TOTAL_ORDINALS {
        out[i] = INPUT_XINPUT_ALL_ORDINALS[i];
        i += 1;
    }
    let mut j = 0usize;
    while j < super::catalog_sdk_crypto::SDK_CRYPTO_ORDINALS.len() {
        out[INPUT_XINPUT_TOTAL_ORDINALS + j] = super::catalog_sdk_crypto::SDK_CRYPTO_ORDINALS[j];
        j += 1;
    }
    out
}

/// SDK_CRYPTO_SYMBOLS - Daftar statis seluruh 977 simbol bernama M0–M4 Wave 4C.
pub static SDK_CRYPTO_SYMBOLS: [SymbolEntry; SDK_CRYPTO_TOTAL_NAMED] =
    build_sdk_crypto_symbols();

/// SDK_CRYPTO_ALL_ORDINALS - Daftar statis seluruh 90 entri ordinal (`wldap32`, `ws2_32`, `oleaut32`, `xinput*`).
pub static SDK_CRYPTO_ALL_ORDINALS: [OrdinalSymbolEntry; SDK_CRYPTO_TOTAL_ORDINALS] =
    build_sdk_crypto_ordinals();

const CRT_PLUGINS_TOTAL_NAMED: usize =
    SDK_CRYPTO_TOTAL_NAMED + super::catalog_crt_plugins::CRT_PLUGINS_EXTRA_COUNT;

const fn build_crt_plugins_symbols() -> [SymbolEntry; CRT_PLUGINS_TOTAL_NAMED] {
    let mut out = [SymbolEntry {
        id: SymbolId::GetStdHandle,
        library: "kernel32.dll",
        name: "GetStdHandle",
    }; CRT_PLUGINS_TOTAL_NAMED];
    let mut i = 0usize;
    while i < SDK_CRYPTO_TOTAL_NAMED {
        out[i] = SDK_CRYPTO_SYMBOLS[i];
        i += 1;
    }
    let mut j = 0usize;
    while j < super::catalog_crt_plugins::CRT_PLUGINS_EXTRA_SYMBOLS.len() {
        out[SDK_CRYPTO_TOTAL_NAMED + j] = super::catalog_crt_plugins::CRT_PLUGINS_EXTRA_SYMBOLS[j];
        j += 1;
    }
    out
}

/// CRT_PLUGINS_SYMBOLS - Daftar statis seluruh 1.249 simbol bernama M0–M5 Wave 5A.
pub static CRT_PLUGINS_SYMBOLS: [SymbolEntry; CRT_PLUGINS_TOTAL_NAMED] =
    build_crt_plugins_symbols();

const FULL_TOTAL_NAMED: usize =
    CRT_PLUGINS_TOTAL_NAMED + super::catalog_browser_gui::BROWSER_GUI_EXTRA_COUNT;
const FULL_TOTAL_ORDINALS: usize =
    SDK_CRYPTO_TOTAL_ORDINALS + super::catalog_browser_gui::BROWSER_GUI_ORDINAL_COUNT;

const fn build_full_symbols() -> [SymbolEntry; FULL_TOTAL_NAMED] {
    let mut out = [SymbolEntry {
        id: SymbolId::GetStdHandle,
        library: "kernel32.dll",
        name: "GetStdHandle",
    }; FULL_TOTAL_NAMED];
    let mut i = 0usize;
    while i < CRT_PLUGINS_TOTAL_NAMED {
        out[i] = CRT_PLUGINS_SYMBOLS[i];
        i += 1;
    }
    let mut j = 0usize;
    while j < super::catalog_browser_gui::BROWSER_GUI_EXTRA_SYMBOLS.len() {
        out[CRT_PLUGINS_TOTAL_NAMED + j] = super::catalog_browser_gui::BROWSER_GUI_EXTRA_SYMBOLS[j];
        j += 1;
    }
    out
}

const fn build_full_ordinals() -> [OrdinalSymbolEntry; FULL_TOTAL_ORDINALS] {
    let mut out = [OrdinalSymbolEntry {
        id: SymbolId::OsCoreOrdinal(0),
        library: "wldap32.dll",
        ordinal: 0,
        canonical_name: "",
    }; FULL_TOTAL_ORDINALS];
    let mut i = 0usize;
    while i < SDK_CRYPTO_TOTAL_ORDINALS {
        out[i] = SDK_CRYPTO_ALL_ORDINALS[i];
        i += 1;
    }
    let mut j = 0usize;
    while j < super::catalog_browser_gui::BROWSER_GUI_ORDINALS.len() {
        out[SDK_CRYPTO_TOTAL_ORDINALS + j] = super::catalog_browser_gui::BROWSER_GUI_ORDINALS[j];
        j += 1;
    }
    out
}

/// FULL_SYMBOLS - Daftar statis seluruh 1.713 simbol bernama M0–M5 Wave 5B.
pub static FULL_SYMBOLS: [SymbolEntry; FULL_TOTAL_NAMED] =
    build_full_symbols();

/// FULL_ALL_ORDINALS - Daftar statis seluruh 110 entri ordinal lapisan sebelumnya.
pub static FULL_ALL_ORDINALS: [OrdinalSymbolEntry; FULL_TOTAL_ORDINALS] =
    build_full_ordinals();

const SYSTEM_COMPAT_TOTAL_NAMED: usize =
    FULL_TOTAL_NAMED + super::catalog_system_compat::SYSTEM_COMPAT_EXTRA_COUNT;
const SYSTEM_COMPAT_TOTAL_ORDINALS: usize =
    FULL_TOTAL_ORDINALS + super::catalog_system_compat::SYSTEM_COMPAT_ORDINAL_COUNT;

const fn build_system_compat_symbols() -> [SymbolEntry; SYSTEM_COMPAT_TOTAL_NAMED] {
    let mut out = [SymbolEntry {
        id: SymbolId::GetStdHandle,
        library: "kernel32.dll",
        name: "GetStdHandle",
    }; SYSTEM_COMPAT_TOTAL_NAMED];
    let mut i = 0usize;
    while i < FULL_TOTAL_NAMED {
        out[i] = FULL_SYMBOLS[i];
        i += 1;
    }
    let mut j = 0usize;
    while j < super::catalog_system_compat::SYSTEM_COMPAT_EXTRA_SYMBOLS.len() {
        out[FULL_TOTAL_NAMED + j] = super::catalog_system_compat::SYSTEM_COMPAT_EXTRA_SYMBOLS[j];
        j += 1;
    }
    out
}

const fn build_system_compat_ordinals() -> [OrdinalSymbolEntry; SYSTEM_COMPAT_TOTAL_ORDINALS] {
    let mut out = [OrdinalSymbolEntry {
        id: SymbolId::OsCoreOrdinal(0),
        library: "wldap32.dll",
        ordinal: 0,
        canonical_name: "",
    }; SYSTEM_COMPAT_TOTAL_ORDINALS];
    let mut i = 0usize;
    while i < FULL_TOTAL_ORDINALS {
        out[i] = FULL_ALL_ORDINALS[i];
        i += 1;
    }
    let mut j = 0usize;
    while j < super::catalog_system_compat::SYSTEM_COMPAT_ORDINALS.len() {
        out[FULL_TOTAL_ORDINALS + j] = super::catalog_system_compat::SYSTEM_COMPAT_ORDINALS[j];
        j += 1;
    }
    out
}

/// SYSTEM_COMPAT_SYMBOLS - Daftar statis seluruh 1.730 simbol bernama termasuk domain kompatibilitas sistem.
pub static SYSTEM_COMPAT_SYMBOLS: [SymbolEntry; SYSTEM_COMPAT_TOTAL_NAMED] =
    build_system_compat_symbols();

/// SYSTEM_COMPAT_ALL_ORDINALS - Daftar statis seluruh 112 entri ordinal termasuk domain kompatibilitas sistem.
pub static SYSTEM_COMPAT_ALL_ORDINALS: [OrdinalSymbolEntry; SYSTEM_COMPAT_TOTAL_ORDINALS] =
    build_system_compat_ordinals();

/// SymbolRegistry - Tabel resolusi simbol host dan auditor impor PE32+.
#[derive(Clone, Copy, Debug)]
pub struct SymbolRegistry {
    entries: &'static [SymbolEntry],
    ordinal_entries: &'static [OrdinalSymbolEntry],
}

impl SymbolRegistry {
    /// milestone_zero - Membuat registri berisi 24 simbol Milestone 0.
    ///
    /// # Returns
    /// `SymbolRegistry` yang merujuk pada `MINIMAL_SYMBOLS`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn minimal() -> Self {
        Self {
            entries: &MINIMAL_SYMBOLS,
            ordinal_entries: &[],
        }
    }

    /// wave_one_a - Membuat registri berisi seluruh 69 simbol Milestone 0 + Wave 1A.
    ///
    /// # Returns
    /// `SymbolRegistry` yang merujuk pada `CRT_CORE_SYMBOLS`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn crt_core() -> Self {
        Self {
            entries: &CRT_CORE_SYMBOLS,
            ordinal_entries: &[],
        }
    }

    /// wave_one_b - Membuat registri berisi seluruh 98 simbol Milestone 0 + Wave 1A + Wave 1B.
    ///
    /// # Returns
    /// `SymbolRegistry` yang merujuk pada `THREADS_VM_SYMBOLS`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn threads_vm() -> Self {
        Self {
            entries: &THREADS_VM_SYMBOLS,
            ordinal_entries: &[],
        }
    }

    /// wave_one_c - Membuat registri berisi seluruh 104 simbol Milestone 0 + Wave 1A + 1B + 1C.
    ///
    /// # Returns
    /// `SymbolRegistry` yang merujuk pada `SEH_CORE_SYMBOLS`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn seh_core() -> Self {
        Self {
            entries: &SEH_CORE_SYMBOLS,
            ordinal_entries: &[],
        }
    }

    /// wave_two_a - Membuat registri berisi seluruh 195 simbol M0 + Wave 1 + Wave 2A.
    ///
    /// # Returns
    /// `SymbolRegistry` yang merujuk pada `DXVK_PREP_SYMBOLS`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn dxvk_prep() -> Self {
        Self {
            entries: &DXVK_PREP_SYMBOLS,
            ordinal_entries: &[],
        }
    }

    /// wave_two_b - Membuat registri berisi seluruh 241 simbol M0 + Wave 1 + Wave 2A + Wave 2B.
    ///
    /// # Returns
    /// `SymbolRegistry` yang merujuk pada `GRAPHICS_BASE_SYMBOLS`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn graphics_base() -> Self {
        Self {
            entries: &GRAPHICS_BASE_SYMBOLS,
            ordinal_entries: &[],
        }
    }

    /// wave_three_a - Membuat registri seluruh simbol M0–M2 + Wave 3A termasuk entri ordinal.
    ///
    /// # Returns
    /// `SymbolRegistry` yang merujuk pada `OS_CORE_SYMBOLS` dan `OS_CORE_ORDINALS`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub fn os_core() -> Self {
        Self {
            entries: &OS_CORE_SYMBOLS,
            ordinal_entries: &super::catalog_os_core::OS_CORE_ORDINALS,
        }
    }

    /// wave_three_b - Membuat registri seluruh simbol M0–M2 + Wave 3A + Wave 3B (861 nama + 60 ordinal).
    pub fn net_media() -> Self {
        Self {
            entries: &NET_MEDIA_SYMBOLS,
            ordinal_entries: &NET_MEDIA_ALL_ORDINALS,
        }
    }

    /// wave_three_c - Membuat registri seluruh simbol M0–M2 + Wave 3A/3B/3C (888 nama + 78 ordinal).
    pub fn input_xinput() -> Self {
        Self {
            entries: &INPUT_XINPUT_SYMBOLS,
            ordinal_entries: &INPUT_XINPUT_ALL_ORDINALS,
        }
    }

    /// wave_four_a - Membuat registri seluruh simbol M0–M3 + Wave 4A (890 nama + 78 ordinal).
    pub fn loader_ext() -> Self {
        Self {
            entries: &LOADER_EXT_SYMBOLS,
            ordinal_entries: &INPUT_XINPUT_ALL_ORDINALS,
        }
    }

    /// wave_four_c - Membuat registri seluruh simbol M0–M4 Wave 4C (977 nama + 90 ordinal).
    pub fn sdk_crypto() -> Self {
        Self {
            entries: &SDK_CRYPTO_SYMBOLS,
            ordinal_entries: &SDK_CRYPTO_ALL_ORDINALS,
        }
    }

    /// wave_five_a - Membuat registri seluruh simbol M0–M5 Wave 5A (1.249 nama + 90 ordinal).
    ///
    /// # Returns
    /// `SymbolRegistry` yang merujuk pada `CRT_PLUGINS_SYMBOLS` dan `SDK_CRYPTO_ALL_ORDINALS`.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn crt_plugins() -> Self {
        Self {
            entries: &CRT_PLUGINS_SYMBOLS,
            ordinal_entries: &SDK_CRYPTO_ALL_ORDINALS,
        }
    }

    /// full - Membuat registri seluruh simbol aktif (1.730 nama + 112 ordinal).
    ///
    /// # Returns
    /// `SymbolRegistry` yang merujuk pada `SYSTEM_COMPAT_SYMBOLS` dan `SYSTEM_COMPAT_ALL_ORDINALS`.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn full() -> Self {
        Self {
            entries: &SYSTEM_COMPAT_SYMBOLS,
            ordinal_entries: &SYSTEM_COMPAT_ALL_ORDINALS,
        }
    }

    /// entries - Mengembalikan irisan seluruh entri simbol terdaftar.
    ///
    /// # Returns
    /// Slice statis `&'static [SymbolEntry]`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn entries(&self) -> &'static [SymbolEntry] {
        self.entries
    }

    /// ordinal_entries - Mengembalikan irisan seluruh entri simbol ordinal terdaftar.
    ///
    /// # Returns
    /// Slice statis `&'static [OrdinalSymbolEntry]`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn ordinal_entries(&self) -> &'static [OrdinalSymbolEntry] {
        self.ordinal_entries
    }

    /// canonicalize_library_name - Menerapkan forwarding `kernelbase.dll`, `api-ms-win-*`, dan `ext-ms-win-*`.
    ///
    /// # Parameters
    /// - `lowercase_library`: Nama DLL yang sudah dinormalisasi lowercase ASCII.
    ///
    /// # Returns
    /// Nama pustaka kanonis host (`"kernel32.dll"`, `"advapi32.dll"`, `"user32.dll"`), atau input asli.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn canonicalize_library_name(lowercase_library: &str) -> &str {
        aliases::canonicalize_library_name(lowercase_library)
    }

    /// resolve - Mencari `SymbolId` berdasarkan pasangan `(library_lowercase, symbol_name)`.
    ///
    /// # Parameters
    /// - `lowercase_library`: Nama DLL lowercase ASCII.
    /// - `symbol_name`: Nama fungsi ekspor Windows.
    ///
    /// # Returns
    /// `Some(SymbolId)` jika tersedia pada host, atau `None` bila belum diimplementasikan.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn resolve(&self, lowercase_library: &str, symbol_name: &str) -> Option<SymbolId> {
        let canonical = match Self::canonicalize_library_name(lowercase_library) {
            "kernelbase.dll" => "kernel32.dll",
            "ucrtbase.dll" => "msvcrt.dll",
            other => other,
        };
        for entry in self.entries {
            if entry.library == canonical && entry.name == symbol_name {
                return Some(entry.id);
            }
        }
        None
    }

    /// resolve_ordinal - Mencari `SymbolId` berdasarkan pasangan `(library_lowercase, ordinal)`.
    ///
    /// # Parameters
    /// - `lowercase_library`: Nama DLL lowercase ASCII.
    /// - `ordinal`: Nomor ordinal 16-bit yang dicari.
    ///
    /// # Returns
    /// `Some(SymbolId)` jika ordinal tersedia pada host, atau `None` jika belum didukung.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn resolve_ordinal(&self, lowercase_library: &str, ordinal: u16) -> Option<SymbolId> {
        let canonical = Self::canonicalize_library_name(lowercase_library);
        for entry in self.ordinal_entries {
            if entry.library == canonical && entry.ordinal == ordinal {
                return Some(entry.id);
            }
        }
        None
    }

    /// audit_imports - Mengklasifikasikan seluruh simbol pada `ImportTable` PE32+.
    ///
    /// # Parameters
    /// - `imports`: Hasil `PortableExecutable::parse_imports`.
    ///
    /// # Returns
    /// `ImportAuditReport` berisi status `Ready`/`Missing` beserta totalnya.
    ///
    /// # Context
    /// Fungsi `no_std`; menyimpan hingga 64 entri secara inline di stack.
    pub fn audit_imports<'a>(&self, imports: &ImportTable<'a>) -> ImportAuditReport<'a> {
        let mut report = ImportAuditReport::default();
        for imported in &imports.symbols {
            let Some(library) = imports.libraries.get(imported.library_index) else {
                continue;
            };
            let canonical_str = Self::canonicalize_library_name(library.canonical_str());
            let mut canonical_library = SmallVec::<[u8; 32]>::new();
            canonical_library.extend_from_slice(canonical_str.as_bytes());

            let status = match imported.lookup {
                SymbolLookup::Name(name) => match self.resolve(library.canonical_str(), name) {
                    Some(id) => SymbolStatus::Ready(id),
                    None if is_bundled_sidecar_dll(canonical_str) => SymbolStatus::Bundled,
                    None => SymbolStatus::Missing,
                },
                SymbolLookup::Ordinal(ordinal) => {
                    match self.resolve_ordinal(library.canonical_str(), ordinal) {
                        Some(id) => SymbolStatus::Ready(id),
                        None if is_bundled_sidecar_dll(canonical_str) => SymbolStatus::Bundled,
                        None => SymbolStatus::Missing,
                    }
                }
            };

            match status {
                SymbolStatus::Ready(_) => report.ready_count = report.ready_count.saturating_add(1),
                SymbolStatus::Bundled => {
                    report.bundled_count = report.bundled_count.saturating_add(1);
                }
                SymbolStatus::Missing => {
                    report.missing_count = report.missing_count.saturating_add(1);
                }
            }

            report.entries.push(AuditedSymbol {
                library_name: library.original_name,
                canonical_library,
                lookup: imported.lookup,
                iat_slot_rva: imported.iat_slot_rva,
                status,
            });
        }
        report
    }
}
