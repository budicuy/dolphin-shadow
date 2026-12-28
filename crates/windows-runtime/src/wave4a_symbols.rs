// Copyright (c) budicuy by dolphin developer 2026
//! Daftar statis simbol tambahan Wave 4A (`advapi32.dll!SystemFunction036`, `user32.dll!PeekMessageW`).

use crate::symbol_registry::{SymbolEntry, SymbolId};

/// Jumlah simbol bernama tambahan Wave 4A di luar `WAVE_THREE_C_SYMBOLS`.
pub const WAVE_FOUR_A_EXTRA_COUNT: usize = 2;

/// WAVE_FOUR_A_EXTRA_SYMBOLS - 2 simbol tambahan Wave 4A untuk audit dan resolusi dinamis.
pub static WAVE_FOUR_A_EXTRA_SYMBOLS: [SymbolEntry; WAVE_FOUR_A_EXTRA_COUNT] = [
    SymbolEntry {
        id: SymbolId::WaveFourA(0),
        library: "advapi32.dll",
        name: "SystemFunction036",
    },
    SymbolEntry {
        id: SymbolId::WaveFourA(1),
        library: "user32.dll",
        name: "PeekMessageW",
    },
];
