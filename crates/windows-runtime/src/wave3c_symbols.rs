// Copyright (c) budicuy by dolphin developer 2026
//! Daftar statis simbol tambahan Wave 3C (6 simbol OS tersisa + alias `xinput1_4`/`1_3`/`9_1_0`).

use crate::symbol_registry::{OrdinalSymbolEntry, SymbolEntry, SymbolId};

/// Jumlah simbol bernama tambahan Wave 3C di luar `WAVE_THREE_B_SYMBOLS`.
pub const WAVE_THREE_C_EXTRA_COUNT: usize = 27;

/// Jumlah entri simbol ordinal tambahan Wave 3C (`xinput1_4`, `xinput1_3`, `xinput9_1_0`).
pub const WAVE_THREE_C_ORDINAL_COUNT: usize = 18;

/// WAVE_THREE_C_EXTRA_SYMBOLS - 6 simbol OS tersisa + 21 simbol XInput (3 alias DLL × 7 fungsi).
pub static WAVE_THREE_C_EXTRA_SYMBOLS: [SymbolEntry; WAVE_THREE_C_EXTRA_COUNT] = [
    SymbolEntry { id: SymbolId::WaveThreeC(0), library: "kernel32.dll", name: "SetThreadAffinityMask" },
    SymbolEntry { id: SymbolId::WaveThreeC(1), library: "kernel32.dll", name: "SetHandleCount" },
    SymbolEntry { id: SymbolId::WaveThreeC(2), library: "kernel32.dll", name: "HeapSetInformation" },
    SymbolEntry { id: SymbolId::WaveThreeC(3), library: "kernel32.dll", name: "GetVersion" },
    SymbolEntry { id: SymbolId::WaveThreeC(4), library: "kernel32.dll", name: "HeapDestroy" },
    SymbolEntry { id: SymbolId::WaveThreeC(5), library: "setupapi.dll", name: "SetupDiGetDeviceInstanceIdW" },
    SymbolEntry { id: SymbolId::WaveThreeC(6), library: "xinput1_4.dll", name: "XInputGetState" },
    SymbolEntry { id: SymbolId::WaveThreeC(7), library: "xinput1_4.dll", name: "XInputSetState" },
    SymbolEntry { id: SymbolId::WaveThreeC(8), library: "xinput1_4.dll", name: "XInputGetCapabilities" },
    SymbolEntry { id: SymbolId::WaveThreeC(9), library: "xinput1_4.dll", name: "XInputEnable" },
    SymbolEntry { id: SymbolId::WaveThreeC(10), library: "xinput1_4.dll", name: "XInputGetBatteryInformation" },
    SymbolEntry { id: SymbolId::WaveThreeC(11), library: "xinput1_4.dll", name: "XInputGetDSoundAudioDeviceGuids" },
    SymbolEntry { id: SymbolId::WaveThreeC(12), library: "xinput1_4.dll", name: "XInputGetKeystroke" },
    SymbolEntry { id: SymbolId::WaveThreeC(13), library: "xinput1_3.dll", name: "XInputGetState" },
    SymbolEntry { id: SymbolId::WaveThreeC(14), library: "xinput1_3.dll", name: "XInputSetState" },
    SymbolEntry { id: SymbolId::WaveThreeC(15), library: "xinput1_3.dll", name: "XInputGetCapabilities" },
    SymbolEntry { id: SymbolId::WaveThreeC(16), library: "xinput1_3.dll", name: "XInputEnable" },
    SymbolEntry { id: SymbolId::WaveThreeC(17), library: "xinput1_3.dll", name: "XInputGetBatteryInformation" },
    SymbolEntry { id: SymbolId::WaveThreeC(18), library: "xinput1_3.dll", name: "XInputGetDSoundAudioDeviceGuids" },
    SymbolEntry { id: SymbolId::WaveThreeC(19), library: "xinput1_3.dll", name: "XInputGetKeystroke" },
    SymbolEntry { id: SymbolId::WaveThreeC(20), library: "xinput9_1_0.dll", name: "XInputGetState" },
    SymbolEntry { id: SymbolId::WaveThreeC(21), library: "xinput9_1_0.dll", name: "XInputSetState" },
    SymbolEntry { id: SymbolId::WaveThreeC(22), library: "xinput9_1_0.dll", name: "XInputGetCapabilities" },
    SymbolEntry { id: SymbolId::WaveThreeC(23), library: "xinput9_1_0.dll", name: "XInputEnable" },
    SymbolEntry { id: SymbolId::WaveThreeC(24), library: "xinput9_1_0.dll", name: "XInputGetBatteryInformation" },
    SymbolEntry { id: SymbolId::WaveThreeC(25), library: "xinput9_1_0.dll", name: "XInputGetDSoundAudioDeviceGuids" },
    SymbolEntry { id: SymbolId::WaveThreeC(26), library: "xinput9_1_0.dll", name: "XInputGetKeystroke" },
];

/// WAVE_THREE_C_ORDINALS - Ordinal XInput (`#2..#5`, `#7`, `#100` `XInputGetStateEx`) untuk ketiga alias DLL.
pub const WAVE_THREE_C_ORDINALS: [OrdinalSymbolEntry; WAVE_THREE_C_ORDINAL_COUNT] = [
    OrdinalSymbolEntry { id: SymbolId::WaveThreeCOrdinal(0), library: "xinput1_4.dll", ordinal: 2, canonical_name: "XInputGetState" },
    OrdinalSymbolEntry { id: SymbolId::WaveThreeCOrdinal(1), library: "xinput1_4.dll", ordinal: 3, canonical_name: "XInputSetState" },
    OrdinalSymbolEntry { id: SymbolId::WaveThreeCOrdinal(2), library: "xinput1_4.dll", ordinal: 4, canonical_name: "XInputGetCapabilities" },
    OrdinalSymbolEntry { id: SymbolId::WaveThreeCOrdinal(3), library: "xinput1_4.dll", ordinal: 5, canonical_name: "XInputEnable" },
    OrdinalSymbolEntry { id: SymbolId::WaveThreeCOrdinal(4), library: "xinput1_4.dll", ordinal: 7, canonical_name: "XInputGetBatteryInformation" },
    OrdinalSymbolEntry { id: SymbolId::WaveThreeCOrdinal(5), library: "xinput1_4.dll", ordinal: 100, canonical_name: "XInputGetStateEx" },
    OrdinalSymbolEntry { id: SymbolId::WaveThreeCOrdinal(6), library: "xinput1_3.dll", ordinal: 2, canonical_name: "XInputGetState" },
    OrdinalSymbolEntry { id: SymbolId::WaveThreeCOrdinal(7), library: "xinput1_3.dll", ordinal: 3, canonical_name: "XInputSetState" },
    OrdinalSymbolEntry { id: SymbolId::WaveThreeCOrdinal(8), library: "xinput1_3.dll", ordinal: 4, canonical_name: "XInputGetCapabilities" },
    OrdinalSymbolEntry { id: SymbolId::WaveThreeCOrdinal(9), library: "xinput1_3.dll", ordinal: 5, canonical_name: "XInputEnable" },
    OrdinalSymbolEntry { id: SymbolId::WaveThreeCOrdinal(10), library: "xinput1_3.dll", ordinal: 7, canonical_name: "XInputGetBatteryInformation" },
    OrdinalSymbolEntry { id: SymbolId::WaveThreeCOrdinal(11), library: "xinput1_3.dll", ordinal: 100, canonical_name: "XInputGetStateEx" },
    OrdinalSymbolEntry { id: SymbolId::WaveThreeCOrdinal(12), library: "xinput9_1_0.dll", ordinal: 2, canonical_name: "XInputGetState" },
    OrdinalSymbolEntry { id: SymbolId::WaveThreeCOrdinal(13), library: "xinput9_1_0.dll", ordinal: 3, canonical_name: "XInputSetState" },
    OrdinalSymbolEntry { id: SymbolId::WaveThreeCOrdinal(14), library: "xinput9_1_0.dll", ordinal: 4, canonical_name: "XInputGetCapabilities" },
    OrdinalSymbolEntry { id: SymbolId::WaveThreeCOrdinal(15), library: "xinput9_1_0.dll", ordinal: 5, canonical_name: "XInputEnable" },
    OrdinalSymbolEntry { id: SymbolId::WaveThreeCOrdinal(16), library: "xinput9_1_0.dll", ordinal: 7, canonical_name: "XInputGetBatteryInformation" },
    OrdinalSymbolEntry { id: SymbolId::WaveThreeCOrdinal(17), library: "xinput9_1_0.dll", ordinal: 100, canonical_name: "XInputGetStateEx" },
];
