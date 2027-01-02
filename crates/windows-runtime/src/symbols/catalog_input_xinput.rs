// Copyright (c) budicuy by dolphin developer 2026
//! Katalog simbol tambahan dan ordinal domain input dan XInput (27 bernama + 18 ordinal).

use super::types::{OrdinalSymbolEntry, SymbolEntry, SymbolId};

/// Jumlah simbol bernama tambahan input_xinput di luar `NET_MEDIA_SYMBOLS`.
pub const INPUT_XINPUT_EXTRA_COUNT: usize = 27;

/// Jumlah entri simbol ordinal tambahan input_xinput (`xinput1_4`, `xinput1_3`, `xinput9_1_0`).
pub const INPUT_XINPUT_ORDINAL_COUNT: usize = 18;

/// INPUT_XINPUT_EXTRA_SYMBOLS - 6 simbol OS tersisa + 21 simbol XInput (3 alias DLL × 7 fungsi).
pub static INPUT_XINPUT_EXTRA_SYMBOLS: [SymbolEntry; INPUT_XINPUT_EXTRA_COUNT] = [
    SymbolEntry { id: SymbolId::InputXInput(0), library: "kernel32.dll", name: "SetThreadAffinityMask" },
    SymbolEntry { id: SymbolId::InputXInput(1), library: "kernel32.dll", name: "SetHandleCount" },
    SymbolEntry { id: SymbolId::InputXInput(2), library: "kernel32.dll", name: "HeapSetInformation" },
    SymbolEntry { id: SymbolId::InputXInput(3), library: "kernel32.dll", name: "GetVersion" },
    SymbolEntry { id: SymbolId::InputXInput(4), library: "kernel32.dll", name: "HeapDestroy" },
    SymbolEntry { id: SymbolId::InputXInput(5), library: "setupapi.dll", name: "SetupDiGetDeviceInstanceIdW" },
    SymbolEntry { id: SymbolId::InputXInput(6), library: "xinput1_4.dll", name: "XInputGetState" },
    SymbolEntry { id: SymbolId::InputXInput(7), library: "xinput1_4.dll", name: "XInputSetState" },
    SymbolEntry { id: SymbolId::InputXInput(8), library: "xinput1_4.dll", name: "XInputGetCapabilities" },
    SymbolEntry { id: SymbolId::InputXInput(9), library: "xinput1_4.dll", name: "XInputEnable" },
    SymbolEntry { id: SymbolId::InputXInput(10), library: "xinput1_4.dll", name: "XInputGetBatteryInformation" },
    SymbolEntry { id: SymbolId::InputXInput(11), library: "xinput1_4.dll", name: "XInputGetDSoundAudioDeviceGuids" },
    SymbolEntry { id: SymbolId::InputXInput(12), library: "xinput1_4.dll", name: "XInputGetKeystroke" },
    SymbolEntry { id: SymbolId::InputXInput(13), library: "xinput1_3.dll", name: "XInputGetState" },
    SymbolEntry { id: SymbolId::InputXInput(14), library: "xinput1_3.dll", name: "XInputSetState" },
    SymbolEntry { id: SymbolId::InputXInput(15), library: "xinput1_3.dll", name: "XInputGetCapabilities" },
    SymbolEntry { id: SymbolId::InputXInput(16), library: "xinput1_3.dll", name: "XInputEnable" },
    SymbolEntry { id: SymbolId::InputXInput(17), library: "xinput1_3.dll", name: "XInputGetBatteryInformation" },
    SymbolEntry { id: SymbolId::InputXInput(18), library: "xinput1_3.dll", name: "XInputGetDSoundAudioDeviceGuids" },
    SymbolEntry { id: SymbolId::InputXInput(19), library: "xinput1_3.dll", name: "XInputGetKeystroke" },
    SymbolEntry { id: SymbolId::InputXInput(20), library: "xinput9_1_0.dll", name: "XInputGetState" },
    SymbolEntry { id: SymbolId::InputXInput(21), library: "xinput9_1_0.dll", name: "XInputSetState" },
    SymbolEntry { id: SymbolId::InputXInput(22), library: "xinput9_1_0.dll", name: "XInputGetCapabilities" },
    SymbolEntry { id: SymbolId::InputXInput(23), library: "xinput9_1_0.dll", name: "XInputEnable" },
    SymbolEntry { id: SymbolId::InputXInput(24), library: "xinput9_1_0.dll", name: "XInputGetBatteryInformation" },
    SymbolEntry { id: SymbolId::InputXInput(25), library: "xinput9_1_0.dll", name: "XInputGetDSoundAudioDeviceGuids" },
    SymbolEntry { id: SymbolId::InputXInput(26), library: "xinput9_1_0.dll", name: "XInputGetKeystroke" },
];

/// INPUT_XINPUT_ORDINALS - Ordinal XInput (`#2..#5`, `#7`, `#100` `XInputGetStateEx`) untuk ketiga alias DLL.
pub const INPUT_XINPUT_ORDINALS: [OrdinalSymbolEntry; INPUT_XINPUT_ORDINAL_COUNT] = [
    OrdinalSymbolEntry { id: SymbolId::InputXInputOrdinal(0), library: "xinput1_4.dll", ordinal: 2, canonical_name: "XInputGetState" },
    OrdinalSymbolEntry { id: SymbolId::InputXInputOrdinal(1), library: "xinput1_4.dll", ordinal: 3, canonical_name: "XInputSetState" },
    OrdinalSymbolEntry { id: SymbolId::InputXInputOrdinal(2), library: "xinput1_4.dll", ordinal: 4, canonical_name: "XInputGetCapabilities" },
    OrdinalSymbolEntry { id: SymbolId::InputXInputOrdinal(3), library: "xinput1_4.dll", ordinal: 5, canonical_name: "XInputEnable" },
    OrdinalSymbolEntry { id: SymbolId::InputXInputOrdinal(4), library: "xinput1_4.dll", ordinal: 7, canonical_name: "XInputGetBatteryInformation" },
    OrdinalSymbolEntry { id: SymbolId::InputXInputOrdinal(5), library: "xinput1_4.dll", ordinal: 100, canonical_name: "XInputGetStateEx" },
    OrdinalSymbolEntry { id: SymbolId::InputXInputOrdinal(6), library: "xinput1_3.dll", ordinal: 2, canonical_name: "XInputGetState" },
    OrdinalSymbolEntry { id: SymbolId::InputXInputOrdinal(7), library: "xinput1_3.dll", ordinal: 3, canonical_name: "XInputSetState" },
    OrdinalSymbolEntry { id: SymbolId::InputXInputOrdinal(8), library: "xinput1_3.dll", ordinal: 4, canonical_name: "XInputGetCapabilities" },
    OrdinalSymbolEntry { id: SymbolId::InputXInputOrdinal(9), library: "xinput1_3.dll", ordinal: 5, canonical_name: "XInputEnable" },
    OrdinalSymbolEntry { id: SymbolId::InputXInputOrdinal(10), library: "xinput1_3.dll", ordinal: 7, canonical_name: "XInputGetBatteryInformation" },
    OrdinalSymbolEntry { id: SymbolId::InputXInputOrdinal(11), library: "xinput1_3.dll", ordinal: 100, canonical_name: "XInputGetStateEx" },
    OrdinalSymbolEntry { id: SymbolId::InputXInputOrdinal(12), library: "xinput9_1_0.dll", ordinal: 2, canonical_name: "XInputGetState" },
    OrdinalSymbolEntry { id: SymbolId::InputXInputOrdinal(13), library: "xinput9_1_0.dll", ordinal: 3, canonical_name: "XInputSetState" },
    OrdinalSymbolEntry { id: SymbolId::InputXInputOrdinal(14), library: "xinput9_1_0.dll", ordinal: 4, canonical_name: "XInputGetCapabilities" },
    OrdinalSymbolEntry { id: SymbolId::InputXInputOrdinal(15), library: "xinput9_1_0.dll", ordinal: 5, canonical_name: "XInputEnable" },
    OrdinalSymbolEntry { id: SymbolId::InputXInputOrdinal(16), library: "xinput9_1_0.dll", ordinal: 7, canonical_name: "XInputGetBatteryInformation" },
    OrdinalSymbolEntry { id: SymbolId::InputXInputOrdinal(17), library: "xinput9_1_0.dll", ordinal: 100, canonical_name: "XInputGetStateEx" },
];
