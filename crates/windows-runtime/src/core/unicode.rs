// Copyright (c) budicuy by dolphin developer 2026
//! Konversi UTF-16LE ke/dari UTF-8 berbasis stack (`SmallVec`) tanpa panic.

use smallvec::SmallVec;

/// utf16le_to_utf8 - Mengonversi slice UTF-16LE menjadi byte UTF-8 inline-first.
///
/// Unpaired high/low surrogate diganti aman dengan `U+FFFD` (`REPLACEMENT_CHARACTER`).
///
/// # Parameters
/// - `units`: Slice code unit UTF-16LE.
///
/// # Returns
/// `SmallVec<[u8; 256]>` berisi representasi UTF-8 valid.
///
/// # Context
/// Fungsi `no_std`; menyimpan hingga 256 byte di stack dan hanya spill jika penuh.
pub fn utf16le_to_utf8(units: &[u16]) -> SmallVec<[u8; 256]> {
    let mut output = SmallVec::<[u8; 256]>::new();
    let mut scratch = [0u8; 4];
    for decoded in core::char::decode_utf16(units.iter().copied()) {
        let character = decoded.unwrap_or(core::char::REPLACEMENT_CHARACTER);
        let encoded = character.encode_utf8(&mut scratch);
        output.extend_from_slice(encoded.as_bytes());
    }
    output
}

/// utf8_to_utf16le - Mengonversi string UTF-8 menjadi code unit UTF-16LE inline-first.
///
/// # Parameters
/// - `text`: String UTF-8 valid.
///
/// # Returns
/// `SmallVec<[u16; 128]>` berisi urutan code unit UTF-16LE.
///
/// # Context
/// Fungsi `no_std`; menyimpan hingga 128 code unit di stack dan hanya spill jika penuh.
pub fn utf8_to_utf16le(text: &str) -> SmallVec<[u16; 128]> {
    let mut output = SmallVec::<[u16; 128]>::new();
    for unit in text.encode_utf16() {
        output.push(unit);
    }
    output
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::string::String;
    use alloc::vec::Vec;

    use super::*;

    #[test]
    fn utf16le_to_utf8_ascii_and_surrogate_pair_round_trips() {
        let sample = "Hello € 🚀";
        let utf16 = utf8_to_utf16le(sample);
        assert_eq!(utf16.as_slice(), &[72, 101, 108, 108, 111, 32, 0x20AC, 32, 0xD83D, 0xDE80]);

        let utf8 = utf16le_to_utf8(&utf16);
        assert_eq!(core::str::from_utf8(&utf8), Ok(sample));
    }

    #[test]
    fn utf16le_to_utf8_unpaired_surrogates_emit_replacement_character() {
        let only_high = utf16le_to_utf8(&[0xD800]);
        assert_eq!(core::str::from_utf8(&only_high), Ok("\u{FFFD}"));

        let only_low = utf16le_to_utf8(&[0xDC00]);
        assert_eq!(core::str::from_utf8(&only_low), Ok("\u{FFFD}"));

        let high_then_ascii = utf16le_to_utf8(&[0xD800, 0x0041]);
        assert_eq!(core::str::from_utf8(&high_then_ascii), Ok("\u{FFFD}A"));
    }

    #[test]
    fn utf16le_and_utf8_long_strings_spill_smallvec_cleanly() {
        assert!(utf16le_to_utf8(&[]).is_empty());
        assert!(utf8_to_utf16le("").is_empty());

        let mut long_text = String::new();
        for _ in 0..300 {
            long_text.push('A');
        }
        let encoded = utf8_to_utf16le(&long_text);
        assert_eq!(encoded.len(), 300);
        assert!(encoded.spilled());

        let decoded = utf16le_to_utf8(&encoded);
        assert_eq!(decoded.len(), 300);
        assert!(decoded.spilled());
        assert_eq!(core::str::from_utf8(&decoded), Ok(long_text.as_str()));

        let repeated_units: Vec<u16> = core::iter::repeat_n(0x0042u16, 128).collect();
        let inline_decoded = utf16le_to_utf8(&repeated_units);
        assert!(!inline_decoded.spilled());
    }
}
