// Copyright (c) budicuy by dolphin developer 2026
//! Pembangun tabel biner SMBIOS 3.0 (`RSMB` = `0x52534D42`) murni `#![no_std]` ramah Miri.

extern crate alloc;

use alloc::vec::Vec;

/// SmbiosDmiInput - Masukan metadata DMI/machine-id untuk tabel SMBIOS 3.0 (`RawSmbiosData`).
#[derive(Clone, Copy, Debug)]
pub struct SmbiosDmiInput<'a> {
    /// Vendor BIOS (Type 0).
    pub bios_vendor: &'a str,
    /// Versi BIOS (Type 0).
    pub bios_version: &'a str,
    /// Tanggal rilis BIOS (Type 0).
    pub bios_date: &'a str,
    /// Pabrikan sistem (Type 1).
    pub sys_vendor: &'a str,
    /// Nama produk sistem (Type 1).
    pub product_name: &'a str,
    /// Versi produk sistem (Type 1).
    pub product_version: &'a str,
    /// Nomor seri sistem (Type 1).
    pub product_serial: &'a str,
    /// UUID 16-byte sistem (Type 1).
    pub system_uuid: [u8; 16],
    /// Pabrikan motherboard (Type 2).
    pub board_vendor: &'a str,
    /// Nama motherboard (Type 2).
    pub board_name: &'a str,
    /// Nomor seri motherboard (Type 2).
    pub board_serial: &'a str,
    /// Pabrikan chassis (Type 3).
    pub chassis_vendor: &'a str,
    /// Nomor seri chassis (Type 3).
    pub chassis_serial: &'a str,
    /// Merek prosesor (Type 4).
    pub cpu_version: &'a str,
    /// Jumlah inti prosesor (Type 4).
    pub core_count: u8,
}

impl Default for SmbiosDmiInput<'static> {
    fn default() -> Self {
        Self {
            bios_vendor: "American Megatrends Inc.",
            bios_version: "1.00",
            bios_date: "01/01/2024",
            sys_vendor: "Generic Systems",
            product_name: "Desktop PC",
            product_version: "1.0",
            product_serial: "SYS-0001",
            system_uuid: [
                0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
            ],
            board_vendor: "Generic Board Corp.",
            board_name: "Standard ATX",
            board_serial: "BRD-0001",
            chassis_vendor: "Generic Chassis",
            chassis_serial: "CHS-0001",
            cpu_version: "x86-64 Processor",
            core_count: 8,
        }
    }
}

fn push_string_area(out: &mut Vec<u8>, strings: &[&str]) {
    if strings.is_empty() {
        out.push(0);
        out.push(0);
        return;
    }
    for s in strings {
        let trimmed = s.trim();
        let bytes = if trimmed.is_empty() { b"None".as_slice() } else { trimmed.as_bytes() };
        for &b in bytes {
            if b != 0 {
                out.push(b);
            }
        }
        out.push(0);
    }
    out.push(0); // double-NUL terminator
}

fn push_type0_bios(out: &mut Vec<u8>, input: &SmbiosDmiInput<'_>) {
    let mut rec = [0u8; 24];
    rec[0] = 0; // Type 0: BIOS Information
    rec[1] = 24;
    rec[2..4].copy_from_slice(&0x0000u16.to_le_bytes());
    rec[4] = 1; // Vendor string #1
    rec[5] = 2; // BIOS Version #2
    rec[8] = 3; // Release Date #3
    rec[10] = 0x03; // PCI/BIOS characteristics
    out.extend_from_slice(&rec);
    push_string_area(out, &[input.bios_vendor, input.bios_version, input.bios_date]);
}

fn push_type1_system(out: &mut Vec<u8>, input: &SmbiosDmiInput<'_>) {
    let mut rec = [0u8; 27];
    rec[0] = 1; // Type 1: System Information
    rec[1] = 27;
    rec[2..4].copy_from_slice(&0x0001u16.to_le_bytes());
    rec[4] = 1; // Manufacturer
    rec[5] = 2; // Product Name
    rec[6] = 3; // Version
    rec[7] = 4; // Serial Number
    rec[8..24].copy_from_slice(&input.system_uuid);
    rec[24] = 6; // Wake-up Type: Power Switch
    out.extend_from_slice(&rec);
    push_string_area(
        out,
        &[
            input.sys_vendor,
            input.product_name,
            input.product_version,
            input.product_serial,
        ],
    );
}

fn push_type2_baseboard(out: &mut Vec<u8>, input: &SmbiosDmiInput<'_>) {
    let mut rec = [0u8; 15];
    rec[0] = 2; // Type 2: Baseboard Information
    rec[1] = 15;
    rec[2..4].copy_from_slice(&0x0002u16.to_le_bytes());
    rec[4] = 1; // Manufacturer
    rec[5] = 2; // Product
    rec[6] = 3; // Version
    rec[7] = 4; // Serial Number
    rec[13] = 10; // Board Type: Motherboard
    out.extend_from_slice(&rec);
    push_string_area(
        out,
        &[
            input.board_vendor,
            input.board_name,
            input.product_version,
            input.board_serial,
        ],
    );
}

fn push_type3_chassis(out: &mut Vec<u8>, input: &SmbiosDmiInput<'_>) {
    let mut rec = [0u8; 22];
    rec[0] = 3; // Type 3: System Enclosure
    rec[1] = 22;
    rec[2..4].copy_from_slice(&0x0003u16.to_le_bytes());
    rec[4] = 1; // Manufacturer
    rec[5] = 3; // Chassis Type: Desktop
    rec[6] = 2; // Version
    rec[7] = 3; // Serial Number
    out.extend_from_slice(&rec);
    push_string_area(
        out,
        &[input.chassis_vendor, input.product_version, input.chassis_serial],
    );
}

fn push_type4_processor(out: &mut Vec<u8>, input: &SmbiosDmiInput<'_>) {
    let mut rec = [0u8; 42];
    rec[0] = 4; // Type 4: Processor Information
    rec[1] = 42;
    rec[2..4].copy_from_slice(&0x0004u16.to_le_bytes());
    rec[4] = 1; // Socket Designation
    rec[5] = 3; // Processor Type: Central Processor
    rec[7] = 2; // Manufacturer
    rec[16] = 3; // Version
    rec[24] = 0x41; // CPU Enabled | Socket Populated
    rec[35] = input.core_count.max(1);
    rec[36] = input.core_count.max(1);
    rec[37] = input.core_count.max(1);
    out.extend_from_slice(&rec);
    push_string_area(out, &["AM4", input.sys_vendor, input.cpu_version]);
}

fn push_type32_boot(out: &mut Vec<u8>) {
    let mut rec = [0u8; 11];
    rec[0] = 32; // Type 32: System Boot Information
    rec[1] = 11;
    rec[2..4].copy_from_slice(&0x0020u16.to_le_bytes());
    out.extend_from_slice(&rec);
    push_string_area(out, &[]);
}

fn push_type127_end(out: &mut Vec<u8>) {
    let rec = [127u8, 4, 0x7F, 0x00, 0x00, 0x00];
    out.extend_from_slice(&rec);
}

/// build_smbios_rsmb_table - Membangun struktur `RawSmbiosData` (header 8B + SMBIOS 3.0 types 0/1/2/3/4/32/127).
///
/// # Parameters
/// - `input`: Data DMI / machine-id yang akan dikemas ke record SMBIOS.
///
/// # Returns
/// Byte biner lengkap siap disalin ke `SYSTEM_FIRMWARE_TABLE_INFORMATION.TableBuffer`.
pub fn build_smbios_rsmb_table(input: &SmbiosDmiInput<'_>) -> Vec<u8> {
    let mut table = Vec::with_capacity(512);
    push_type0_bios(&mut table, input);
    push_type1_system(&mut table, input);
    push_type2_baseboard(&mut table, input);
    push_type3_chassis(&mut table, input);
    push_type4_processor(&mut table, input);
    push_type32_boot(&mut table);
    push_type127_end(&mut table);

    let len_u32 = u32::try_from(table.len()).unwrap_or(0);
    let mut out = Vec::with_capacity(8 + table.len());
    out.push(0); // Used20CallingMethod
    out.push(3); // SMBIOSMajorVersion = 3
    out.push(0); // SMBIOSMinorVersion = 0
    out.push(0); // DmiRevision = 0
    out.extend_from_slice(&len_u32.to_le_bytes()); // Length
    out.extend_from_slice(&table);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smbios_rsmb_table_contains_valid_header_and_no_wine_strings() {
        let input = SmbiosDmiInput::default();
        let bytes = build_smbios_rsmb_table(&input);
        assert!(bytes.len() > 8 + 100);
        assert_eq!(bytes[1], 3); // SMBIOSMajorVersion
        let body_len = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        assert_eq!(usize::try_from(body_len).unwrap_or(0), bytes.len() - 8);
        assert!(!bytes.windows(4).any(|w| w.eq_ignore_ascii_case(b"wine")));

        // Walk structure headers and confirm types 0, 1, 2, 3, 4, 32, 127 are present.
        let mut cursor = 8usize;
        let mut seen = Vec::new();
        while cursor + 4 <= bytes.len() {
            let ty = bytes[cursor];
            let slen = usize::from(bytes[cursor + 1]);
            assert!(slen >= 4 && cursor + slen <= bytes.len());
            seen.push(ty);
            if ty == 127 {
                break;
            }
            let mut str_pos = cursor + slen;
            while str_pos + 1 < bytes.len() {
                if bytes[str_pos] == 0 && bytes[str_pos + 1] == 0 {
                    str_pos += 2;
                    break;
                }
                str_pos += 1;
            }
            cursor = str_pos;
        }
        assert_eq!(seen, [0, 1, 2, 3, 4, 32, 127]);
    }
}
