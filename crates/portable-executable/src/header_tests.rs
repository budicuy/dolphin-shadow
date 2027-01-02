// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `header.rs`.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use super::*;

fn write_u16(buf: &mut [u8], offset: usize, value: u16) {
    buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn write_u32(buf: &mut [u8], offset: usize, value: u32) {
    buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn write_u64(buf: &mut [u8], offset: usize, value: u64) {
    buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn build_synthetic_pe(section_count: u16) -> Vec<u8> {
    let pe_offset: usize = 0x80;
    let coff_offset = pe_offset + 4;
    let optional_offset = coff_offset + 20;
    let optional_size: usize = 240;
    let sections_offset = optional_offset + optional_size;
    let headers_end = sections_offset + usize::from(section_count) * 40;
    let headers_aligned = (headers_end + 0x1FF) & !0x1FF;
    let file_size = headers_aligned + usize::from(section_count) * 0x200;
    let mut buf = vec![0u8; file_size];

    write_u16(&mut buf, 0, 0x5A4D);
    write_u32(&mut buf, 0x3C, u32::try_from(pe_offset).unwrap_or(0));
    buf[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");

    write_u16(&mut buf, coff_offset, 0x8664);
    write_u16(&mut buf, coff_offset + 2, section_count);
    write_u16(
        &mut buf,
        coff_offset + 16,
        u16::try_from(optional_size).unwrap_or(0),
    );

    let size_of_image = 0x1000u32 + u32::from(section_count) * 0x1000u32;
    write_u16(&mut buf, optional_offset, 0x020B);
    write_u32(&mut buf, optional_offset + 16, 0x1000);
    write_u64(&mut buf, optional_offset + 24, 0x1_4000_0000);
    write_u32(&mut buf, optional_offset + 32, 0x1000);
    write_u32(&mut buf, optional_offset + 36, 0x200);
    write_u32(&mut buf, optional_offset + 56, size_of_image);
    write_u32(
        &mut buf,
        optional_offset + 60,
        u32::try_from(headers_aligned).unwrap_or(0),
    );
    write_u16(&mut buf, optional_offset + 68, 3);
    write_u32(&mut buf, optional_offset + 108, 16);

    for index in 0..section_count {
        let entry = sections_offset + usize::from(index) * 40;
        let name = if index == 0 {
            *b".text\0\0\0"
        } else {
            *b".rdata\0\0"
        };
        buf[entry..entry + 8].copy_from_slice(&name);
        let va = 0x1000u32 + u32::from(index) * 0x1000u32;
        let raw_ptr = u32::try_from(headers_aligned).unwrap_or(0) + u32::from(index) * 0x200u32;
        write_u32(&mut buf, entry + 8, 0x200);
        write_u32(&mut buf, entry + 12, va);
        write_u32(&mut buf, entry + 16, 0x200);
        write_u32(&mut buf, entry + 20, raw_ptr);
        let chars = if index == 0 {
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE
        } else {
            IMAGE_SCN_MEM_READ
        };
        write_u32(&mut buf, entry + 36, chars);
    }

    buf
}

#[test]
fn parse_valid_pe32_plus_extracts_headers_and_sections() {
    let bytes = build_synthetic_pe(2);
    let parsed = match PortableExecutable::parse(&bytes) {
        Ok(pe) => pe,
        Err(err) => panic!("expected valid PE32+, got error: {err:?}"),
    };

    assert_eq!(parsed.image_base(), VirtualAddress::new(0x1_4000_0000));
    assert_eq!(parsed.entry_point_rva(), RelativeVirtualAddress::new(0x1000));
    assert_eq!(parsed.size_of_image(), 0x3000);
    assert_eq!(parsed.section_alignment().get(), 0x1000);
    assert_eq!(parsed.subsystem(), 3);
    assert_eq!(parsed.sections().len(), 2);
    assert_eq!(
        parsed.rva_to_file_offset(RelativeVirtualAddress::new(0x1020)),
        Ok(FileOffset::new(0x220))
    );
    assert_eq!(parsed.validate_image_layout(), Ok(()));
}

#[test]
fn parse_pe32_plus_with_twenty_sections_spills_smallvec() {
    let bytes = build_synthetic_pe(20);
    let parsed = match PortableExecutable::parse(&bytes) {
        Ok(pe) => pe,
        Err(err) => panic!("expected 20-section PE32+ to parse, got: {err:?}"),
    };
    assert_eq!(parsed.sections().len(), 20);
    assert_eq!(parsed.validate_image_layout(), Ok(()));
}

#[test]
fn parse_pe32_plus_invalid_signatures_and_truncated_input_returns_errors() {
    assert_eq!(
        PortableExecutable::parse(&[]).err(),
        Some(PortableExecutableError::TruncatedHeader)
    );

    let mut bad_dos = build_synthetic_pe(1);
    bad_dos[0] = b'X';
    assert_eq!(
        PortableExecutable::parse(&bad_dos).err(),
        Some(PortableExecutableError::InvalidDosSignature)
    );

    let mut bad_pe = build_synthetic_pe(1);
    bad_pe[0x80] = b'X';
    assert_eq!(
        PortableExecutable::parse(&bad_pe).err(),
        Some(PortableExecutableError::InvalidPeSignature)
    );

    let mut bad_machine = build_synthetic_pe(1);
    write_u16(&mut bad_machine, 0x84, 0x014C);
    assert_eq!(
        PortableExecutable::parse(&bad_machine).err(),
        Some(PortableExecutableError::UnsupportedMachine(0x014C))
    );

    let mut bad_magic = build_synthetic_pe(1);
    write_u16(&mut bad_magic, 0x98, 0x010B);
    assert_eq!(
        PortableExecutable::parse(&bad_magic).err(),
        Some(PortableExecutableError::UnsupportedOptionalMagic(0x010B))
    );
}

#[test]
fn validate_image_layout_unaligned_and_overflow_section_returns_errors() {
    let mut bad_align = build_synthetic_pe(1);
    write_u32(&mut bad_align, 0x98 + 32, 0x1500);
    let parsed = match PortableExecutable::parse(&bad_align) {
        Ok(pe) => pe,
        Err(err) => panic!("expected parse to succeed before layout check: {err:?}"),
    };
    assert_eq!(
        parsed.validate_image_layout(),
        Err(PortableExecutableError::InvalidAlignment)
    );

    let mut oob_section = build_synthetic_pe(1);
    write_u32(&mut oob_section, 0x98 + 240 + 8, 0x4000);
    let parsed_oob = match PortableExecutable::parse(&oob_section) {
        Ok(pe) => pe,
        Err(err) => panic!("expected parse to succeed before layout check: {err:?}"),
    };
    assert_eq!(
        parsed_oob.validate_image_layout(),
        Err(PortableExecutableError::OutOfBounds)
    );

    let mut overflow_section = build_synthetic_pe(1);
    write_u32(&mut overflow_section, 0x98 + 240 + 8, u32::MAX);
    let parsed_ovf = match PortableExecutable::parse(&overflow_section) {
        Ok(pe) => pe,
        Err(err) => panic!("expected parse to succeed before layout check: {err:?}"),
    };
    assert_eq!(
        parsed_ovf.validate_image_layout(),
        Err(PortableExecutableError::IntegerOverflow)
    );
}

#[test]
fn rva_to_file_offset_out_of_section_returns_out_of_bounds() {
    let bytes = build_synthetic_pe(1);
    let parsed = match PortableExecutable::parse(&bytes) {
        Ok(pe) => pe,
        Err(err) => panic!("expected valid PE32+, got: {err:?}"),
    };
    assert_eq!(
        parsed.rva_to_file_offset(RelativeVirtualAddress::new(0x1800)),
        Err(PortableExecutableError::OutOfBounds)
    );
}
