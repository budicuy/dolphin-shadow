// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `export.rs`.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::header::IMAGE_SCN_MEM_READ;

fn write_u16(buf: &mut [u8], offset: usize, value: u16) {
    buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn write_u32(buf: &mut [u8], offset: usize, value: u32) {
    buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn write_u64(buf: &mut [u8], offset: usize, value: u64) {
    buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn write_cstr(buf: &mut [u8], offset: usize, text: &[u8]) {
    buf[offset..offset + text.len()].copy_from_slice(text);
    buf[offset + text.len()] = 0;
}

fn build_pe_with_exports(export_rva: u32, export_size: u32, rdata: &[u8]) -> Vec<u8> {
    let pe_offset: usize = 0x80;
    let coff_offset = pe_offset + 4;
    let optional_offset = coff_offset + 20;
    let optional_size: usize = 240;
    let sections_offset = optional_offset + optional_size;
    let headers_aligned: usize = 0x200;
    let raw_size = ((rdata.len() + 0x1FF) & !0x1FF).max(0x200);
    let size_of_image = 0x1000u32 + u32::try_from((raw_size + 0xFFF) & !0xFFF).unwrap_or(0);
    let mut buf = vec![0u8; headers_aligned + raw_size];

    write_u16(&mut buf, 0, 0x5A4D);
    write_u32(&mut buf, 0x3C, u32::try_from(pe_offset).unwrap_or(0));
    buf[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");
    write_u16(&mut buf, coff_offset, 0x8664);
    write_u16(&mut buf, coff_offset + 2, 1);
    write_u16(&mut buf, coff_offset + 16, u16::try_from(optional_size).unwrap_or(0));

    write_u16(&mut buf, optional_offset, 0x020B);
    write_u32(&mut buf, optional_offset + 16, 0x1000);
    write_u64(&mut buf, optional_offset + 24, 0x1_4000_0000);
    write_u32(&mut buf, optional_offset + 32, 0x1000);
    write_u32(&mut buf, optional_offset + 36, 0x200);
    write_u32(&mut buf, optional_offset + 56, size_of_image);
    write_u32(&mut buf, optional_offset + 60, u32::try_from(headers_aligned).unwrap_or(0));
    write_u16(&mut buf, optional_offset + 68, 3);
    write_u32(&mut buf, optional_offset + 108, 16);

    let dir_off = optional_offset + 112 + EXPORT_DIRECTORY_INDEX * 8;
    write_u32(&mut buf, dir_off, export_rva);
    write_u32(&mut buf, dir_off + 4, export_size);

    buf[sections_offset..sections_offset + 8].copy_from_slice(b".edata\0\0");
    write_u32(&mut buf, sections_offset + 8, u32::try_from(raw_size).unwrap_or(0));
    write_u32(&mut buf, sections_offset + 12, 0x1000);
    write_u32(&mut buf, sections_offset + 16, u32::try_from(raw_size).unwrap_or(0));
    write_u32(&mut buf, sections_offset + 20, u32::try_from(headers_aligned).unwrap_or(0));
    write_u32(&mut buf, sections_offset + 36, IMAGE_SCN_MEM_READ);

    buf[headers_aligned..headers_aligned + rdata.len()].copy_from_slice(rdata);
    buf
}

#[test]
fn parse_exports_name_ordinal_and_forwarder_succeeds() {
    let mut rdata = vec![0u8; 0x200];
    let base_rva = 0x1000u32;

    write_u32(&mut rdata, 12, base_rva + 0x60); // Name
    write_u32(&mut rdata, 16, 10); // OrdinalBase
    write_u32(&mut rdata, 20, 3); // NumberOfFunctions
    write_u32(&mut rdata, 24, 2); // NumberOfNames
    write_u32(&mut rdata, 28, base_rva + 0x30); // AddressOfFunctions
    write_u32(&mut rdata, 32, base_rva + 0x40); // AddressOfNames
    write_u32(&mut rdata, 36, base_rva + 0x50); // AddressOfNameOrdinals

    // EAT: [0]=0x1800, [1]=forwarder@0x1080, [2]=0x1900 (ordinal-only #12)
    write_u32(&mut rdata, 0x30, 0x1800);
    write_u32(&mut rdata, 0x34, base_rva + 0x80);
    write_u32(&mut rdata, 0x38, 0x1900);

    // Names + Ordinals
    write_u32(&mut rdata, 0x40, base_rva + 0xA0);
    write_u32(&mut rdata, 0x44, base_rva + 0xB0);
    write_u16(&mut rdata, 0x50, 0);
    write_u16(&mut rdata, 0x52, 1);

    write_cstr(&mut rdata, 0x60, b"plugin_forwarder.dll");
    write_cstr(&mut rdata, 0x80, b"plugin_core.AddNumbers");
    write_cstr(&mut rdata, 0xA0, b"AddNumbers");
    write_cstr(&mut rdata, 0xB0, b"ForwardedAdd");

    let bytes = build_pe_with_exports(base_rva, 0x100, &rdata);
    let pe = match PortableExecutable::parse(&bytes) {
        Ok(p) => p,
        Err(err) => panic!("expected valid PE32+: {err:?}"),
    };
    let table = match pe.parse_exports() {
        Ok(t) => t,
        Err(err) => panic!("expected valid exports: {err:?}"),
    };

    assert_eq!(table.dll_name, "plugin_forwarder.dll");
    assert_eq!(table.ordinal_base, 10);
    assert_eq!(table.symbols.len(), 3);
    assert_eq!(
        table.find_by_name("AddNumbers").map(|s| s.target),
        Some(ExportTarget::Rva(RelativeVirtualAddress::new(0x1800)))
    );
    assert_eq!(
        table.find_by_name("ForwardedAdd").map(|s| s.target),
        Some(ExportTarget::Forwarder("plugin_core.AddNumbers"))
    );
    assert_eq!(
        table.find_by_ordinal(12).map(|s| (s.name, s.target)),
        Some((None, ExportTarget::Rva(RelativeVirtualAddress::new(0x1900))))
    );
}

#[test]
fn parse_exports_missing_directory_returns_empty_table() {
    let bytes = build_pe_with_exports(0, 0, &[0u8; 0x200]);
    let pe = match PortableExecutable::parse(&bytes) {
        Ok(p) => p,
        Err(err) => panic!("expected valid PE32+: {err:?}"),
    };
    let table = match pe.parse_exports() {
        Ok(t) => t,
        Err(err) => panic!("expected empty export table: {err:?}"),
    };
    assert!(table.symbols.is_empty());
}

#[test]
fn parse_exports_invalid_counts_or_oob_rva_returns_error() {
    let mut rdata = vec![0u8; 0x200];
    write_u32(&mut rdata, 20, 1); // NumberOfFunctions
    write_u32(&mut rdata, 24, 3); // NumberOfNames > NumberOfFunctions
    let bytes = build_pe_with_exports(0x1000, 0x100, &rdata);
    let pe = match PortableExecutable::parse(&bytes) {
        Ok(p) => p,
        Err(err) => panic!("expected valid PE32+: {err:?}"),
    };
    assert_eq!(
        pe.parse_exports(),
        Err(PortableExecutableError::InvalidExportDirectory)
    );

    let oob_bytes = build_pe_with_exports(0x9000, 0x40, &[0u8; 0x200]);
    let pe_oob = match PortableExecutable::parse(&oob_bytes) {
        Ok(p) => p,
        Err(err) => panic!("expected valid PE32+: {err:?}"),
    };
    assert_eq!(
        pe_oob.parse_exports(),
        Err(PortableExecutableError::OutOfBounds)
    );
}
