// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `import.rs`.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::header::{IMAGE_SCN_MEM_READ, IMPORT_DIRECTORY_INDEX};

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

fn build_pe_with_imports(import_dir_rva: u32, import_dir_size: u32, rdata: &[u8]) -> Vec<u8> {
    let pe_offset: usize = 0x80;
    let coff_offset = pe_offset + 4;
    let optional_offset = coff_offset + 20;
    let optional_size: usize = 240;
    let sections_offset = optional_offset + optional_size;
    let headers_aligned: usize = 0x200;
    let rdata_raw_size = ((rdata.len() + 0x1FF) & !0x1FF).max(0x200);
    let rdata_virt_size = rdata_raw_size;
    let size_of_image = 0x1000u32 + u32::try_from((rdata_virt_size + 0xFFF) & !0xFFF).unwrap_or(0);
    let mut buf = vec![0u8; headers_aligned + rdata_raw_size];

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

    let dir_offset = optional_offset + 112 + IMPORT_DIRECTORY_INDEX * 8;
    write_u32(&mut buf, dir_offset, import_dir_rva);
    write_u32(&mut buf, dir_offset + 4, import_dir_size);

    buf[sections_offset..sections_offset + 8].copy_from_slice(b".rdata\0\0");
    write_u32(&mut buf, sections_offset + 8, u32::try_from(rdata_virt_size).unwrap_or(0));
    write_u32(&mut buf, sections_offset + 12, 0x1000);
    write_u32(&mut buf, sections_offset + 16, u32::try_from(rdata_raw_size).unwrap_or(0));
    write_u32(&mut buf, sections_offset + 20, u32::try_from(headers_aligned).unwrap_or(0));
    write_u32(&mut buf, sections_offset + 36, IMAGE_SCN_MEM_READ);

    buf[headers_aligned..headers_aligned + rdata.len()].copy_from_slice(rdata);
    buf
}

#[test]
fn parse_imports_mixed_case_dll_and_ordinal_and_name_succeeds() {
    let mut rdata = vec![0u8; 0x200];
    let base_rva = 0x1000u32;

    // Descriptor 0: KERNEL32.DLL (OFT=0x1060, IAT=0x1080, Name=0x1100)
    write_u32(&mut rdata, 0x00, base_rva + 0x60);
    write_u32(&mut rdata, 0x0C, base_rva + 0x100);
    write_u32(&mut rdata, 0x10, base_rva + 0x80);

    // Descriptor 1: Api-Ms-Win-Core-ProcessThreads-L1-1-0.dll (OFT=0 -> fallback IAT=0x10B0)
    write_u32(&mut rdata, 0x14, 0);
    write_u32(&mut rdata, 0x20, base_rva + 0x120);
    write_u32(&mut rdata, 0x24, base_rva + 0xB0);

    // OFT 0: WriteFile (0x1160), ordinal #42, terminator
    write_u64(&mut rdata, 0x60, u64::from(base_rva + 0x160));
    write_u64(&mut rdata, 0x68, 0x8000_0000_0000_002A);
    write_u64(&mut rdata, 0x70, 0);

    // IAT 1 (OFT fallback): ExitProcess (0x1180), terminator
    write_u64(&mut rdata, 0xB0, u64::from(base_rva + 0x180));
    write_u64(&mut rdata, 0xB8, 0);

    write_cstr(&mut rdata, 0x100, b"KERNEL32.DLL");
    write_cstr(&mut rdata, 0x120, b"Api-Ms-Win-Core-ProcessThreads-L1-1-0.dll");
    write_cstr(&mut rdata, 0x162, b"WriteFile");
    write_cstr(&mut rdata, 0x182, b"ExitProcess");

    let bytes = build_pe_with_imports(base_rva, 60, &rdata);
    let pe = match PortableExecutable::parse(&bytes) {
        Ok(p) => p,
        Err(err) => panic!("expected valid PE32+, got: {err:?}"),
    };
    let table = match pe.parse_imports() {
        Ok(t) => t,
        Err(err) => panic!("expected valid imports, got: {err:?}"),
    };

    assert_eq!(table.libraries.len(), 2);
    assert_eq!(table.libraries[0].canonical_str(), "kernel32.dll");
    assert_eq!(
        table.libraries[1].canonical_str(),
        "api-ms-win-core-processthreads-l1-1-0.dll"
    );
    assert_eq!(table.symbols.len(), 3);
    assert_eq!(table.symbols[0].lookup, SymbolLookup::Name("WriteFile"));
    assert_eq!(table.symbols[0].iat_slot_rva, RelativeVirtualAddress::new(0x1080));
    assert_eq!(table.symbols[1].lookup, SymbolLookup::Ordinal(42));
    assert_eq!(table.symbols[1].iat_slot_rva, RelativeVirtualAddress::new(0x1088));
    assert_eq!(table.symbols[2].library_index, 1);
    assert_eq!(table.symbols[2].lookup, SymbolLookup::Name("ExitProcess"));
    assert_eq!(table.symbols[2].iat_slot_rva, RelativeVirtualAddress::new(0x10B0));
}

#[test]
fn parse_imports_many_libraries_and_symbols_spills_smallvec() {
    let mut rdata = vec![0u8; 0x1000];
    let base_rva = 0x1000u32;
    let desc_count = 10usize;
    let thunks_start = 0x100usize;
    let strings_start = 0x600usize;
    let mut thunk_cursor = thunks_start;
    let mut str_cursor = strings_start;

    for lib_index in 0..desc_count {
        let desc_off = lib_index * 20;
        let lib_name_off = str_cursor;
        write_cstr(&mut rdata, lib_name_off, b"lib.dll");
        str_cursor += 8;

        let lib_thunk_off = thunk_cursor;
        for _sym_index in 0..7 {
            let sym_hint_off = str_cursor;
            write_cstr(&mut rdata, sym_hint_off + 2, b"Func");
            str_cursor += 8;
            write_u64(&mut rdata, thunk_cursor, u64::from(base_rva) + u64::try_from(sym_hint_off).unwrap_or(0));
            thunk_cursor += 8;
        }
        write_u64(&mut rdata, thunk_cursor, 0);
        thunk_cursor += 8;

        write_u32(&mut rdata, desc_off, base_rva + u32::try_from(lib_thunk_off).unwrap_or(0));
        write_u32(&mut rdata, desc_off + 12, base_rva + u32::try_from(lib_name_off).unwrap_or(0));
        write_u32(&mut rdata, desc_off + 16, base_rva + u32::try_from(lib_thunk_off).unwrap_or(0));
    }

    let dir_size = u32::try_from((desc_count + 1) * 20).unwrap_or(0);
    let bytes = build_pe_with_imports(base_rva, dir_size, &rdata);
    let pe = match PortableExecutable::parse(&bytes) {
        Ok(p) => p,
        Err(err) => panic!("expected valid PE32+, got: {err:?}"),
    };
    let table = match pe.parse_imports() {
        Ok(t) => t,
        Err(err) => panic!("expected spilled import table, got: {err:?}"),
    };
    assert_eq!(table.libraries.len(), 10);
    assert_eq!(table.symbols.len(), 70);
}

#[test]
fn parse_imports_missing_directory_returns_empty_table() {
    let rdata = vec![0u8; 0x200];
    let bytes = build_pe_with_imports(0, 0, &rdata);
    let pe = match PortableExecutable::parse(&bytes) {
        Ok(p) => p,
        Err(err) => panic!("expected valid PE32+, got: {err:?}"),
    };
    let table = match pe.parse_imports() {
        Ok(t) => t,
        Err(err) => panic!("expected empty import table, got: {err:?}"),
    };
    assert!(table.libraries.is_empty());
    assert!(table.symbols.is_empty());
}

#[test]
fn parse_imports_unterminated_string_or_oob_rva_returns_error() {
    let mut rdata = vec![0x41u8; 0x200];
    let base_rva = 0x1000u32;
    rdata[0..20].fill(0);
    rdata[20..40].fill(0);
    write_u32(&mut rdata, 0x00, base_rva + 0x40);
    write_u32(&mut rdata, 0x0C, base_rva + 0x100);
    write_u32(&mut rdata, 0x10, base_rva + 0x40);

    let bytes = build_pe_with_imports(base_rva, 40, &rdata);
    let pe = match PortableExecutable::parse(&bytes) {
        Ok(p) => p,
        Err(err) => panic!("expected valid PE32+, got: {err:?}"),
    };
    assert_eq!(
        pe.parse_imports(),
        Err(PortableExecutableError::InvalidImportDirectory)
    );

    let oob_bytes = build_pe_with_imports(0x9000, 40, &[0u8; 0x200]);
    let pe_oob = match PortableExecutable::parse(&oob_bytes) {
        Ok(p) => p,
        Err(err) => panic!("expected valid PE32+, got: {err:?}"),
    };
    assert_eq!(
        pe_oob.parse_imports(),
        Err(PortableExecutableError::OutOfBounds)
    );
}
