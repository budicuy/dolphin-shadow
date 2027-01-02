// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `tls.rs`.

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

fn build_pe_with_tls(tls_rva: u32, tls_size: u32, rdata: &[u8]) -> Vec<u8> {
    let pe_offset: usize = 0x80;
    let optional_offset = pe_offset + 24;
    let sections_offset = optional_offset + 240;
    let headers_aligned: usize = 0x200;
    let mut buf = vec![0u8; headers_aligned + 0x200];

    write_u16(&mut buf, 0, 0x5A4D);
    write_u32(&mut buf, 0x3C, u32::try_from(pe_offset).unwrap_or(0));
    buf[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");
    write_u16(&mut buf, pe_offset + 4, 0x8664);
    write_u16(&mut buf, pe_offset + 6, 1);
    write_u16(&mut buf, pe_offset + 20, 240);

    write_u16(&mut buf, optional_offset, 0x020B);
    write_u32(&mut buf, optional_offset + 16, 0x1000);
    write_u64(&mut buf, optional_offset + 24, 0x1_4000_0000);
    write_u32(&mut buf, optional_offset + 32, 0x1000);
    write_u32(&mut buf, optional_offset + 56, 0x2000);
    write_u32(&mut buf, optional_offset + 60, 0x200);
    write_u16(&mut buf, optional_offset + 68, 3);
    write_u32(&mut buf, optional_offset + 108, 16);

    let dir_off = optional_offset + 112 + TLS_DIRECTORY_INDEX * 8;
    write_u32(&mut buf, dir_off, tls_rva);
    write_u32(&mut buf, dir_off + 4, tls_size);

    buf[sections_offset..sections_offset + 8].copy_from_slice(b".rdata\0\0");
    write_u32(&mut buf, sections_offset + 8, 0x200);
    write_u32(&mut buf, sections_offset + 12, 0x1000);
    write_u32(&mut buf, sections_offset + 16, 0x200);
    write_u32(&mut buf, sections_offset + 20, 0x200);
    write_u32(&mut buf, sections_offset + 36, IMAGE_SCN_MEM_READ);

    buf[headers_aligned..headers_aligned + rdata.len()].copy_from_slice(rdata);
    buf
}

#[test]
fn parse_tls_directory_extracts_valid_fields_and_raw_size() {
    let mut rdata = vec![0u8; 64];
    write_u64(&mut rdata, 0, 0x1_4000_2000);
    write_u64(&mut rdata, 8, 0x1_4000_2010);
    write_u64(&mut rdata, 16, 0x1_4000_3000);
    write_u64(&mut rdata, 24, 0x1_4000_4000);
    write_u32(&mut rdata, 32, 32);
    write_u32(&mut rdata, 36, 0x0040_0000);

    let bytes = build_pe_with_tls(0x1000, 40, &rdata);
    let pe = match PortableExecutable::parse(&bytes) {
        Ok(p) => p,
        Err(err) => panic!("expected valid PE32+: {err:?}"),
    };
    let Some(tls) = (match pe.parse_tls_directory() {
        Ok(t) => t,
        Err(err) => panic!("expected valid TLS dir: {err:?}"),
    }) else {
        panic!("expected Some(TlsDirectory64)");
    };
    assert_eq!(tls.raw_data_size(), Ok(16));
    assert_eq!(tls.size_of_zero_fill, 32);
    assert_eq!(tls.address_of_callbacks, VirtualAddress::new(0x1_4000_4000));
}

#[test]
fn parse_tls_directory_missing_returns_none_and_inverted_range_returns_error() {
    let empty_bytes = build_pe_with_tls(0, 0, &[0u8; 64]);
    let pe_empty = match PortableExecutable::parse(&empty_bytes) {
        Ok(p) => p,
        Err(err) => panic!("expected valid PE32+: {err:?}"),
    };
    assert_eq!(pe_empty.parse_tls_directory(), Ok(None));

    let tiny_bytes = build_pe_with_tls(0x1000, 20, &[0u8; 64]);
    let pe_tiny = match PortableExecutable::parse(&tiny_bytes) {
        Ok(p) => p,
        Err(err) => panic!("expected valid PE32+: {err:?}"),
    };
    assert_eq!(
        pe_tiny.parse_tls_directory(),
        Err(PortableExecutableError::InvalidTlsDirectory)
    );

    let mut inverted = vec![0u8; 64];
    write_u64(&mut inverted, 0, 0x1_4000_2020);
    write_u64(&mut inverted, 8, 0x1_4000_2010);
    let inv_bytes = build_pe_with_tls(0x1000, 40, &inverted);
    let pe_inv = match PortableExecutable::parse(&inv_bytes) {
        Ok(p) => p,
        Err(err) => panic!("expected valid PE32+: {err:?}"),
    };
    assert_eq!(
        pe_inv.parse_tls_directory(),
        Err(PortableExecutableError::InvalidTlsDirectory)
    );
}
