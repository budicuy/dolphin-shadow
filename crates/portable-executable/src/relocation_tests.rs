// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `relocation.rs`.

extern crate alloc;

use alloc::vec;

use super::*;
use crate::types::RelativeVirtualAddress;

fn write_u16(buf: &mut [u8], offset: usize, value: u16) {
    buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn write_u32(buf: &mut [u8], offset: usize, value: u32) {
    buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn write_u64(buf: &mut [u8], offset: usize, value: u64) {
    buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn read_u64(buf: &[u8], offset: usize) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&buf[offset..offset + 8]);
    u64::from_le_bytes(bytes)
}

#[test]
fn apply_relocations_dir64_and_absolute_updates_slots_with_signed_delta() {
    let mut image = vec![0u8; 0x3000];
    write_u64(&mut image, 0x1010, 0x1_4000_2000);
    write_u64(&mut image, 0x1028, 0x1_4000_3000);

    write_u32(&mut image, 0x2000, 0x1000);
    write_u32(&mut image, 0x2004, 16);
    write_u16(&mut image, 0x2008, (10u16 << 12) | 0x010);
    write_u16(&mut image, 0x200A, 0);
    write_u16(&mut image, 0x200C, (10u16 << 12) | 0x028);
    write_u16(&mut image, 0x200E, 0);

    let dir = DataDirectory {
        virtual_address: RelativeVirtualAddress::new(0x2000),
        size: 16,
    };

    let applied = match apply_relocations(&mut image, dir, 0x1000_0000) {
        Ok(count) => count,
        Err(err) => panic!("expected positive relocation success, got: {err:?}"),
    };
    assert_eq!(applied, 2);
    assert_eq!(read_u64(&image, 0x1010), 0x1_5000_2000);
    assert_eq!(read_u64(&image, 0x1028), 0x1_5000_3000);

    let applied_neg = match apply_relocations(&mut image, dir, -0x2000_0000) {
        Ok(count) => count,
        Err(err) => panic!("expected negative relocation success, got: {err:?}"),
    };
    assert_eq!(applied_neg, 2);
    assert_eq!(read_u64(&image, 0x1010), 0x1_3000_2000);
    assert_eq!(read_u64(&image, 0x1028), 0x1_3000_3000);
}

#[test]
fn apply_relocations_empty_directory_returns_zero() {
    let mut image = vec![0u8; 0x1000];
    let dir = DataDirectory {
        virtual_address: RelativeVirtualAddress::new(0),
        size: 0,
    };
    assert_eq!(apply_relocations(&mut image, dir, 0x4000), Ok(0));
}

#[test]
fn apply_relocations_truncated_block_and_out_of_bounds_slot_returns_error() {
    let mut image = vec![0u8; 0x2100];

    write_u32(&mut image, 0x2000, 0x1000);
    write_u32(&mut image, 0x2004, 4);
    let tiny_block = DataDirectory {
        virtual_address: RelativeVirtualAddress::new(0x2000),
        size: 8,
    };
    assert_eq!(
        apply_relocations(&mut image, tiny_block, 0x100),
        Err(PortableExecutableError::InvalidRelocationBlock)
    );

    write_u32(&mut image, 0x2004, 16);
    assert_eq!(
        apply_relocations(&mut image, tiny_block, 0x100),
        Err(PortableExecutableError::InvalidRelocationBlock)
    );

    write_u32(&mut image, 0x2004, 10);
    write_u16(&mut image, 0x2008, (3u16 << 12) | 0x010);
    let unsupported = DataDirectory {
        virtual_address: RelativeVirtualAddress::new(0x2000),
        size: 10,
    };
    assert_eq!(
        apply_relocations(&mut image, unsupported, 0x100),
        Err(PortableExecutableError::UnsupportedRelocationType(3))
    );

    write_u32(&mut image, 0x2000, 0x20FC);
    write_u16(&mut image, 0x2008, 10u16 << 12);
    assert_eq!(
        apply_relocations(&mut image, unsupported, 0x100),
        Err(PortableExecutableError::OutOfBounds)
    );

    let overflow = DataDirectory {
        virtual_address: RelativeVirtualAddress::new(u32::MAX - 2),
        size: 16,
    };
    assert_eq!(
        apply_relocations(&mut image, overflow, 0x100),
        Err(PortableExecutableError::IntegerOverflow)
    );
}
