// Copyright (c) budicuy by dolphin developer 2026
//! Halaman trap thunk simbol hilang berizin `RX` (W^X ketat) dengan lompat 64-bit RIP-relatif.

use core::num::NonZeroUsize;
use core::ptr::NonNull;
use portable_executable::VirtualAddress;
use smallvec::SmallVec;

use crate::HostError;
use crate::platform::syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, PROT_EXEC, PROT_READ, PROT_WRITE, sys_mmap, sys_mprotect,
    sys_munmap,
};

const PAGE_SIZE: usize = 4096;
const STUB_STRIDE: usize = 16;

/// MissingSymbolDescriptor - Metadata simbol yang gagal diresolusi saat pemuatan PE32+.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissingSymbolDescriptor {
    /// Nama pustaka DLL (kanonis lowercase atau nama asli).
    pub library: SmallVec<[u8; 32]>,
    /// Nama simbol atau `None` bila impor menggunakan ordinal.
    pub name: Option<SmallVec<[u8; 64]>>,
    /// Nomor ordinal bila impor menggunakan ordinal.
    pub ordinal: Option<u16>,
}

/// TrapTable - Pemetaan halaman `RX` berisi stub 16 byte per simbol hilang.
///
/// Tata letak memori:
/// - Offset `0..8`: alamat absolut 64-bit handler `common_trap_stub`.
/// - Offset `8..16`: padding nol.
/// - Offset `(index + 1) * 16`:
///   - `B8 <index u32 LE>` (`mov eax, imm32`)
///   - `FF 25 <rel32 LE>` (`jmp qword ptr [rip + rel32]` menunjuk tepat ke offset `0`)
///   - `0F 0B 90 90 90` (`ud2; nop; nop; nop`)
pub struct TrapTable {
    mapping: Option<(NonNull<u8>, NonZeroUsize)>,
    descriptors: SmallVec<[MissingSymbolDescriptor; 16]>,
    base_index: u32,
}

fn align_up_page(size: usize) -> Option<NonZeroUsize> {
    let mask = PAGE_SIZE.checked_sub(1)?;
    let rounded = size.checked_add(mask)? & !mask;
    NonZeroUsize::new(rounded)
}

impl TrapTable {
    /// build - Memetakan halaman trap, menulis stub 16 byte, lalu mengubah proteksi menjadi `RX`.
    ///
    /// # Parameters
    /// - `descriptors`: Daftar deskriptor simbol hilang.
    /// - `common_handler`: Alamat absolut fungsi trampoline bersama (`common_trap_stub`).
    ///
    /// # Returns
    /// `TrapTable` siap dipakai untuk menambal slot IAT simbol hilang.
    ///
    /// # Errors
    /// Mengembalikan `HostError::TrapTableOverflow` bila offset melebihi batas `i32` rel32,
    /// atau `HostError::SyscallFailed` bila `mmap`/`mprotect` gagal.
    ///
    /// # Context
    /// Mematuhi prinsip W^X: halaman dipetakan `RW`, diisi, lalu dikunci menjadi `RX`.
    pub fn build(
        descriptors: SmallVec<[MissingSymbolDescriptor; 16]>,
        common_handler: VirtualAddress,
    ) -> Result<Self, HostError> {
        Self::build_with_base(descriptors, common_handler, 0)
    }

    /// build_with_base - Memetakan halaman trap dengan basis indeks global tertentu.
    ///
    /// # Parameters
    /// - `descriptors`: Daftar deskriptor simbol hilang milik satu modul.
    /// - `common_handler`: Alamat trampoline bersama (`common_trap_stub`).
    /// - `base_index`: Offset indeks global agar lookup lintas banyak modul tidak bertabrakan.
    ///
    /// # Returns
    /// `TrapTable` siap dipakai menambal slot IAT.
    ///
    /// # Errors
    /// Mengembalikan `HostError::TrapTableOverflow` atau `HostError::SyscallFailed`.
    ///
    /// # Context
    /// Halaman dipetakan `RW`, diisi stub 16-byte, lalu dikunci menjadi `RX`.
    pub fn build_with_base(
        descriptors: SmallVec<[MissingSymbolDescriptor; 16]>,
        common_handler: VirtualAddress,
        base_index: u32,
    ) -> Result<Self, HostError> {
        if descriptors.is_empty() {
            return Ok(Self {
                mapping: None,
                descriptors,
                base_index,
            });
        }

        let slot_count = descriptors
            .len()
            .checked_add(1)
            .ok_or(HostError::TrapTableOverflow)?;
        let required_bytes = slot_count
            .checked_mul(STUB_STRIDE)
            .ok_or(HostError::TrapTableOverflow)?;
        let mapped_len = align_up_page(required_bytes).ok_or(HostError::TrapTableOverflow)?;

        let base = sys_mmap(
            None,
            mapped_len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        )
        .map_err(HostError::SyscallFailed)?;

        // SAFETY: `base` baru dipetakan dengan `PROT_READ | PROT_WRITE` minimal 4096 byte.
        unsafe {
            core::ptr::copy_nonoverlapping(
                common_handler.to_le_bytes().as_ptr(),
                base.as_ptr(),
                8,
            );
        }

        for index in 0..descriptors.len() {
            let slot_offset = index
                .checked_add(1)
                .and_then(|v| v.checked_mul(STUB_STRIDE))
                .ok_or(HostError::TrapTableOverflow)?;
            let next_rip_offset = slot_offset
                .checked_add(11)
                .ok_or(HostError::TrapTableOverflow)?;
            let rel_positive =
                i32::try_from(next_rip_offset).map_err(|_| HostError::TrapTableOverflow)?;
            let rel32 = rel_positive
                .checked_neg()
                .ok_or(HostError::TrapTableOverflow)?;
            let local_u32 = u32::try_from(index).map_err(|_| HostError::TrapTableOverflow)?;
            let global_u32 = base_index
                .checked_add(local_u32)
                .ok_or(HostError::TrapTableOverflow)?;

            let mut stub = [0x90u8; STUB_STRIDE];
            stub[0] = 0xB8;
            stub[1..5].copy_from_slice(&global_u32.to_le_bytes());
            stub[5] = 0xFF;
            stub[6] = 0x25;
            stub[7..11].copy_from_slice(&rel32.to_le_bytes());
            stub[11] = 0x0F;
            stub[12] = 0x0B;

            // SAFETY: `slot_offset + 16 <= required_bytes <= mapped_len`, sehingga penulisan dalam batas.
            unsafe {
                let dst = base.byte_add(slot_offset).as_ptr();
                core::ptr::copy_nonoverlapping(stub.as_ptr(), dst, STUB_STRIDE);
            }
        }

        if let Err(err) = sys_mprotect(base, mapped_len, PROT_READ | PROT_EXEC) {
            let _ = sys_munmap(base, mapped_len);
            return Err(HostError::SyscallFailed(err));
        }

        Ok(Self {
            mapping: Some((base, mapped_len)),
            descriptors,
            base_index,
        })
    }

    /// entry_address - Mengembalikan `VirtualAddress` stub trap untuk indeks simbol `index`.
    ///
    /// # Parameters
    /// - `index`: Indeks simbol hilang (`0..len`).
    ///
    /// # Returns
    /// `Some(VirtualAddress)` jika indeks valid dan halaman terpetakan.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn entry_address(&self, index: usize) -> Option<VirtualAddress> {
        if index >= self.descriptors.len() {
            return None;
        }
        let (base, _) = self.mapping?;
        let slot_offset = index.checked_add(1)?.checked_mul(STUB_STRIDE)?;
        let addr = base.as_ptr().addr().checked_add(slot_offset)?;
        u64::try_from(addr).ok().map(VirtualAddress::new)
    }

    /// descriptor - Mengambil metadata simbol hilang berdasarkan indeks trap.
    ///
    /// # Parameters
    /// - `index`: Indeks yang diteruskan stub melalui register `eax`.
    ///
    /// # Returns
    /// `Some(&MissingSymbolDescriptor)` jika indeks valid.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn descriptor(&self, global_index: usize) -> Option<&MissingSymbolDescriptor> {
        let base = usize::try_from(self.base_index).ok()?;
        let local = global_index.checked_sub(base)?;
        self.descriptors.get(local)
    }

    /// len - Mengembalikan jumlah simbol hilang yang memiliki stub trap.
    ///
    /// # Returns
    /// Jumlah deskriptor simbol hilang.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn len(&self) -> usize {
        self.descriptors.len()
    }

    /// is_empty - Memeriksa apakah tidak ada simbol hilang.
    ///
    /// # Returns
    /// `true` jika `len() == 0`.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn is_empty(&self) -> bool {
        self.descriptors.is_empty()
    }
}

impl Drop for TrapTable {
    fn drop(&mut self) {
        if let Some((base, len)) = self.mapping.take() {
            let _ = sys_munmap(base, len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_descriptor(name: &[u8]) -> MissingSymbolDescriptor {
        let mut library = SmallVec::<[u8; 32]>::new();
        library.extend_from_slice(b"kernel32.dll");
        let mut sym = SmallVec::<[u8; 64]>::new();
        sym.extend_from_slice(name);
        MissingSymbolDescriptor {
            library,
            name: Some(sym),
            ordinal: None,
        }
    }

    #[test]
    fn trap_table_generates_sixteen_byte_stubs_with_valid_rip_relative_target() {
        let mut list = SmallVec::new();
        list.push(sample_descriptor(b"SymA"));
        list.push(sample_descriptor(b"SymB"));
        list.push(sample_descriptor(b"SymC"));

        let handler = VirtualAddress::new(0x0000_5555_0000_1234);
        let table = match TrapTable::build(list, handler) {
            Ok(t) => t,
            Err(err) => panic!("expected TrapTable build success: {err:?}"),
        };
        assert_eq!(table.len(), 3);
        assert!(!table.is_empty());

        let Some((base, _)) = table.mapping else {
            panic!("expected mapped trap page");
        };
        let mut saved_handler = [0u8; 8];
        // SAFETY: Halaman `RX` tetap readable sepanjang `mapped_len`.
        unsafe {
            core::ptr::copy_nonoverlapping(base.as_ptr(), saved_handler.as_mut_ptr(), 8);
        }
        assert_eq!(u64::from_le_bytes(saved_handler), handler.as_u64());

        for idx in 0..3usize {
            let slot_offset = (idx + 1) * STUB_STRIDE;
            let mut stub = [0u8; STUB_STRIDE];
            // SAFETY: Halaman `RX` tetap readable dan stub berada di dalam halaman pertama.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    base.byte_add(slot_offset).as_ptr(),
                    stub.as_mut_ptr(),
                    STUB_STRIDE,
                );
            }
            assert_eq!(stub[0], 0xB8);
            assert_eq!(
                u32::from_le_bytes([stub[1], stub[2], stub[3], stub[4]]),
                u32::try_from(idx).unwrap_or(u32::MAX)
            );
            assert_eq!(&stub[5..7], &[0xFF, 0x25]);
            let rel32 = i32::from_le_bytes([stub[7], stub[8], stub[9], stub[10]]);
            let next_rip = i32::try_from(slot_offset + 11).unwrap_or(0);
            assert_eq!(next_rip + rel32, 0);
        }
    }

    #[test]
    fn trap_table_handles_more_than_two_hundred_sixty_symbols_across_multiple_pages() {
        let mut list = SmallVec::new();
        for _ in 0..260 {
            list.push(sample_descriptor(b"Missing"));
        }
        let table = match TrapTable::build(list, VirtualAddress::new(0x0000_5555_0000_5678)) {
            Ok(t) => t,
            Err(err) => panic!("expected multi-page TrapTable build success: {err:?}"),
        };
        assert_eq!(table.len(), 260);
        assert!(table.entry_address(259).is_some());
        assert!(table.entry_address(260).is_none());
    }
}
