// Copyright (c) budicuy by dolphin developer 2026
//! Buffer format `core::fmt::Write` stack-first berbasis `SmallVec`.

use smallvec::{Array, SmallVec};

/// StackBytes - Buffer byte inline-first yang mengimplementasikan `core::fmt::Write`.
#[derive(Clone, Debug, Default)]
pub struct StackBytes<const N: usize>
where
    [u8; N]: Array<Item = u8>,
{
    bytes: SmallVec<[u8; N]>,
}

/// StackLineBuf - Alias buffer baris diagnostik inline 256 byte.
pub type StackLineBuf = StackBytes<256>;

impl<const N: usize> StackBytes<N>
where
    [u8; N]: Array<Item = u8>,
{
    /// new - Membuat buffer kosong tanpa alokasi heap awal.
    ///
    /// # Returns
    /// Instance `StackBytes<N>` kosong.
    ///
    /// # Context
    /// Aman dipakai pada konteks `#![no_std]`.
    pub fn new() -> Self {
        Self {
            bytes: SmallVec::new(),
        }
    }

    /// as_bytes - Mengembalikan irisan byte yang sudah ditulis.
    ///
    /// # Returns
    /// Slice `&[u8]` berisi byte terformat.
    ///
    /// # Context
    /// Tanpa alokasi maupun penyalinan.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// as_slice - Alias ergonomis untuk `as_bytes`.
    ///
    /// # Returns
    /// Slice `&[u8]` berisi byte terformat.
    ///
    /// # Context
    /// Tanpa alokasi maupun penyalinan.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    /// clear - Mengosongkan isi buffer untuk dipakai ulang.
    ///
    /// # Context
    /// Mempertahankan kapasitas yang sudah teralokasi.
    pub fn clear(&mut self) {
        self.bytes.clear();
    }

    /// len - Mengembalikan jumlah byte yang saat ini tersimpan.
    ///
    /// # Returns
    /// Panjang isi buffer dalam byte.
    ///
    /// # Context
    /// Operasi konstan O(1).
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// is_empty - Mengecek apakah buffer belum berisi byte.
    ///
    /// # Returns
    /// `true` jika panjang buffer 0.
    ///
    /// # Context
    /// Operasi konstan O(1).
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// push - Menambahkan satu byte ke akhir buffer.
    ///
    /// # Parameters
    /// - `byte`: Byte yang akan ditambahkan.
    ///
    /// # Context
    /// Spill ke heap otomatis bila melampaui kapasitas inline `N`.
    pub fn push(&mut self, byte: u8) {
        self.bytes.push(byte);
    }

    /// extend_from_slice - Menambahkan irisan byte ke akhir buffer.
    ///
    /// # Parameters
    /// - `src`: Slice byte yang akan disalin.
    ///
    /// # Context
    /// Spill ke heap otomatis bila melampaui kapasitas inline `N`.
    pub fn extend_from_slice(&mut self, src: &[u8]) {
        self.bytes.extend_from_slice(src);
    }

    /// into_inner - Mengambil kepemilikan `SmallVec<[u8; N]>` di dalamnya.
    ///
    /// # Returns
    /// Buffer `SmallVec<[u8; N]>` hasil format.
    ///
    /// # Context
    /// Tidak menyalin ulang buffer.
    pub fn into_inner(self) -> SmallVec<[u8; N]> {
        self.bytes
    }
}

impl<const N: usize> core::fmt::Write for StackBytes<N>
where
    [u8; N]: Array<Item = u8>,
{
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.bytes.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use core::fmt::Write as _;

    use super::*;

    #[test]
    fn fmt_buf_stack_bytes_handles_inline_and_heap_spill() {
        let mut buf = StackBytes::<8>::new();
        assert!(buf.is_empty());
        assert!(write!(buf, "hi {}", 42).is_ok());
        assert_eq!(buf.as_bytes(), b"hi 42");
        assert_eq!(buf.as_slice(), b"hi 42");
        assert_eq!(buf.len(), 5);
        assert!(write!(buf, "0123456789").is_ok());
        assert_eq!(buf.as_bytes(), b"hi 420123456789");
        buf.clear();
        assert!(buf.is_empty());
    }
}
