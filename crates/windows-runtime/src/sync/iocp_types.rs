// Copyright (c) budicuy by dolphin developer 2026
//! Tipe domain antrean paket selesai I/O (`IoCompletionPort`) berbasis `#![no_std]` dan `SmallVec`.

use smallvec::SmallVec;

/// IocpId - Identifikator unik satu objek I/O Completion Port di `IocpTable`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IocpId(pub u32);

/// CompletionPacket - Satu paket penyelesaian yang diantrekan ke I/O Completion Port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompletionPacket {
    /// Jumlah byte yang dilaporkan selesai ditransfer.
    pub bytes_transferred: u32,
    /// Kunci asosiasi Completion Port milik pemanggil.
    pub completion_key: u64,
    /// Alamat pointer `OVERLAPPED` guest (atau `0` jika paket sintetis).
    pub overlapped_addr: u64,
}

/// CompletionQueue - Antrean FIFO inline-first untuk paket penyelesaian IOCP.
#[derive(Clone, Debug, Default)]
pub struct CompletionQueue {
    packets: SmallVec<[CompletionPacket; 16]>,
}

impl CompletionQueue {
    /// new - Membuat antrean IOCP kosong (kapasitas inline 16 paket).
    ///
    /// # Returns
    /// Instance `CompletionQueue` kosong.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap hingga lebih dari 16 paket.
    pub fn new() -> Self {
        Self {
            packets: SmallVec::new(),
        }
    }

    /// push - Menambahkan satu paket ke belakang antrean FIFO.
    ///
    /// # Parameters
    /// - `packet`: Paket penyelesaian yang akan diantrekan.
    ///
    /// # Context
    /// Fungsi `no_std`; spill ke heap hanya jika melebihi 16 paket.
    pub fn push(&mut self, packet: CompletionPacket) {
        self.packets.push(packet);
    }

    /// pop - Mengambil paket paling depan dari antrean FIFO.
    ///
    /// # Returns
    /// `Some(CompletionPacket)` bila antrean berisi paket, atau `None` jika kosong.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn pop(&mut self) -> Option<CompletionPacket> {
        if self.packets.is_empty() {
            None
        } else {
            Some(self.packets.remove(0))
        }
    }

    /// is_empty - Mengecek apakah antrean tidak memiliki paket tersisa.
    ///
    /// # Returns
    /// `true` jika kosong.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    /// len - Mengembalikan jumlah paket yang sedang mengantre.
    ///
    /// # Returns
    /// Jumlah paket aktif.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn len(&self) -> usize {
        self.packets.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completion_queue_fifo_preserves_order_and_tracks_empty_transitions() {
        let mut queue = CompletionQueue::new();
        assert!(queue.is_empty());
        assert_eq!(queue.len(), 0);

        let p1 = CompletionPacket {
            bytes_transferred: 64,
            completion_key: 0x1111,
            overlapped_addr: 0x2000,
        };
        let p2 = CompletionPacket {
            bytes_transferred: 128,
            completion_key: 0x2222,
            overlapped_addr: 0x3000,
        };
        queue.push(p1);
        queue.push(p2);
        assert_eq!(queue.len(), 2);
        assert!(!queue.is_empty());

        assert_eq!(queue.pop(), Some(p1));
        assert!(!queue.is_empty());
        assert_eq!(queue.len(), 1);

        assert_eq!(queue.pop(), Some(p2));
        assert!(queue.is_empty());
        assert_eq!(queue.len(), 0);

        assert_eq!(queue.pop(), None);
    }

    #[test]
    fn completion_queue_spills_past_inline_capacity_preserving_fifo() {
        let mut queue = CompletionQueue::new();
        for index in 0u32..24 {
            queue.push(CompletionPacket {
                bytes_transferred: index,
                completion_key: u64::from(index) + 100,
                overlapped_addr: u64::from(index) * 16,
            });
        }
        assert_eq!(queue.len(), 24);
        for index in 0u32..24 {
            let expected = CompletionPacket {
                bytes_transferred: index,
                completion_key: u64::from(index) + 100,
                overlapped_addr: u64::from(index) * 16,
            };
            assert_eq!(queue.pop(), Some(expected));
        }
        assert!(queue.is_empty());
    }
}
