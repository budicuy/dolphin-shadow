// Copyright (c) budicuy by dolphin developer 2026
//! Tabel handle Win64 berbasis `SmallVec` dengan counter generasi anti-aliasing.

use smallvec::SmallVec;

use crate::sync::device_namespace::DeviceId;
use crate::sync::iocp_types::IocpId;
use crate::core::nt_types::{
    FileDescriptorRaw, FileMappingId, FindSearchId, Handle, JobObjectId, NamedPipeId, ProcessId,
    ProcessObjectId, ThreadObjectId,
};
use crate::sync::ntsync::NtSyncObjectId;

/// ConsoleStreamKind - Jenis aliran standar konsol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleStreamKind {
    /// Aliran input standar (`stdin`).
    StandardInput,
    /// Aliran output standar (`stdout`).
    StandardOutput,
    /// Aliran error standar (`stderr`).
    StandardError,
}

/// HandleEntry - Objek kernel yang dimiliki satu entri `HandleTable`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandleEntry {
    /// Aliran konsol standar.
    ConsoleStream(ConsoleStreamKind),
    /// Event sinkronisasi berbasis `/dev/ntsync`.
    NtSyncEvent(NtSyncObjectId),
    /// Mutex sinkronisasi berbasis `/dev/ntsync`.
    NtSyncMutex(NtSyncObjectId),
    /// Semaphore sinkronisasi berbasis `/dev/ntsync`.
    NtSyncSemaphore(NtSyncObjectId),
    /// Thread guest yang dikelola oleh `ThreadManager`.
    Thread(ThreadObjectId),
    /// Berkas reguler yang dibuka lewat `CreateFileA/W`.
    File(FileDescriptorRaw),
    /// Proses anak yang diluncurkan lewat `CreateProcessW`.
    ChildProcess(ProcessObjectId),
    /// Sesi enumerasi direktori `FindFirstFile*`.
    FindSearch(FindSearchId),
    /// Objek pemetaan berkas `CreateFileMapping*`.
    FileMapping(FileMappingId),
    /// Perangkat virtual `\\.\*` pada `DeviceNamespace`.
    VirtualDevice(DeviceId),
    /// I/O Completion Port berbasis antrean FIFO + event manual-reset `/dev/ntsync`.
    IoCompletionPort(IocpId),
    /// Named pipe lintas-proses berbasis socket `AF_UNIX` (`\\.\pipe\*`).
    NamedPipe(NamedPipeId),
    /// Objek job Win32 (`CreateJobObjectW` / `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).
    JobObject(JobObjectId),
    /// Referensi proses peer lintas-PID (`OpenProcess` + `DuplicateHandle` via `SCM_RIGHTS`).
    RemoteProcess(ProcessId),
    /// Key registry Win32/NT yang tersimpan di `advapi32::registry_store` (terpadu dengan `NtClose`).
    RegistryKey(u64),
    /// Event bernama lintas-proses berbasis `MAP_SHARED` + futex non-private.
    SharedEvent(u64),
    /// Mutex bernama lintas-proses berbasis `MAP_SHARED` + futex non-private.
    SharedMutex(u64),
    /// Semaphore bernama lintas-proses berbasis `MAP_SHARED` + futex non-private.
    SharedSemaphore(u64),
}

#[derive(Clone, Copy, Debug)]
struct Slot {
    generation: u16,
    inheritable: bool,
    entry: Option<HandleEntry>,
}

/// HandleTable - Pemetaan aman handle Win64 ke objek kernel dengan pencegahan aliasing.
#[derive(Clone, Debug, Default)]
pub struct HandleTable {
    slots: SmallVec<[Slot; 32]>,
}

const MAX_SLOT_COUNT: usize = 0x3FFF;
const INDEX_BITS_MASK: u64 = 0xFFFF;

/// encode_handle - Mengodekan indeks slot dan generasi ke `Handle` Win64 kelipatan 4.
///
/// Tata letak bit: bit `2..16` menyimpan `(index + 1)`, bit `16..32` menyimpan
/// generasi slot. Nilai `0` tidak pernah dihasilkan dan dua bit terendah selalu `0`.
///
/// # Parameters
/// - `index`: Indeks slot dalam `HandleTable::slots`.
/// - `generation`: Counter generasi slot saat ini.
///
/// # Returns
/// `Some(Handle)` bila indeks muat pada 14-bit (`< 0x3FFF`), atau `None` jika meluap.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap dan tanpa cast `as` pemotong bit.
fn encode_handle(index: usize, generation: u16) -> Option<Handle> {
    if index >= MAX_SLOT_COUNT {
        return None;
    }
    let shifted_index = u64::try_from(index)
        .ok()?
        .checked_add(1)?
        .checked_mul(4)?;
    let shifted_generation = u64::from(generation) << 16;
    Some(Handle(shifted_generation | shifted_index))
}

/// decode_handle - Memecah `Handle` Win64 menjadi pasangan `(index, generation)`.
///
/// # Parameters
/// - `handle`: Nilai `Handle` Win64 yang akan diperiksa.
///
/// # Returns
/// `Some((index, generation))` bila alignment kelipatan 4 valid dan bit atas nol.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap.
fn decode_handle(handle: Handle) -> Option<(usize, u16)> {
    if handle.0 == 0 || (handle.0 & 0b11) != 0 || (handle.0 >> 32) != 0 {
        return None;
    }
    let index_plus_one = (handle.0 & INDEX_BITS_MASK) >> 2;
    let index_u64 = index_plus_one.checked_sub(1)?;
    let index = usize::try_from(index_u64).ok()?;
    let generation = u16::try_from((handle.0 >> 16) & INDEX_BITS_MASK).ok()?;
    Some((index, generation))
}

impl HandleTable {
    /// new - Membuat `HandleTable` kosong (inline hingga 32 slot).
    ///
    /// # Returns
    /// Instance `HandleTable` siap digunakan.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap hingga lebih dari 32 entri.
    pub fn new() -> Self {
        Self {
            slots: SmallVec::new(),
        }
    }

    /// has_available_slot - Mengecek apakah tabel masih dapat menampung satu handle baru.
    ///
    /// # Returns
    /// `true` jika ada slot kosong atau panjang tabel di bawah batas maksimum 14-bit (`0x3FFF`).
    ///
    /// # Context
    /// Dipakai sebelum `clone` di `CreateThread` agar thread tidak terlanjur dibuat saat tabel penuh.
    pub fn has_available_slot(&self) -> bool {
        self.slots.iter().any(|slot| slot.entry.is_none()) || self.slots.len() < MAX_SLOT_COUNT
    }

    /// insert - Menyimpan objek kernel baru dan mengembalikan handle Win64 unik.
    ///
    /// # Parameters
    /// - `entry`: Objek kernel yang akan didaftarkan.
    ///
    /// # Returns
    /// `Some(Handle)` bila kapasitas slot belum meluap, atau `None` jika indeks melampaui batas.
    ///
    /// # Context
    /// Fungsi `no_std`; memakai ulang slot kosong sambil menaikkan generasi untuk anti-aliasing.
    pub fn insert(&mut self, entry: HandleEntry) -> Option<Handle> {
        self.insert_with_inherit(entry, false)
    }

    /// insert_with_inherit - Menyimpan objek kernel baru dengan bendera pewarisan eksplisit.
    ///
    /// # Parameters
    /// - `entry`: Objek kernel yang akan didaftarkan.
    /// - `inheritable`: `true` bila boleh diwariskan ke child saat `bInheritHandles == TRUE`.
    ///
    /// # Returns
    /// `Some(Handle)` bila slot tersedia, atau `None` jika indeks melampaui batas.
    pub fn insert_with_inherit(&mut self, entry: HandleEntry, inheritable: bool) -> Option<Handle> {
        for (index, slot) in self.slots.iter_mut().enumerate() {
            if slot.entry.is_none() {
                slot.entry = Some(entry);
                slot.inheritable = inheritable;
                return encode_handle(index, slot.generation);
            }
        }

        let index = self.slots.len();
        let handle = encode_handle(index, 0)?;
        self.slots.push(Slot {
            generation: 0,
            inheritable,
            entry: Some(entry),
        });
        Some(handle)
    }

    /// insert_at - Memasang `entry` pada nomor `Handle` Win64 tertentu (pewarisan lintas `exec`).
    ///
    /// # Parameters
    /// - `handle`: Nilai `Handle` Win64 persis yang diwariskan dari proses induk.
    /// - `entry`: Objek kernel lokal hasil adopsi fd warisan.
    /// - `inheritable`: Bendera pewarisan handle pada proses anak.
    ///
    /// # Returns
    /// `true` jika slot kosong dan berhasil dipasang dengan generasi cocok; `false` bila invalid/terpakai.
    pub fn insert_at(&mut self, handle: Handle, entry: HandleEntry, inheritable: bool) -> bool {
        let Some((index, generation)) = decode_handle(handle) else {
            return false;
        };
        if index >= MAX_SLOT_COUNT {
            return false;
        }
        while self.slots.len() <= index {
            self.slots.push(Slot {
                generation: 0,
                inheritable: false,
                entry: None,
            });
        }
        let Some(slot) = self.slots.get_mut(index) else {
            return false;
        };
        if slot.entry.is_some() {
            return false;
        }
        slot.generation = generation;
        slot.inheritable = inheritable;
        slot.entry = Some(entry);
        true
    }

    /// is_inheritable - Membaca bendera pewarisan handle aktif.
    pub fn is_inheritable(&self, handle: Handle) -> Option<bool> {
        let (index, generation) = decode_handle(handle)?;
        let slot = self.slots.get(index)?;
        if slot.generation != generation || slot.entry.is_none() {
            return None;
        }
        Some(slot.inheritable)
    }

    /// set_inheritable - Memperbarui bendera pewarisan handle aktif (`HANDLE_FLAG_INHERIT`).
    pub fn set_inheritable(&mut self, handle: Handle, inheritable: bool) -> bool {
        let Some((index, generation)) = decode_handle(handle) else {
            return false;
        };
        let Some(slot) = self.slots.get_mut(index) else {
            return false;
        };
        if slot.generation != generation || slot.entry.is_none() {
            return false;
        }
        slot.inheritable = inheritable;
        true
    }

    /// collect_inheritable - Mengumpulkan seluruh handle aktif bertanda `inheritable == true`.
    pub fn collect_inheritable(&self) -> SmallVec<[(Handle, HandleEntry); 32]> {
        let mut out = SmallVec::new();
        for (index, slot) in self.slots.iter().enumerate() {
            if slot.inheritable
                && let Some(entry) = slot.entry
                && let Some(h) = encode_handle(index, slot.generation)
            {
                out.push((h, entry));
            }
        }
        out
    }

    /// get - Mengambil objek kernel aktif berdasarkan `handle`.
    ///
    /// # Parameters
    /// - `handle`: Handle Win64 hasil `insert`.
    ///
    /// # Returns
    /// `Some(HandleEntry)` bila slot aktif dan generasi cocok, atau `None` jika invalid/stale.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn get(&self, handle: Handle) -> Option<HandleEntry> {
        let (index, generation) = decode_handle(handle)?;
        let slot = self.slots.get(index)?;
        if slot.generation != generation {
            return None;
        }
        slot.entry
    }

    /// remove - Menghapus objek kernel dari tabel dan menaikkan generasi slot.
    ///
    /// # Parameters
    /// - `handle`: Handle Win64 yang akan ditutup.
    ///
    /// # Returns
    /// `Some(HandleEntry)` jika berhasil dihapus, atau `None` untuk pseudo-handle/invalid/double-close.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn remove(&mut self, handle: Handle) -> Option<HandleEntry> {
        if Self::is_pseudo_console_handle(handle).is_some() {
            return None;
        }
        let (index, generation) = decode_handle(handle)?;
        let slot = self.slots.get_mut(index)?;
        if slot.generation != generation {
            return None;
        }
        let removed = slot.entry.take()?;
        slot.inheritable = false;
        slot.generation = slot.generation.wrapping_add(1);
        Some(removed)
    }

    /// is_pseudo_console_handle - Mengecek apakah `handle` merupakan pseudo-handle konsol.
    ///
    /// # Parameters
    /// - `handle`: Nilai `Handle` Win64 yang diperiksa.
    ///
    /// # Returns
    /// `Some(ConsoleStreamKind)` untuk stdin/stdout/stderr, atau `None` selain itu.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn is_pseudo_console_handle(handle: Handle) -> Option<ConsoleStreamKind> {
        match handle.0 {
            value if value == Handle::STD_INPUT_HANDLE.0 => Some(ConsoleStreamKind::StandardInput),
            value if value == Handle::STD_OUTPUT_HANDLE.0 => {
                Some(ConsoleStreamKind::StandardOutput)
            }
            value if value == Handle::STD_ERROR_HANDLE.0 => Some(ConsoleStreamKind::StandardError),
            _ => None,
        }
    }

    /// take_all_entries - Mengeluarkan seluruh `HandleEntry` aktif dan menaikkan generasi slot.
    ///
    /// # Returns
    /// `SmallVec<[HandleEntry; 32]>` berisi seluruh objek kernel yang sebelumnya masih terbuka.
    ///
    /// # Context
    /// Dipanggil saat `RuntimeState` di-drop agar tidak ada fd `/dev/ntsync` yang bocor.
    pub fn take_all_entries(&mut self) -> SmallVec<[HandleEntry; 32]> {
        let mut drained = SmallVec::new();
        for slot in &mut self.slots {
            if let Some(entry) = slot.entry.take() {
                slot.inheritable = false;
                slot.generation = slot.generation.wrapping_add(1);
                drained.push(entry);
            }
        }
        drained
    }
}

#[cfg(test)]
#[path = "handle_table_tests.rs"]
mod tests;
