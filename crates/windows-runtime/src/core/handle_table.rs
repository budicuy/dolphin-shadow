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
mod tests {
    use alloc::vec::Vec;

    extern crate alloc;

    use super::*;

    #[test]
    fn handle_table_insert_lookup_remove_lifecycle_succeeds() {
        let mut table = HandleTable::new();
        let entry_a = HandleEntry::NtSyncEvent(NtSyncObjectId(1));
        let entry_b = HandleEntry::ConsoleStream(ConsoleStreamKind::StandardOutput);

        let handle_a = match table.insert(entry_a) {
            Some(h) => h,
            None => panic!("expected first handle allocation"),
        };
        let handle_b = match table.insert(entry_b) {
            Some(h) => h,
            None => panic!("expected second handle allocation"),
        };

        assert_eq!(handle_a.0 % 4, 0);
        assert_eq!(handle_b.0 % 4, 0);
        assert_ne!(handle_a, handle_b);
        assert_eq!(table.get(handle_a), Some(entry_a));
        assert_eq!(table.get(handle_b), Some(entry_b));
        assert_eq!(table.remove(handle_a), Some(entry_a));
        assert_eq!(table.get(handle_a), None);
    }

    #[test]
    fn handle_table_double_remove_and_stale_handle_return_none() {
        let mut table = HandleTable::new();
        let handle_first = match table.insert(HandleEntry::NtSyncEvent(NtSyncObjectId(10))) {
            Some(h) => h,
            None => panic!("expected handle allocation"),
        };
        assert_eq!(
            table.remove(handle_first),
            Some(HandleEntry::NtSyncEvent(NtSyncObjectId(10)))
        );
        assert_eq!(table.remove(handle_first), None);

        let handle_reused = match table.insert(HandleEntry::NtSyncEvent(NtSyncObjectId(20))) {
            Some(h) => h,
            None => panic!("expected reused handle allocation"),
        };
        assert_ne!(handle_first, handle_reused);
        assert_eq!(table.get(handle_first), None);
        assert_eq!(table.remove(handle_first), None);
        assert_eq!(
            table.get(handle_reused),
            Some(HandleEntry::NtSyncEvent(NtSyncObjectId(20)))
        );
    }

    #[test]
    fn handle_table_pseudo_console_handles_recognized_and_not_in_table() {
        let mut table = HandleTable::new();
        assert_eq!(
            HandleTable::is_pseudo_console_handle(Handle::STD_INPUT_HANDLE),
            Some(ConsoleStreamKind::StandardInput)
        );
        assert_eq!(
            HandleTable::is_pseudo_console_handle(Handle::STD_OUTPUT_HANDLE),
            Some(ConsoleStreamKind::StandardOutput)
        );
        assert_eq!(
            HandleTable::is_pseudo_console_handle(Handle::STD_ERROR_HANDLE),
            Some(ConsoleStreamKind::StandardError)
        );
        assert_eq!(HandleTable::is_pseudo_console_handle(Handle(0x0004)), None);
        assert_eq!(table.remove(Handle::STD_OUTPUT_HANDLE), None);
    }

    #[test]
    fn handle_table_exceeding_inline_capacity_spills_smallvec() {
        let mut table = HandleTable::new();
        let mut handles = Vec::new();
        for index in 0u32..40 {
            let entry = HandleEntry::NtSyncEvent(NtSyncObjectId(index));
            let handle = match table.insert(entry) {
                Some(h) => h,
                None => panic!("expected handle {index} to allocate"),
            };
            handles.push((handle, entry));
        }

        for (handle, expected) in &handles {
            assert_eq!(table.get(*handle), Some(*expected));
        }
        for (handle, expected) in handles {
            assert_eq!(table.remove(handle), Some(expected));
        }
    }

    #[test]
    fn handle_table_stores_mutex_semaphore_and_thread_entries() {
        let mut table = HandleTable::new();
        let mutex_entry = HandleEntry::NtSyncMutex(NtSyncObjectId(3));
        let sem_entry = HandleEntry::NtSyncSemaphore(NtSyncObjectId(4));
        let thread_entry = HandleEntry::Thread(ThreadObjectId(5));

        let Some(h_mutex) = table.insert(mutex_entry) else {
            panic!("expected mutex handle");
        };
        let Some(h_sem) = table.insert(sem_entry) else {
            panic!("expected semaphore handle");
        };
        let Some(h_thread) = table.insert(thread_entry) else {
            panic!("expected thread handle");
        };

        assert_eq!(table.get(h_mutex), Some(mutex_entry));
        assert_eq!(table.get(h_sem), Some(sem_entry));
        assert_eq!(table.get(h_thread), Some(thread_entry));
        assert_eq!(table.remove(h_mutex), Some(mutex_entry));
        assert_eq!(table.remove(h_sem), Some(sem_entry));
        assert_eq!(table.remove(h_thread), Some(thread_entry));
    }

    #[test]
    fn handle_table_child_process_find_search_and_mapping_lifecycle_succeeds() {
        let mut table = HandleTable::new();
        let proc_entry = HandleEntry::ChildProcess(ProcessObjectId(1));
        let find_entry = HandleEntry::FindSearch(FindSearchId(2));
        let map_entry = HandleEntry::FileMapping(FileMappingId(3));

        let Some(h_proc) = table.insert(proc_entry) else {
            panic!("expected process handle");
        };
        let Some(h_find) = table.insert(find_entry) else {
            panic!("expected find search handle");
        };
        let Some(h_map) = table.insert(map_entry) else {
            panic!("expected mapping handle");
        };

        assert_eq!(table.get(h_proc), Some(proc_entry));
        assert_eq!(table.get(h_find), Some(find_entry));
        assert_eq!(table.get(h_map), Some(map_entry));
        assert_eq!(table.remove(h_proc), Some(proc_entry));
        assert_eq!(table.remove(h_proc), None);
        assert_eq!(table.get(h_proc), None);
        assert_eq!(table.remove(h_find), Some(find_entry));
        assert_eq!(table.remove(h_map), Some(map_entry));
    }

    #[test]
    fn handle_table_iocp_entry_insert_get_remove_succeeds() {
        let mut table = HandleTable::new();
        let entry = HandleEntry::IoCompletionPort(IocpId(7));
        let Some(handle) = table.insert(entry) else {
            panic!("expected iocp handle allocation");
        };
        assert_eq!(table.get(handle), Some(entry));
        assert_eq!(table.remove(handle), Some(entry));
        assert_eq!(table.get(handle), None);
        assert_eq!(table.remove(handle), None);
    }

    #[test]
    fn handle_table_stores_and_removes_named_pipe_entry() {
        let mut table = HandleTable::new();
        let entry = HandleEntry::NamedPipe(crate::core::nt_types::NamedPipeId(7));
        let Some(handle) = table.insert(entry) else {
            panic!("expected named pipe handle allocation");
        };
        assert_eq!(table.get(handle), Some(entry));
        assert_eq!(table.remove(handle), Some(entry));
        assert_eq!(table.get(handle), None);
        assert_eq!(table.remove(handle), None);
    }

    #[test]
    fn handle_table_inheritance_flags_and_insert_at_preserve_handle_values() {
        let mut table = HandleTable::new();
        let ev = HandleEntry::NtSyncEvent(NtSyncObjectId(1));
        let Some(h_ev) = table.insert_with_inherit(ev, true) else {
            panic!("expected inheritable event handle");
        };
        assert_eq!(table.is_inheritable(h_ev), Some(true));
        assert!(table.set_inheritable(h_ev, false));
        assert_eq!(table.is_inheritable(h_ev), Some(false));

        let job = HandleEntry::JobObject(crate::core::nt_types::JobObjectId(2));
        let Some(h_job) = table.insert_with_inherit(job, false) else {
            panic!("expected job handle");
        };
        assert_eq!(table.get(h_job), Some(job));
        assert_eq!(table.remove(h_job), Some(job));

        let remote = HandleEntry::RemoteProcess(crate::core::nt_types::ProcessId(1234));
        let Some(h_remote) = table.insert_with_inherit(remote, false) else {
            panic!("expected remote process handle");
        };
        assert_eq!(table.get(h_remote), Some(remote));
        assert_eq!(table.remove(h_remote), Some(remote));

        let mut child_table = HandleTable::new();
        let target_h = Handle((3u64 << 16) | ((10u64 + 1) * 4));
        let child_ev = HandleEntry::NtSyncEvent(NtSyncObjectId(9));
        assert!(child_table.insert_at(target_h, child_ev, true));
        assert_eq!(child_table.get(target_h), Some(child_ev));
        assert_eq!(child_table.is_inheritable(target_h), Some(true));
        // Menimpa slot aktif wajib ditolak tanpa merusak entri lama.
        assert!(!child_table.insert_at(target_h, HandleEntry::NtSyncEvent(NtSyncObjectId(10)), false));
        assert_eq!(child_table.get(target_h), Some(child_ev));
        assert!(!child_table.insert_at(Handle(5), child_ev, false));
        assert!(!child_table.insert_at(Handle(0), child_ev, false));

        let non_inh = HandleEntry::NtSyncEvent(NtSyncObjectId(11));
        let _ = child_table.insert_with_inherit(non_inh, false);
        let collected = child_table.collect_inheritable();
        assert_eq!(collected.len(), 1);
        assert_eq!(collected[0], (target_h, child_ev));
    }
}
