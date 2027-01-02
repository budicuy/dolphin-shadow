// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `handle_table.rs`.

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
