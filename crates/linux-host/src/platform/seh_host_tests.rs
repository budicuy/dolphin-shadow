// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `seh_host.rs`.

use core::sync::atomic::{AtomicU32, Ordering};

use super::*;

static CALL_LOG: [AtomicU32; 4] = [
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
];
static CALL_LEN: AtomicU32 = AtomicU32::new(0);

fn reset_log() {
    CALL_LEN.store(0, Ordering::SeqCst);
    for slot in &CALL_LOG {
        slot.store(0, Ordering::SeqCst);
    }
}

fn record_call(tag: u32) {
    let idx = CALL_LEN.fetch_add(1, Ordering::SeqCst);
    if let Ok(idx_usize) = usize::try_from(idx)
        && let Some(slot) = CALL_LOG.get(idx_usize)
    {
        slot.store(tag, Ordering::SeqCst);
    }
}

extern "win64" fn handler_a(_ptrs: *mut ExceptionPointers) -> i32 {
    record_call(1);
    EXCEPTION_CONTINUE_SEARCH
}

extern "win64" fn handler_b(_ptrs: *mut ExceptionPointers) -> i32 {
    record_call(2);
    EXCEPTION_CONTINUE_EXECUTION
}

extern "win64" fn handler_c(_ptrs: *mut ExceptionPointers) -> i32 {
    record_call(3);
    EXCEPTION_CONTINUE_SEARCH
}

#[test]
fn seh_host_vectored_handler_order_prepend_append_and_remove_succeeds() {
    let mut table = VectoredHandlerTable::new();
    let ha = table.add(VectoredHandlerOrder::Append, handler_a);
    let hb = table.add(VectoredHandlerOrder::Prepend, handler_b);
    let hc = table.add(VectoredHandlerOrder::Append, handler_c);
    assert_ne!(ha, 0);
    assert_ne!(hb, 0);
    assert_ne!(hc, 0);

    let snap1 = table.snapshot();
    assert_eq!(snap1.len(), 3);
    assert_eq!((snap1[0] as *const ()).addr(), (handler_b as *const ()).addr());
    assert_eq!((snap1[1] as *const ()).addr(), (handler_a as *const ()).addr());
    assert_eq!((snap1[2] as *const ()).addr(), (handler_c as *const ()).addr());

    assert!(table.remove(hb));
    assert!(!table.remove(hb));
    let snap2 = table.snapshot();
    assert_eq!(snap2.len(), 2);
    assert_eq!((snap2[0] as *const ()).addr(), (handler_a as *const ()).addr());
    assert_eq!((snap2[1] as *const ()).addr(), (handler_c as *const ()).addr());
}

#[test]
fn seh_host_dispatch_stops_at_continue_execution_and_runs_lock_free() {
    reset_log();
    let mut record = ExceptionRecord {
        exception_code: 0xE000_1234,
        exception_flags: 0,
        exception_record: 0,
        exception_address: 0,
        number_parameters: 0,
        padding0: 0,
        exception_information: [0; EXCEPTION_MAXIMUM_PARAMETERS],
    };
    let mut pointers = ExceptionPointers {
        exception_record: u64::try_from(core::ptr::from_mut(&mut record).addr()).unwrap_or(0),
        context_record: 0,
    };
    let handlers = [handler_a, handler_b, handler_c];
    let result = dispatch_vectored_handlers(&handlers, core::ptr::from_mut(&mut pointers));
    assert_eq!(result, EXCEPTION_CONTINUE_EXECUTION);
    assert_eq!(CALL_LEN.load(Ordering::SeqCst), 2);
    assert_eq!(CALL_LOG[0].load(Ordering::SeqCst), 1);
    assert_eq!(CALL_LOG[1].load(Ordering::SeqCst), 2);
    assert_eq!(CALL_LOG[2].load(Ordering::SeqCst), 0);
}
