// Copyright (c) budicuy by dolphin developer 2026
//! Unit test `ThreadContext`, offset ABI TEB/PEB, TLS/FLS, dan `RDGSBASE`.

use core::alloc::{GlobalAlloc, Layout};
use windows_runtime::MAX_STATIC_TLS_SLOTS;

use super::*;
use crate::platform::allocator::MmapAllocator;

#[test]
fn teb_field_offsets_match_windows_x64_abi() {
    let ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
        Ok(context) => context,
        Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
    };
    let teb = ctx.teb();
    let expected_self = u64::try_from(core::ptr::from_ref(teb).addr()).unwrap_or(0);
    assert_eq!(teb.self_pointer, expected_self);
    assert_eq!(teb.stack_base, 0x7FFF_1000);
    assert_eq!(teb.stack_limit, 0x7FFF_0000);
    assert_ne!(teb.process_environment_block, 0);
    assert!(teb.process_id > 0);
    assert!(teb.thread_id > 0);
}

#[test]
fn thread_context_tls_alloc_set_get_free_and_exhaustion() {
    let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
        Ok(context) => context,
        Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
    };
    for expected in 0u32..64 {
        assert_eq!(ctx.tls_alloc(), Some(expected));
    }
    assert_eq!(ctx.tls_alloc(), None);

    assert!(ctx.tls_set_value(5, 0xCAFE_BABE));
    assert_eq!(ctx.tls_get_value(5), Some(0xCAFE_BABE));
    assert!(ctx.tls_free(5));
    assert_eq!(ctx.tls_get_value(5), None);
    assert!(!ctx.tls_free(5));
    assert_eq!(ctx.tls_alloc(), Some(5));
    assert_eq!(ctx.tls_get_value(5), Some(0));
}

#[test]
fn thread_context_tls_preserves_pointer_provenance() {
    let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
        Ok(context) => context,
        Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
    };
    let mut value: u64 = 0x1122_3344_5566_7788;
    let ptr = core::ptr::from_mut(&mut value).cast::<u8>();
    let index = match ctx.tls_alloc() {
        Some(idx) => idx,
        None => panic!("expected TLS slot"),
    };
    assert!(ctx.tls_set_ptr(index, ptr));
    let restored = ctx.tls_get_ptr(index);
    assert_eq!(restored, Some(ptr));
    if let Some(p) = restored {
        // SAFETY: `p` mempertahankan provenance asli dari `value` yang masih hidup di stack.
        let read_back = unsafe { p.cast::<u64>().read() };
        assert_eq!(read_back, 0x1122_3344_5566_7788);
    }
}

#[test]
fn thread_context_install_and_reset_gs_updates_flag() {
    let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
        Ok(context) => context,
        Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
    };
    assert!(!ctx.is_gs_installed());
    assert_eq!(ctx.install_gs(), Ok(()));
    assert!(ctx.is_gs_installed());
    ctx.reset_gs();
    assert!(!ctx.is_gs_installed());
}

#[test]
fn thread_context_static_tls_materializes_template_and_zero_fill_at_gs_58() {
    let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
        Ok(context) => context,
        Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
    };
    let template = [0x11u8, 0x22, 0x33, 0x44];
    let block = match ctx.allocate_static_tls_block(0, &template, 8) {
        Ok(ptr) => ptr,
        Err(err) => panic!("expected static TLS block: {err:?}"),
    };
    assert_ne!(ctx.teb().thread_local_storage_pointer, 0);
    // SAFETY: `block` valid sepanjang `4 + 8 = 12` byte.
    unsafe {
        assert_eq!(core::slice::from_raw_parts(block.as_ptr(), 4), &template);
        assert_eq!(
            core::slice::from_raw_parts(block.byte_add(4).as_ptr(), 8),
            &[0u8; 8]
        );
    }
}

#[test]
fn thread_context_fls_alloc_set_get_and_free_invokes_destructor() {
    use core::sync::atomic::{AtomicU32, Ordering};
    static DESTRUCTOR_HIT: AtomicU32 = AtomicU32::new(0);
    extern "win64" fn on_destroy(ptr: *mut u8) {
        if !ptr.is_null() {
            DESTRUCTOR_HIT.fetch_add(1, Ordering::SeqCst);
        }
    }

    let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
        Ok(context) => context,
        Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
    };
    let Some(index) = ctx.fls_alloc(Some(on_destroy)) else {
        panic!("expected FLS slot");
    };
    let mut sentinel: u32 = 77;
    let ptr = core::ptr::from_mut(&mut sentinel).cast::<u8>();
    assert!(ctx.fls_set_value(index, ptr));
    assert_eq!(ctx.fls_get_value(index), Some(ptr));
    assert!(ctx.fls_free(index));
    assert_eq!(DESTRUCTOR_HIT.load(Ordering::SeqCst), 1);
    assert_eq!(ctx.fls_get_value(index), None);
}

#[test]
fn thread_context_exposes_self_via_gs_0x30_and_asserts_tls_0x58_offset() {
    let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
        Ok(context) => context,
        Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
    };
    let self_ptr = core::ptr::from_mut(&mut ctx);
    ctx.set_host_context_ptr(self_ptr);
    assert_eq!(ctx.install_gs(), Ok(()));
    // SAFETY: `install_gs()` baru berhasil dan `ctx` masih hidup di stack.
    let found = unsafe { ThreadContext::current_thread_context() };
    assert_eq!(found, Some(self_ptr));
    ctx.clear_host_context_ptr();
    ctx.reset_gs();
    assert_eq!(ctx.peb_image_base(), 0x1_4000_0000);
    assert_ne!(ctx.static_tls_array_ptr(), 0);
}

#[test]
fn peb_exposes_non_null_process_parameters_at_offset_0x20() {
    let ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
        Ok(context) => context,
        Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
    };
    // SAFETY: `peb_mapping` berukuran 4096 byte dan valid selama `ctx` hidup.
    unsafe {
        let peb_ptr = ctx.peb_mapping.as_ptr();
        let params_addr = peb_ptr.add(0x20).cast::<u64>().read_unaligned();
        assert_ne!(params_addr, 0, "PEB->ProcessParameters (+0x20) must be non-null");
        let process_heap = peb_ptr.add(0x30).cast::<u64>().read_unaligned();
        assert_eq!(
            process_heap,
            windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0,
            "PEB->ProcessHeap (+0x30) must match PROCESS_HEAP_HANDLE"
        );
        let params_ptr =
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(params_addr).unwrap_or(0));
        let flags = params_ptr.add(0x08).cast::<u32>().read_unaligned();
        assert_eq!(flags, 0);
    }
}

#[test]
fn thread_context_try_populate_static_tls_slot_populates_empty_and_preserves_existing() {
    let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
        Ok(context) => context,
        Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
    };
    let existing_tpl = [0x11u8, 0x22, 0x33, 0x44];
    let existing_block = match ctx.allocate_static_tls_block(0, &existing_tpl, 4) {
        Ok(p) => p,
        Err(err) => panic!("slot 0 alloc failed: {err:?}"),
    };
    let arr_ptr = ctx.static_tls_array_ptr();

    // SAFETY: `ctx` masih hidup di stack selama test berlangsung.
    unsafe {
        assert!(
            ThreadContext::try_populate_static_tls_slot(arr_ptr, 0, &[0x99; 4], 0)
                .ok()
                .flatten()
                .is_none(),
            "already-populated slot 0 must not be overwritten"
        );
        assert_eq!(*existing_block.as_ptr(), 0x11);

        let new_tpl = [0xAAu8, 0xBB, 0xCC, 0xDD];
        let created = match ThreadContext::try_populate_static_tls_slot(arr_ptr, 7, &new_tpl, 0x100) {
            Ok(Some(pair)) => pair,
            other => panic!("expected slot 7 population, got {other:?}"),
        };
        let slot7_addr = ctx
            .static_tls_array_mapping
            .cast::<u64>()
            .as_ptr()
            .add(7)
            .read_volatile();
        assert_eq!(slot7_addr, u64::try_from(created.0.as_ptr().addr()).unwrap_or(0));
        assert_eq!(core::slice::from_raw_parts(created.0.as_ptr(), 4), &new_tpl);
        assert_eq!(*created.0.as_ptr().add(0xD0), 0);

        // Cleanup propagated test block
        if let Ok(layout) = Layout::from_size_align(created.1, 16) {
            MmapAllocator::new().dealloc(created.0.as_ptr(), layout);
        }

        // Boundary: slot out of range must return Err
        assert!(
            ThreadContext::try_populate_static_tls_slot(
                arr_ptr,
                u32::try_from(MAX_STATIC_TLS_SLOTS).unwrap_or(64),
                &[],
                0
            )
            .is_err()
        );
    }
}

#[test]
fn peb_exposes_valid_ldr_data_os_version_and_updates_image_base() {
    let mut ctx = match ThreadContext::allocate(0, 0x7FFF_1000, 0x7FFF_0000) {
        Ok(context) => context,
        Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
    };
    ctx.set_peb_image_base(0x1_8000_0000);
    assert_eq!(ctx.peb_image_base(), 0x1_8000_0000);
    // SAFETY: `peb_mapping` berukuran 4096 byte dan valid selama `ctx` hidup.
    unsafe {
        let peb_ptr = ctx.peb_mapping.as_ptr();
        let ldr_addr = peb_ptr.add(0x18).cast::<u64>().read_unaligned();
        assert_ne!(ldr_addr, 0, "PEB->Ldr (+0x18) must be non-null");
        let ldr_ptr =
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(ldr_addr).unwrap_or(0));
        assert_eq!(ldr_ptr.cast::<u32>().read_unaligned(), 0x58);
        assert_eq!(ldr_ptr.add(0x04).read(), 1);
        // Ketiga list head harus menunjuk diri sendiri (kosong & valid) dan EntryInProgress == 0.
        for list_off in [0x10usize, 0x20, 0x30] {
            let expected = ldr_addr + u64::try_from(list_off).unwrap_or(0);
            assert_eq!(ldr_ptr.add(list_off).cast::<u64>().read_unaligned(), expected);
            assert_eq!(ldr_ptr.add(list_off + 8).cast::<u64>().read_unaligned(), expected);
        }
        assert_eq!(ldr_ptr.add(0x40).cast::<u64>().read_unaligned(), 0);
        // Field OS Windows 10 x64 dan jumlah prosesor pada PEB.
        assert_eq!(peb_ptr.add(0xB8).cast::<u32>().read_unaligned(), 8);
        assert_eq!(peb_ptr.add(0x118).cast::<u32>().read_unaligned(), 10);
        assert_eq!(peb_ptr.add(0x11C).cast::<u32>().read_unaligned(), 0);
        assert_eq!(peb_ptr.add(0x120).cast::<u16>().read_unaligned(), 19045);
        assert_eq!(peb_ptr.add(0x124).cast::<u32>().read_unaligned(), 2);
    }
}

#[test]
fn thread_context_call_ring_records_wraps_and_formats_safely() {
    let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
        Ok(context) => context,
        Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
    };
    let mut buf = [0u8; 2048];
    // Ring kosong tidak menulis entri apa pun.
    assert_eq!(ctx.format_call_ring_into(&mut buf), 0);

    // Rekam 35 panggilan (melebihi kapasitas 32) untuk menguji wrap-around.
    for i in 0u64..35 {
        if i == 0 {
            ctx.record_api_call("kernel32.dll", "FirstEvictedCall", 0xAA);
        } else if i == 34 {
            ctx.record_api_call("ntdll.dll", "LastRecordedCall", 0xBEEF);
        } else {
            ctx.record_api_call("kernel32.dll", "MidCall", i);
        }
    }
    let written = ctx.format_call_ring_into(&mut buf);
    let text = core::str::from_utf8(&buf[..written]).unwrap_or("");
    assert!(text.contains("ntdll.dll!LastRecordedCall -> 0xbeef"), "got: {text}");
    assert!(!text.contains("FirstEvictedCall"), "oldest entry must be evicted: {text}");

    // Boundary: buffer kecil tidak boleh panic.
    let mut tiny = [0u8; 16];
    let tiny_n = ctx.format_call_ring_into(&mut tiny);
    assert!(tiny_n <= 16);
}

#[test]
fn thread_context_exception_dispatch_stack_pushes_bridges_above_and_prunes() {
    let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
        Ok(context) => context,
        Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
    };
    let outer = windows_runtime::core::unwind::X64Context {
        rsp: 0x7000_4000,
        rip: 0x1_4000_1111,
        ..windows_runtime::core::unwind::X64Context::default()
    };
    let inner = windows_runtime::core::unwind::X64Context {
        rsp: 0x7000_2000,
        rip: 0x1_4000_2222,
        ..windows_runtime::core::unwind::X64Context::default()
    };
    assert!(ctx.push_exception_dispatch_context(outer));
    assert!(ctx.push_exception_dispatch_context(inner));
    // Menjembatani di atas RSP=0x7000_3000 harus melewati `inner` (0x2000) dan menemukan `outer` (0x4000).
    let bridged = ctx.pop_exception_dispatch_context_above(0x7000_3000);
    assert_eq!(bridged.map(|c| c.rip), Some(0x1_4000_1111));
    assert!(ctx.pop_exception_dispatch_context_above(0x7000_1000).is_none());

    // Uji kapasitas maksimum 8 slot dan pruning konteks basi.
    for idx in 0u64..8 {
        let item = windows_runtime::core::unwind::X64Context {
            rsp: 0x7000_1000 + (8 - idx) * 0x100,
            rip: 0x1_4000_0000 + idx,
            ..windows_runtime::core::unwind::X64Context::default()
        };
        assert!(ctx.push_exception_dispatch_context(item));
    }
    assert!(!ctx.push_exception_dispatch_context(outer));
    ctx.prune_exception_dispatch_contexts_below(0x7000_1600);
    let remaining = ctx.pop_exception_dispatch_context();
    assert_eq!(remaining.map(|c| c.rsp), Some(0x7000_1700));
}

#[test]
fn thread_context_peek_exception_dispatch_context_preserves_stack() {
    let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
        Ok(context) => context,
        Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
    };
    let outer = windows_runtime::core::unwind::X64Context {
        rsp: 0x7000_4000,
        rip: 0x1_4000_1111,
        ..windows_runtime::core::unwind::X64Context::default()
    };
    let inner = windows_runtime::core::unwind::X64Context {
        rsp: 0x7000_2000,
        rip: 0x1_4000_2222,
        ..windows_runtime::core::unwind::X64Context::default()
    };
    assert!(ctx.push_exception_dispatch_context(outer));
    assert!(ctx.push_exception_dispatch_context(inner));
    assert_eq!(ctx.exception_dispatch_depth(), 2);

    let mut cursor = ctx.exception_dispatch_depth();
    let first = ctx.peek_exception_dispatch_context_above(0x7000_1000, &mut cursor);
    assert_eq!(first.map(|c| c.rip), Some(0x1_4000_2222));
    assert_eq!(cursor, 1);

    let second = ctx.peek_exception_dispatch_context_above(0x7000_3000, &mut cursor);
    assert_eq!(second.map(|c| c.rip), Some(0x1_4000_1111));
    assert_eq!(cursor, 0);

    assert!(
        ctx.peek_exception_dispatch_context_above(0x7000_1000, &mut cursor)
            .is_none()
    );
    // Stack asli harus tetap utuh agar guard exception luar bisa melakukan pop bersih.
    assert_eq!(ctx.exception_dispatch_depth(), 2);
    assert_eq!(
        ctx.pop_exception_dispatch_context().map(|c| c.rip),
        Some(0x1_4000_2222)
    );
    assert_eq!(
        ctx.pop_exception_dispatch_context().map(|c| c.rip),
        Some(0x1_4000_1111)
    );
}

#[test]
fn thread_context_fast_current_tid_and_rdgsbase_match_os_tid() {
    let os_tid = crate::platform::syscall::sys_gettid();
    // Tanpa GS terpasang, fallback `fast_current_tid` tetap mengembalikan TID OS yang benar.
    assert_eq!(ThreadContext::fast_current_tid(), os_tid);

    let Ok(mut ctx) = ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) else {
        panic!("expected TEB/PEB allocation");
    };
    let self_ptr = core::ptr::from_mut(&mut ctx);
    ctx.set_host_context_ptr(self_ptr);
    assert_eq!(ctx.install_gs(), Ok(()));
    assert_eq!(ctx.teb().thread_id, u64::from(os_tid));
    assert_eq!(ThreadContext::fast_current_tid(), os_tid);
    // SAFETY: `GS` baru dipasang pada thread tes ini.
    assert_eq!(unsafe { ThreadContext::current_thread_context() }, Some(self_ptr));
    ctx.clear_host_context_ptr();
    ctx.reset_gs();
}

#[test]
fn process_peb_shared_across_threads_and_populates_dos_process_parameters() {
    let peb = match ProcessPeb::allocate(0x1_4000_0000, 8) {
        Ok(p) => p,
        Err(err) => panic!("expected ProcessPeb: {err:?}"),
    };
    peb.populate_process_parameters(
        r"D:\Game\App.exe",
        r#""D:\Game\App.exe" -force-d3d11"#,
        r"D:\Game\",
        "AppWindow",
        &[0u16, 0u16],
        [0u64; 3],
    );
    let _guard = ActiveProcessPebGuard::install(&peb);
    let ctx1 = match ThreadContext::allocate_with_shared_peb(peb.peb_addr(), 0x7FFF_1000, 0x7FFF_0000) {
        Ok(c) => c,
        Err(err) => panic!("ctx1 alloc failed: {err:?}"),
    };
    let ctx2 = match ThreadContext::allocate_with_shared_peb(peb.peb_addr(), 0x7FFE_1000, 0x7FFE_0000) {
        Ok(c) => c,
        Err(err) => panic!("ctx2 alloc failed: {err:?}"),
    };
    assert_eq!(ctx1.teb().process_environment_block, peb.peb_addr());
    assert_eq!(ctx2.teb().process_environment_block, peb.peb_addr());
    assert_eq!(active_peb_addr(), peb.peb_addr());
    assert!(active_peb_image_path_utf16().is_some_and(|s| !s.is_empty()));

    // Verifikasi `RTL_USER_PROCESS_PARAMETERS` (+0x38 CWD, +0x60 ImagePathName, +0x70 CommandLine, +0xB0 WindowTitle).
    let peb_ptr = core::ptr::with_exposed_provenance::<u8>(
        usize::try_from(peb.peb_addr()).unwrap_or(0),
    );
    // SAFETY: `peb` masih hidup selama test berlangsung.
    let params_addr = unsafe { peb_ptr.add(0x20).cast::<u64>().read_unaligned() };
    assert_ne!(params_addr, 0);
    let params_ptr = core::ptr::with_exposed_provenance::<u8>(
        usize::try_from(params_addr).unwrap_or(0),
    );
    for off in [0x38usize, 0x60, 0x70, 0xB0] {
        // SAFETY: Setiap field `UNICODE_STRING` berada dalam `RTL_USER_PROCESS_PARAMETERS`.
        let (len, buf) = unsafe {
            (
                params_ptr.add(off).cast::<u16>().read_unaligned(),
                params_ptr.add(off + 8).cast::<u64>().read_unaligned(),
            )
        };
        assert!(len > 0, "UNICODE_STRING at +0x{off:x} must have non-zero length");
        assert_ne!(buf, 0, "UNICODE_STRING at +0x{off:x} must have non-null buffer");
    }
}

#[test]
fn child_thread_bootstrap_populates_stack_range_and_teb_base() {
    use core::sync::atomic::AtomicU32;
    use smallvec::SmallVec;
    use windows_runtime::core::nt_types::ThreadObjectId;
    use windows_runtime::sync::ntsync::{EventResetMode, InitialEventState, NtSyncBackend};
    use crate::runtime::module_loader::{DllCallReason, PendingModuleCallback};

    extern "win64" fn noop_worker(_param: *mut u8) -> u32 {
        42
    }
    fn no_callbacks(_reason: DllCallReason) -> SmallVec<[PendingModuleCallback; 16]> {
        SmallVec::new()
    }
    extern "C" fn noop_exit(_code: u32) -> ! {
        unreachable!("run_child_bootstrap_and_return does not invoke exit_hook")
    }

    let mut ntsync = match crate::platform::ntsync_device::LinuxNtSyncDevice::open() {
        Ok(d) => d,
        Err(err) => panic!("expected /dev/ntsync: {err:?}"),
    };
    let done = match ntsync.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled) {
        Ok(ev) => ev,
        Err(err) => panic!("expected event: {err:?}"),
    };
    let cb = match ThreadControlBlock::new_for_external(ThreadObjectId(9001), done) {
        Ok(p) => p,
        Err(err) => panic!("expected TCB: {err:?}"),
    };
    let req = ThreadLaunchRequest {
        id: ThreadObjectId(9001),
        done_event: done,
        peb_image_base: 0x1_4000_0000,
        tls_templates: Default::default(),
        stack_size_bytes: 0,
        start_routine: noop_worker,
        parameter: core::ptr::null_mut(),
        callbacks_provider: no_callbacks,
        exit_hook: noop_exit,
        create_suspended: false,
    };
    let arg = match prepare_child_bootstrap(&req, cb, 0, 0) {
        Ok(p) => p,
        Err(err) => panic!("expected bootstrap: {err:?}"),
    };
    extern crate alloc;
    let ready = alloc::sync::Arc::new(AtomicU32::new(0));
    // SAFETY: `arg` valid dari `prepare_child_bootstrap`; dijalankan sekali dan dibersihkan.
    let (res, tcb_limit, tcb_base, tcb_teb_base) = unsafe {
        let res = run_child_bootstrap_and_return(
            arg.as_ptr(),
            0,
            0,
            Some(alloc::sync::Arc::clone(&ready)),
        );
        let (lim, base) = cb.as_ref().stack_range();
        let teb_b = cb.as_ref().teb_base();
        if let Some(ctx_ptr) = ThreadContext::current_thread_context() {
            (*ctx_ptr).disable_sud();
            (*ctx_ptr).clear_host_context_ptr();
            (*ctx_ptr).reset_gs();
            core::ptr::drop_in_place(ctx_ptr);
            if let Ok(layout) = Layout::new::<ThreadContext>().align_to(16) {
                MmapAllocator::new().dealloc(ctx_ptr.cast::<u8>(), layout);
            }
        }
        (res, lim, base, teb_b)
    };
    assert_eq!(res, BootstrapExit::Returned(42));
    assert!(
        tcb_limit > 0 && tcb_base > tcb_limit,
        "stack_limit < stack_base expected: ({tcb_limit:#x}, {tcb_base:#x})"
    );
    assert_ne!(tcb_teb_base, 0, "teb_base must be populated in TCB");
    // SAFETY: Lepas kedua referensi (`ref_count == 2`) TCB milik test.
    unsafe {
        ThreadControlBlock::release_raw(cb, false);
        ThreadControlBlock::release_raw(cb, true);
    }
    let _ = ntsync.close_object(done);
}

#[test]
fn ldr_list_unlink_preserves_forward_link_for_lockless_walkers() {
    use windows_runtime::core::unicode::utf8_to_utf16le;
    let peb = match ProcessPeb::allocate(0x1_4000_0000, 8) {
        Ok(p) => p,
        Err(err) => panic!("expected ProcessPeb: {err:?}"),
    };
    peb.append_ldr_module(
        0x1_4000_0000,
        0x1000,
        0x20_0000,
        &utf8_to_utf16le(r"D:\app.exe"),
        &utf8_to_utf16le("app.exe"),
        false,
        0x0000_4000,
    );
    peb.append_ldr_module(
        0x2_0000_0000,
        0,
        0x10_0000,
        &utf8_to_utf16le(r"C:\windows\system32\ntdll.dll"),
        &utf8_to_utf16le("ntdll.dll"),
        true,
        0x0000_4000,
    );
    peb.append_ldr_module(
        0x2_0010_0000,
        0,
        0x10_0000,
        &utf8_to_utf16le(r"C:\windows\system32\kernel32.dll"),
        &utf8_to_utf16le("kernel32.dll"),
        true,
        0x0000_4000,
    );
    assert_eq!(
        peb.enum_ldr_module_bases().as_slice(),
        &[0x1_4000_0000, 0x2_0000_0000, 0x2_0010_0000]
    );
    assert!(peb.unlink_ldr_module(0x2_0000_0000));
    assert_eq!(
        peb.enum_ldr_module_bases().as_slice(),
        &[0x1_4000_0000, 0x2_0010_0000]
    );
}

#[test]
fn review_fix_ldr_list_unlink_sole_element_leaves_empty_ring() {
    use windows_runtime::core::unicode::utf8_to_utf16le;
    let peb = match ProcessPeb::allocate(0x1_4000_0000, 8) {
        Ok(p) => p,
        Err(err) => panic!("expected ProcessPeb: {err:?}"),
    };
    peb.append_ldr_module(
        0x2_0000_0000,
        0,
        0x10_0000,
        &utf8_to_utf16le(r"C:\windows\system32\only.dll"),
        &utf8_to_utf16le("only.dll"),
        true,
        0x0000_4000,
    );
    assert_eq!(peb.enum_ldr_module_bases().as_slice(), &[0x2_0000_0000]);
    assert!(peb.unlink_ldr_module(0x2_0000_0000));
    assert!(
        peb.enum_ldr_module_bases().is_empty(),
        "unlinking sole module must leave PEB->Ldr empty, got: {:?}",
        peb.enum_ldr_module_bases()
    );
}

#[test]
fn review_fix_active_peb_image_path_returns_owned_copy_not_aliasing_params_arena() {
    let peb = match ProcessPeb::allocate(0x1_4000_0000, 8) {
        Ok(p) => p,
        Err(err) => panic!("expected ProcessPeb: {err:?}"),
    };
    let guard = ActiveProcessPebGuard::install(&peb);
    let env_empty = [0u16, 0u16];
    peb.populate_process_parameters(
        r"D:\Game\test.exe",
        "\"D:\\Game\\test.exe\"",
        r"D:\Game",
        "test",
        &env_empty,
        [0, 0, 0],
    );
    let Some(arena_slice) = peb.image_path_utf16() else {
        panic!("expected image_path_utf16");
    };
    let Some(active_snap) = active_peb_image_path_utf16() else {
        panic!("expected active_peb_image_path_utf16");
    };
    let expected: smallvec::SmallVec<[u16; 256]> = arena_slice.iter().copied().collect();
    assert_eq!(active_snap.as_ref(), arena_slice);
    assert_ne!(
        active_snap.as_ptr().addr(),
        arena_slice.as_ptr().addr(),
        "active_peb_image_path_utf16 must not return a pointer aliasing ProcessPeb params_arena"
    );
    peb.unregister_if_active();
    assert!(active_peb_image_path_utf16().is_none());
    drop(guard);
    drop(peb);
    assert_eq!(active_snap.as_slice(), expected.as_slice());
}

#[test]
fn review_fix_thread_context_drop_disables_sud_before_unmapping_teb() {
    use core::num::NonZeroUsize;
    use crate::platform::syscall::{PROT_EXEC, PROT_READ, PROT_WRITE, sys_getpid, sys_mprotect, sys_munmap};
    use crate::runtime::guest_va::mmap_in_guest_arena;

    // Map a guest-VA stub executing Linux SYS_getpid (39): mov eax, 39; syscall; ret.
    // If SUD is disabled on ThreadContext::drop, this executes native Linux getpid() == sys_getpid().
    let Some(page_len) = NonZeroUsize::new(4096) else {
        panic!("const page");
    };
    let Ok(stub) = mmap_in_guest_arena(None, page_len, PROT_READ | PROT_WRITE, true) else {
        panic!("mmap_in_guest_arena failed");
    };
    let code: [u8; 8] = [0xB8, 39, 0, 0, 0, 0x0F, 0x05, 0xC3];
    // SAFETY: `stub` adalah halaman RW baru 4096 byte.
    unsafe { core::ptr::copy_nonoverlapping(code.as_ptr(), stub.as_ptr(), code.len()) };
    assert_eq!(sys_mprotect(stub, page_len, PROT_READ | PROT_EXEC), Ok(()));

    let _ = crate::debug::crash::install_current_thread_sigaltstack();
    {
        let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext failed: {err:?}"),
        };
        let ctx_ptr = core::ptr::from_mut(&mut ctx);
        ctx.set_host_context_ptr(ctx_ptr);
        assert_eq!(ctx.install_gs(), Ok(()));
        let sel = ctx.syscall_dispatch_selector_ptr();
        // SAFETY: `sel` berada di `HostTebPage` milik `ctx`.
        let sud_res = unsafe {
            crate::platform::nt_syscall_trap::install_nt_syscall_trap_for_current_thread(sel)
        };
        assert_eq!(sud_res, Ok(()));
        ctx.clear_host_context_ptr();
        // `ctx` drops here — MUST disable SUD before `sys_munmap(self.teb_mapping)`!
    }

    // SAFETY: `stub` berisi `mov eax, 39; syscall; ret` di halaman RX valid.
    let getpid_stub: extern "C" fn() -> u32 = unsafe { core::mem::transmute(stub.as_ptr()) };
    let pid = getpid_stub();
    let _ = sys_munmap(stub, page_len);
    assert_eq!(pid, sys_getpid());
}

#[test]
fn review_fix_raw_clone_spawner_sets_teb_base_before_clone_returns() {
    use windows_runtime::core::nt_types::ThreadObjectId;
    use windows_runtime::sync::ntsync::{EventResetMode, InitialEventState, NtSyncBackend};
    use crate::platform::ntsync_device::LinuxNtSyncDevice;
    use crate::runtime::module_loader::DllCallReason;
    use smallvec::SmallVec;

    let Ok(mut dev) = LinuxNtSyncDevice::open() else {
        return;
    };
    extern "win64" fn noop_worker(_: *mut u8) -> u32 {
        0
    }
    fn no_cbs(_: DllCallReason) -> SmallVec<[crate::runtime::module_loader::PendingModuleCallback; 16]> {
        SmallVec::new()
    }
    extern "C" fn noop_exit(_: u32) -> ! {
        crate::platform::syscall::sys_exit_thread(0);
    }
    let mut saw_zero = false;
    for i in 1u32..=12 {
        let Ok(ev) = dev.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled) else {
            panic!("event failed");
        };
        let Ok((cb, _tid)) = spawn_guest_thread(
            ThreadObjectId(i),
            ev,
            0x1_4000_0000,
            crate::win32::kernel32::tests::Vec::new(),
            0,
            noop_worker,
            core::ptr::null_mut(),
            no_cbs,
            noop_exit,
        ) else {
            panic!("spawn_guest_thread failed");
        };
        // SAFETY: `cb` hidup di bawah ref milik test ini.
        let teb_now = unsafe { cb.as_ref().teb_base() };
        if teb_now == 0 {
            saw_zero = true;
        }
        // SAFETY: tunggu thread selesai dan lepas kedua ref via `ThreadManager::reap_all` (menunggu CLONE_CHILD_CLEARTID).
        unsafe {
            ThreadControlBlock::release_raw(cb, false);
        }
        let mut mgr = ThreadManager::new();
        mgr.register(cb);
        mgr.reap_all();
        let _ = dev.close_object(ev);
    }
    assert!(!saw_zero, "spawn_guest_thread returned TCB with teb_base == 0");
}
