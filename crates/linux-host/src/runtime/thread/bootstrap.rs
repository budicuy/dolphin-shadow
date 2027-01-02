// Copyright (c) budicuy by dolphin developer 2026
//! Bootstrap thread anak Linux `clone`, inisialisasi TLS/TEB, dan teardown saat thread keluar.

extern crate alloc;

use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::num::NonZeroUsize;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use windows_runtime::core::nt_types::{ThreadId, ThreadObjectId};
use windows_runtime::sync::ntsync::NtSyncObjectId;

use crate::HostError;
use crate::platform::allocator::MmapAllocator;
use crate::platform::syscall::{
    CLONE_CHILD_CLEARTID, CLONE_FILES, CLONE_FS, CLONE_PARENT_SETTID, CLONE_SIGHAND,
    CLONE_SYSVSEM, CLONE_THREAD, CLONE_VM, MAP_ANONYMOUS, MAP_PRIVATE, PROT_NONE, PROT_READ,
    PROT_WRITE, sys_clone_thread, sys_gettid, sys_mmap, sys_mprotect, sys_munmap,
};
use crate::runtime::module_loader::{DllCallReason, StaticTlsTemplate, execute_pending_callbacks};
use super::context::ThreadContext;
use super::manager::{
    DEFAULT_STACK_SIZE, GuestThreadStart, PAGE_SIZE, STILL_ACTIVE, ThreadCallbackProvider,
    ThreadControlBlock, ThreadExitHook, ThreadLaunchRequest, align_up_page,
};

struct ChildBootstrap {
    thread_context_ptr: NonNull<ThreadContext>,
    control_block: NonNull<ThreadControlBlock>,
    start_routine: GuestThreadStart,
    parameter: *mut u8,
    callbacks_provider: ThreadCallbackProvider,
    exit_hook: ThreadExitHook,
}

/// prepare_child_bootstrap - Menyiapkan `ThreadContext`, Static TLS, dan bootstrap thread eksternal.
///
/// # Parameters
/// - `request`: Spesifikasi thread guest.
/// - `control_block`: `ThreadControlBlock` yang sudah dialokasikan untuk thread ini.
/// - `stack_top`: Batas atas stack thread untuk `TEB.StackBase`.
/// - `stack_limit`: Batas bawah stack thread untuk `TEB.StackLimit`.
///
/// # Returns
/// Pointer opaque `ChildBootstrap` yang dikonsumsi oleh `run_child_bootstrap_and_return`.
///
/// # Errors
/// Mengembalikan `HostError` jika alokasi `ThreadContext`, TLS, atau bootstrap gagal.
pub fn prepare_child_bootstrap(
    request: &ThreadLaunchRequest,
    control_block: NonNull<ThreadControlBlock>,
    stack_top: u64,
    stack_limit: u64,
) -> Result<NonNull<u8>, HostError> {
    let shared_peb = super::process_peb::active_peb_addr();
    let mut thread_context = if shared_peb != 0 {
        ThreadContext::allocate_with_shared_peb(shared_peb, stack_top, stack_limit)?
    } else {
        ThreadContext::allocate(request.peb_image_base, stack_top, stack_limit)?
    };
    for tpl in &request.tls_templates {
        thread_context.allocate_static_tls_block(tpl.slot, &tpl.data, tpl.zero_fill)?;
    }
    // SAFETY: `control_block` valid dan belum dieksekusi oleh thread child.
    unsafe {
        control_block
            .as_ref()
            .set_tls_array_ptr(thread_context.static_tls_array_ptr());
        control_block
            .as_ref()
            .set_win32_start_address(u64::try_from((request.start_routine as *const ()).addr()).unwrap_or(0));
        control_block
            .as_ref()
            .set_teb_base(thread_context.teb().self_pointer);
        if request.create_suspended {
            control_block.as_ref().set_initial_suspended();
        }
    }

    let allocator = MmapAllocator::new();
    let ctx_layout = Layout::new::<ThreadContext>()
        .align_to(16)
        .map_err(|_| HostError::IoError("invalid ThreadContext layout"))?;
    // SAFETY: `ctx_layout` valid dan non-nol.
    let ctx_raw = unsafe { allocator.alloc(ctx_layout) };
    let Some(thread_context_ptr) = NonNull::new(ctx_raw.cast::<ThreadContext>()) else {
        return Err(HostError::IoError("failed to allocate child ThreadContext"));
    };
    // SAFETY: `thread_context_ptr` baru dialokasikan dan unik.
    unsafe { thread_context_ptr.as_ptr().write(thread_context) };

    let boot_layout = Layout::new::<ChildBootstrap>()
        .align_to(16)
        .map_err(|_| HostError::IoError("invalid ChildBootstrap layout"))?;
    // SAFETY: `boot_layout` valid dan non-nol.
    let boot_raw = unsafe { allocator.alloc(boot_layout) };
    let Some(bootstrap_ptr) = NonNull::new(boot_raw.cast::<ChildBootstrap>()) else {
        // SAFETY: Bersihkan `thread_context_ptr` bila bootstrap gagal dialokasikan.
        unsafe {
            core::ptr::drop_in_place(thread_context_ptr.as_ptr());
            allocator.dealloc(thread_context_ptr.cast::<u8>().as_ptr(), ctx_layout);
        }
        return Err(HostError::IoError("failed to allocate ChildBootstrap"));
    };
    // SAFETY: `bootstrap_ptr` baru dialokasikan dan unik.
    unsafe {
        bootstrap_ptr.as_ptr().write(ChildBootstrap {
            thread_context_ptr,
            control_block,
            start_routine: request.start_routine,
            parameter: request.parameter,
            callbacks_provider: request.callbacks_provider,
            exit_hook: request.exit_hook,
        });
    }
    Ok(bootstrap_ptr.cast::<u8>())
}

/// destroy_unused_child_bootstrap - Melepas bootstrap jika pembuatan thread OS gagal.
///
/// # Safety
/// `bootstrap_ptr` wajib berasal dari `prepare_child_bootstrap` dan belum pernah dijalankan.
pub unsafe fn destroy_unused_child_bootstrap(bootstrap_ptr: NonNull<u8>) {
    let allocator = MmapAllocator::new();
    let typed = bootstrap_ptr.cast::<ChildBootstrap>();
    // SAFETY: Pemanggil menjamin kepemilikan tunggal atas bootstrap yang batal dipakai.
    let boot = unsafe { core::ptr::read(typed.as_ptr()) };
    if let Ok(boot_layout) = Layout::new::<ChildBootstrap>().align_to(16) {
        // SAFETY: `typed` dialokasikan dengan `boot_layout`.
        unsafe { allocator.dealloc(bootstrap_ptr.as_ptr(), boot_layout) };
    }
    if let Ok(ctx_layout) = Layout::new::<ThreadContext>().align_to(16) {
        // SAFETY: `thread_context_ptr` dialokasikan dengan `ctx_layout`.
        unsafe {
            core::ptr::drop_in_place(boot.thread_context_ptr.as_ptr());
            allocator.dealloc(boot.thread_context_ptr.cast::<u8>().as_ptr(), ctx_layout);
        }
    }
}

/// BootstrapExit - Hasil eksekusi bootstrap thread eksternal (`PosixThreadSpawner`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootstrapExit {
    /// `start_routine` selesai secara normal dan mengembalikan exit code.
    Returned(u32),
    /// Pemasangan `GS`/TEB gagal; seluruh resource sudah dibersihkan dan `done_event` di-signal.
    InitFailed,
}

/// run_child_bootstrap_and_return - Memasang `GS` + `sigaltstack`, menjalankan `THREAD_ATTACH` + `start_routine`.
///
/// # Parameters
/// - `arg`: Pointer opaque dari `prepare_child_bootstrap`.
/// - `stack_limit`: Batas bawah stack thread child (`0` memakai perkiraan dari `rsp` child).
/// - `stack_base`: Batas atas stack thread child (`0` memakai `rsp` child).
/// - `ready_tid`: Pointer atomik opsional tempat child menulis `sys_gettid()` aslinya.
///
/// # Returns
/// `BootstrapExit::Returned(code)` jika `start_routine` kembali normal, atau
/// `BootstrapExit::InitFailed` jika `install_gs()` gagal (sudah dibersihkan seluruhnya).
///
/// # Safety
/// `arg` wajib berasal dari `prepare_child_bootstrap` dan dipanggil tepat satu kali di thread baru.
pub unsafe fn run_child_bootstrap_and_return(
    arg: *mut u8,
    stack_limit: u64,
    stack_base: u64,
    mut ready_tid: Option<alloc::sync::Arc<AtomicU32>>,
) -> BootstrapExit {
    let allocator = MmapAllocator::new();
    let Some(bootstrap_ptr) = NonNull::new(arg.cast::<ChildBootstrap>()) else {
        return BootstrapExit::InitFailed;
    };
    // SAFETY: `bootstrap_ptr` dialokasikan khusus oleh `prepare_child_bootstrap` dan diambil alih tunggal.
    let mut bootstrap = unsafe {
        let value = core::ptr::read(bootstrap_ptr.as_ptr());
        if let Ok(layout) = Layout::new::<ChildBootstrap>().align_to(16) {
            allocator.dealloc(bootstrap_ptr.cast::<u8>().as_ptr(), layout);
        }
        value
    };

    let alt_stack = crate::debug::crash::install_current_thread_sigaltstack().ok();
    let child_rsp: u64;
    // SAFETY: Membaca register `rsp` aktual milik thread child ini.
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) child_rsp, options(nomem, nostack, preserves_flags));
    }
    let resolved_base = if stack_base != 0 { stack_base } else { child_rsp };
    let resolved_limit = if stack_limit != 0 {
        stack_limit & !0xFFF
    } else {
        (child_rsp & !0xFFF).saturating_sub(DEFAULT_STACK_SIZE as u64)
    };

    let tid = sys_gettid();
    // SAFETY: `thread_context_ptr` dimiliki tunggal oleh thread baru ini.
    unsafe {
        let ctx = bootstrap.thread_context_ptr.as_mut();
        ctx.set_host_context_ptr(bootstrap.thread_context_ptr.as_ptr());
        ctx.set_control_block_ptr(bootstrap.control_block.cast::<u8>().as_ptr());
        ctx.set_stack_bounds(resolved_limit, resolved_base);
        ctx.set_alt_stack_guard(alt_stack);
        if ctx.install_gs().is_err() {
            let done_event = {
                bootstrap.control_block.as_ref().mark_exited(1);
                bootstrap.control_block.as_ref().done_event()
            };
            if let Some(slot) = ready_tid.take() {
                slot.store(tid, Ordering::Release);
            }
            let _ = crate::win32::kernel32::with_active_runtime(|_| {
                bootstrap.control_block.as_ref().clear_tls_array_ptr();
            });
            let _ = crate::platform::ntsync_device::LinuxNtSyncDevice::set_event_raw(done_event);
            ThreadControlBlock::release_raw(bootstrap.control_block, false);
            core::ptr::drop_in_place(bootstrap.thread_context_ptr.as_ptr());
            if let Ok(layout) = Layout::new::<ThreadContext>().align_to(16) {
                allocator.dealloc(bootstrap.thread_context_ptr.cast::<u8>().as_ptr(), layout);
            }
            return BootstrapExit::InitFailed;
        }
        ctx.refresh_thread_id();
        let selector = ctx.syscall_dispatch_selector_ptr();
        // SAFETY: `selector` milik `HostTebPage` thread child ini.
        let _ = crate::platform::nt_syscall_trap::install_nt_syscall_trap_for_current_thread(selector);
        bootstrap.control_block.as_ref().set_thread_id(ThreadId(tid));
        bootstrap
            .control_block
            .as_ref()
            .set_stack_range(resolved_limit, resolved_base);
        bootstrap.control_block.as_ref().set_teb_base(ctx.teb().self_pointer);
    }
    if let Some(slot) = ready_tid.take() {
        slot.store(tid, Ordering::Release);
    }
    // SAFETY: `control_block` hidup sampai thread keluar dan menahan thread jika `CREATE_SUSPENDED`.
    unsafe { bootstrap.control_block.as_ref().wait_while_initial_suspended() };

    // Drop `attach_callbacks` sebelum `start_routine` agar `ExitThread` (`siglongjmp`) tidak membocorkan heap.
    {
        let attach_callbacks = (bootstrap.callbacks_provider)(DllCallReason::ThreadAttach);
        execute_pending_callbacks(&attach_callbacks);
    }

    BootstrapExit::Returned((bootstrap.start_routine)(bootstrap.parameter))
}

extern "C" fn child_thread_trampoline(arg: *mut u8) -> ! {
    let allocator = MmapAllocator::new();
    let Some(bootstrap_ptr) = NonNull::new(arg.cast::<ChildBootstrap>()) else {
        crate::platform::syscall::sys_exit_thread(1);
    };
    // SAFETY: `bootstrap_ptr` dialokasikan khusus oleh `spawn_guest_thread` dan diambil alih tunggal di sini.
    let mut bootstrap = unsafe {
        let value = core::ptr::read(bootstrap_ptr.as_ptr());
        if let Ok(layout) = Layout::new::<ChildBootstrap>().align_to(16) {
            allocator.dealloc(bootstrap_ptr.cast::<u8>().as_ptr(), layout);
        }
        value
    };

    let alt_stack = crate::debug::crash::install_current_thread_sigaltstack().ok();
    // SAFETY: `thread_context_ptr` dimiliki tunggal oleh thread baru ini hingga `exit_hook` melepasnya.
    unsafe {
        let ctx = bootstrap.thread_context_ptr.as_mut();
        ctx.set_host_context_ptr(bootstrap.thread_context_ptr.as_ptr());
        ctx.set_control_block_ptr(bootstrap.control_block.cast::<u8>().as_ptr());
        ctx.set_alt_stack_guard(alt_stack);
        if ctx.install_gs().is_err() {
            let done_event = {
                bootstrap.control_block.as_ref().mark_exited(1);
                bootstrap.control_block.as_ref().done_event()
            };
            let _ = crate::win32::kernel32::with_active_runtime(|_| {
                bootstrap.control_block.as_ref().clear_tls_array_ptr();
            });
            let _ = crate::platform::ntsync_device::LinuxNtSyncDevice::set_event_raw(done_event);
            ThreadControlBlock::release_raw(bootstrap.control_block, false);
            core::ptr::drop_in_place(bootstrap.thread_context_ptr.as_ptr());
            if let Ok(layout) = Layout::new::<ThreadContext>().align_to(16) {
                allocator.dealloc(bootstrap.thread_context_ptr.cast::<u8>().as_ptr(), layout);
            }
            crate::platform::syscall::sys_exit_thread(1);
        }
        ctx.refresh_thread_id();
        let selector = ctx.syscall_dispatch_selector_ptr();
        // SAFETY: `selector` milik `HostTebPage` thread child ini.
        let _ = crate::platform::nt_syscall_trap::install_nt_syscall_trap_for_current_thread(selector);
        let tid = sys_gettid();
        bootstrap.control_block.as_ref().set_thread_id(ThreadId(tid));
        bootstrap.control_block.as_ref().set_teb_base(ctx.teb().self_pointer);
        bootstrap.control_block.as_ref().wait_while_initial_suspended();
    }

    let attach_callbacks = (bootstrap.callbacks_provider)(DllCallReason::ThreadAttach);
    execute_pending_callbacks(&attach_callbacks);

    let exit_code = (bootstrap.start_routine)(bootstrap.parameter);
    (bootstrap.exit_hook)(exit_code);
}

/// spawn_guest_thread - Mengalokasikan stack guard-paged + `ThreadContext` dan menjalankan `clone`.
///
/// # Parameters
/// - `id`: `ThreadObjectId` baru dari `ThreadManager::allocate_id`.
/// - `done_event`: Event `/dev/ntsync` manual-reset yang di-signal saat thread selesai.
/// - `peb_image_base`: Alamat basis executable utama.
/// - `tls_templates`: Snapshot seluruh template Static TLS modul aktif.
/// - `stack_size_bytes`: Ukuran stack yang diminta (`0` memakai default `1 MiB`).
/// - `start_routine`: Entry point `extern "win64" fn(*mut u8) -> u32`.
/// - `parameter`: Argumen pointer mentah ke `start_routine`.
/// - `callbacks_provider`: Fungsi snapshot callback `THREAD_ATTACH`/`THREAD_DETACH`.
/// - `exit_hook`: Fungsi pembersihan & `sys_exit_thread` ketika `start_routine` kembali.
///
/// # Returns
/// Pasangan `(NonNull<ThreadControlBlock>, ThreadId)` dengan `ref_count == 2`
/// (satu milik registri `ThreadManager`, satu milik thread itu sendiri).
///
/// # Errors
/// Mengembalikan `HostError` bila alokasi stack/TLS atau `clone` gagal.
///
/// # Context
/// Wajib dipanggil di luar `FutexLock<SharedRuntimeState>`.
pub fn spawn_guest_thread(
    id: ThreadObjectId,
    done_event: NtSyncObjectId,
    peb_image_base: u64,
    tls_templates: Vec<StaticTlsTemplate>,
    stack_size_bytes: usize,
    start_routine: GuestThreadStart,
    parameter: *mut u8,
    callbacks_provider: ThreadCallbackProvider,
    exit_hook: ThreadExitHook,
) -> Result<(NonNull<ThreadControlBlock>, ThreadId), HostError> {
    spawn_guest_thread_with_flags(super::manager::ThreadLaunchRequest {
        id,
        done_event,
        peb_image_base,
        tls_templates,
        stack_size_bytes,
        start_routine,
        parameter,
        callbacks_provider,
        exit_hook,
        create_suspended: false,
    })
}

pub(super) fn spawn_guest_thread_with_flags(
    request: super::manager::ThreadLaunchRequest,
) -> Result<(NonNull<ThreadControlBlock>, ThreadId), HostError> {
    let super::manager::ThreadLaunchRequest {
        id,
        done_event,
        peb_image_base,
        tls_templates,
        stack_size_bytes,
        start_routine,
        parameter,
        callbacks_provider,
        exit_hook,
        create_suspended,
    } = request;
    let usable_len = align_up_page(stack_size_bytes.max(DEFAULT_STACK_SIZE))
        .ok_or(HostError::IoError("invalid thread stack size"))?;
    let total_len = usable_len
        .get()
        .checked_add(PAGE_SIZE)
        .and_then(NonZeroUsize::new)
        .ok_or(HostError::IoError("thread stack size overflow"))?;
    let stack_base = sys_mmap(
        None,
        total_len,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        None,
        0,
    )
    .map_err(HostError::SyscallFailed)?;

    let Some(guard_len) = NonZeroUsize::new(PAGE_SIZE) else {
        let _ = sys_munmap(stack_base, total_len);
        return Err(HostError::IoError("invalid guard page size"));
    };
    if let Err(err) = sys_mprotect(stack_base, guard_len, PROT_NONE) {
        let _ = sys_munmap(stack_base, total_len);
        return Err(HostError::SyscallFailed(err));
    }

    // SAFETY: `stack_base` dipetakan sepanjang `total_len = PAGE_SIZE + usable_len`.
    let stack_limit_ptr = unsafe { stack_base.as_ptr().byte_add(PAGE_SIZE) };
    // SAFETY: `stack_top_ptr` menunjuk batas atas area writable ter-align 16 byte.
    let stack_top_ptr = unsafe { stack_base.as_ptr().byte_add(total_len.get()) };
    let stack_limit = u64::try_from(stack_limit_ptr.addr()).unwrap_or(0);
    let stack_top = u64::try_from(stack_top_ptr.addr()).unwrap_or(0);

    let shared_peb = super::process_peb::active_peb_addr();
    let mut thread_context = match if shared_peb != 0 {
        ThreadContext::allocate_with_shared_peb(shared_peb, stack_top, stack_limit)
    } else {
        ThreadContext::allocate(peb_image_base, stack_top, stack_limit)
    } {
        Ok(ctx) => ctx,
        Err(err) => {
            let _ = sys_munmap(stack_base, total_len);
            return Err(err);
        }
    };
    for tpl in &tls_templates {
        if let Err(err) =
            thread_context.allocate_static_tls_block(tpl.slot, &tpl.data, tpl.zero_fill)
        {
            let _ = sys_munmap(stack_base, total_len);
            return Err(err);
        }
    }

    let tls_array_ptr = thread_context.static_tls_array_ptr();
    let teb_self_ptr = thread_context.teb().self_pointer;
    let allocator = MmapAllocator::new();
    let ctx_layout = Layout::new::<ThreadContext>()
        .align_to(16)
        .map_err(|_| HostError::IoError("invalid ThreadContext layout"))?;
    // SAFETY: `ctx_layout` valid dan non-nol.
    let ctx_raw = unsafe { allocator.alloc(ctx_layout) };
    let Some(thread_context_ptr) = NonNull::new(ctx_raw.cast::<ThreadContext>()) else {
        let _ = sys_munmap(stack_base, total_len);
        return Err(HostError::IoError("failed to allocate child ThreadContext"));
    };
    // SAFETY: `thread_context_ptr` baru dialokasikan dan unik.
    unsafe { thread_context_ptr.as_ptr().write(thread_context) };

    let cb_layout = Layout::new::<ThreadControlBlock>()
        .align_to(16)
        .map_err(|_| HostError::IoError("invalid ThreadControlBlock layout"))?;
    // SAFETY: `cb_layout` valid dan non-nol.
    let cb_raw = unsafe { allocator.alloc(cb_layout) };
    let Some(control_block) = NonNull::new(cb_raw.cast::<ThreadControlBlock>()) else {
        // SAFETY: Bersihkan `thread_context_ptr` sebelum gagal.
        unsafe {
            core::ptr::drop_in_place(thread_context_ptr.as_ptr());
            allocator.dealloc(thread_context_ptr.cast::<u8>().as_ptr(), ctx_layout);
        }
        let _ = sys_munmap(stack_base, total_len);
        return Err(HostError::IoError("failed to allocate ThreadControlBlock"));
    };
    // SAFETY: `control_block` baru dialokasikan dan unik.
    unsafe {
        control_block.as_ptr().write(ThreadControlBlock {
            id,
            tid: AtomicU32::new(0),
            exit_code: AtomicU32::new(STILL_ACTIVE),
            done_event,
            child_tid_futex: AtomicU32::new(1),
            stack_base: Some(stack_base),
            stack_total_len: Some(total_len),
            stack_range_low: AtomicU64::new(stack_limit),
            stack_range_high: AtomicU64::new(stack_top),
            join_handle: AtomicPtr::new(core::ptr::null_mut()),
            join_fn_addr: AtomicUsize::new(0),
            tls_array_ptr: AtomicU64::new(tls_array_ptr),
            dbg_hidden: AtomicBool::new(false),
            win32_start_address: AtomicU64::new(u64::try_from((start_routine as *const ()).addr()).unwrap_or(0)),
            teb_base: AtomicU64::new(teb_self_ptr),
            start_suspend_count: AtomicU32::new(u32::from(create_suspended)),
            // 1 untuk registri `ThreadManager` + 1 untuk thread child itu sendiri.
            ref_count: AtomicU32::new(2),
            has_exited: AtomicBool::new(false),
        });
    }

    let boot_layout = Layout::new::<ChildBootstrap>()
        .align_to(16)
        .map_err(|_| HostError::IoError("invalid ChildBootstrap layout"))?;
    // SAFETY: `boot_layout` valid dan non-nol.
    let boot_raw = unsafe { allocator.alloc(boot_layout) };
    let Some(bootstrap_ptr) = NonNull::new(boot_raw.cast::<ChildBootstrap>()) else {
        // SAFETY: Bersihkan alokasi sebelumnya.
        unsafe {
            core::ptr::drop_in_place(control_block.as_ptr());
            allocator.dealloc(control_block.cast::<u8>().as_ptr(), cb_layout);
            core::ptr::drop_in_place(thread_context_ptr.as_ptr());
            allocator.dealloc(thread_context_ptr.cast::<u8>().as_ptr(), ctx_layout);
        }
        let _ = sys_munmap(stack_base, total_len);
        return Err(HostError::IoError("failed to allocate ChildBootstrap"));
    };
    // SAFETY: `bootstrap_ptr` baru dialokasikan dan unik.
    unsafe {
        bootstrap_ptr.as_ptr().write(ChildBootstrap {
            thread_context_ptr,
            control_block,
            start_routine,
            parameter,
            callbacks_provider,
            exit_hook,
        });
    }

    let flags = CLONE_VM
        | CLONE_FS
        | CLONE_FILES
        | CLONE_SIGHAND
        | CLONE_THREAD
        | CLONE_SYSVSEM
        | CLONE_PARENT_SETTID
        | CLONE_CHILD_CLEARTID;
    // SAFETY: `control_block` valid dan hidup sampai `release_raw`; `parent_tid` dan `child_tid`
    // menunjuk word atomik ter-align di dalam `control_block`.
    let tid_res = unsafe {
        let tid_ptr = control_block.as_ref().tid.as_ptr();
        let ctid_ptr = control_block.as_ref().child_tid_futex.as_ptr();
        sys_clone_thread(
            flags,
            stack_top_ptr,
            tid_ptr,
            ctid_ptr,
            child_thread_trampoline,
            bootstrap_ptr.cast::<u8>().as_ptr(),
        )
    };
    match tid_res {
        Ok(tid) => Ok((control_block, ThreadId(tid))),
        Err(err) => {
            // SAFETY: Child tidak pernah berjalan; bersihkan seluruh alokasi gagal secara eksklusif.
            unsafe {
                core::ptr::drop_in_place(bootstrap_ptr.as_ptr());
                allocator.dealloc(bootstrap_ptr.cast::<u8>().as_ptr(), boot_layout);
                core::ptr::drop_in_place(control_block.as_ptr());
                allocator.dealloc(control_block.cast::<u8>().as_ptr(), cb_layout);
                core::ptr::drop_in_place(thread_context_ptr.as_ptr());
                allocator.dealloc(thread_context_ptr.cast::<u8>().as_ptr(), ctx_layout);
            }
            let _ = sys_munmap(stack_base, total_len);
            Err(HostError::SyscallFailed(err))
        }
    }
}

