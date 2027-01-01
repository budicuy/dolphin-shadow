// Copyright (c) budicuy by dolphin developer 2026
//! Tambahan ekspor standar `ntdll.dll` (forwarder `Ldr*`/`Rtl*`/`Tp*`/`Etw*`) untuk kompatibilitas Wine/Windows.

use portable_executable::{SymbolLookup, VirtualAddress};

pub const EXTRA_NTDLL_EXPORTS: &[&str] = &[
    "LdrLoadDll",
    "LdrLockLoaderLock",
    "LdrUnlockLoaderLock",
    "LdrResolveDelayLoadedAPI",
    "DbgPrompt",
    "NtGetTickCount",
    "ZwGetTickCount",
    "RtlAreLongPathsEnabled",
    "_vsnprintf",
    "_vsnwprintf",
    "__wine_dbg_get_channel_flags",
    "__wine_dbg_header",
    "__wine_dbg_strdup",
    "RtlAddFunctionTable",
    "RtlDeleteFunctionTable",
    "RtlIsCriticalSectionLockedByThread",
    "RtlUTF8ToUnicodeN",
    "RtlWaitOnAddress",
    "RtlInitializeGenericTableAvl",
    "RtlInsertElementGenericTableAvl",
    "RtlLookupElementGenericTableAvl",
    "RtlDeleteElementGenericTableAvl",
    "RtlEnumerateGenericTableWithoutSplayingAvl",
    "RtlNumberGenericTableElementsAvl",
    "RtlAddVectoredContinueHandler",
    "RtlRemoveVectoredContinueHandler",
    "RtlCompareMemory",
    "RtlCopyMemory",
    "RtlCopyMemoryNonTemporal",
    "RtlFillMemory",
    "RtlMoveMemory",
    "RtlZeroMemory",
    "RtlDecodeSystemPointer",
    "RtlEncodeSystemPointer",
    "RtlGetCurrentProcessorNumberEx",
    "RtlInterlockedPushListSList",
    "RtlInterlockedPushListSListEx",
    "RtlIsEcCode",
    "RtlQueryUnbiasedInterruptTime",
    "RtlRunOnceInitialize",
    "RtlSetCriticalSectionSpinCount",
    "RtlSetLastWin32ErrorAndNtStatusFromNtStatus",
    "RtlTryAcquireSRWLockShared",
    "RtlWakeAddressAll",
    "RtlWakeAddressSingle",
    "RtlRaiseStatus",
    "RtlDosPathNameToNtPathName_U",
    "TpCallbackLeaveCriticalSectionOnCompletion",
    "TpCallbackReleaseMutexOnCompletion",
    "TpCallbackReleaseSemaphoreOnCompletion",
    "TpCallbackSetEventOnCompletion",
    "TpCallbackUnloadDllOnCompletion",
    "TpCancelAsyncIoOperation",
    "TpDisassociateCallback",
    "TpIsTimerSet",
    "TpPostWork",
    "TpReleaseCleanupGroup",
    "TpReleaseCleanupGroupMembers",
    "TpReleaseIoCompletion",
    "TpReleasePool",
    "TpReleaseTimer",
    "TpReleaseWait",
    "TpReleaseWork",
    "TpSetPoolMaxThreads",
    "TpSetPoolMinThreads",
    "TpSetTimer",
    "TpSetWait",
    "TpStartAsyncIoOperation",
    "TpWaitForIoCompletion",
    "TpWaitForTimer",
    "TpWaitForWait",
    "TpWaitForWork",
    "EtwEventActivityIdControl",
    "EtwEventEnabled",
    "EtwEventProviderEnabled",
    "EtwEventRegister",
    "EtwEventSetInformation",
    "EtwEventUnregister",
    "EtwEventWrite",
    "EtwEventWriteEx",
    "EtwEventWriteString",
    "EtwEventWriteTransfer",
    "EtwGetTraceEnableFlags",
    "EtwGetTraceEnableLevel",
    "EtwGetTraceLoggerHandle",
    "EtwLogTraceEvent",
    "EtwRegisterTraceGuidsA",
    "EtwRegisterTraceGuidsW",
    "EtwTraceMessage",
    "EtwTraceMessageVa",
    "EtwUnregisterTraceGuids",
    "A_SHAFinal",
    "A_SHAInit",
    "A_SHAUpdate",
    "MD4Final",
    "MD4Init",
    "MD4Update",
    "MD5Final",
    "MD5Init",
    "MD5Update",
    "NtdllDefWindowProc_A",
    "NtdllDefWindowProc_W",
    "NtdllDialogWndProc_A",
    "NtdllDialogWndProc_W",
    "__chkstk",
    "_local_unwind",
];

#[repr(C)]
struct UnicodeStringLayout {
    length: u16,
    max_length: u16,
    _pad: u32,
    buffer: *const u16,
}

extern "win64" fn nt_ldr_load_dll(
    _path: *const u16,
    _flags: *const u32,
    module_name: *const UnicodeStringLayout,
    module_handle_out: *mut u64,
) -> u32 {
    if module_name.is_null() || module_handle_out.is_null() {
        return 0xC000_000D;
    }
    // SAFETY: `module_name` non-null.
    let us = unsafe { module_name.read_unaligned() };
    if us.buffer.is_null() || us.length == 0 {
        return 0xC000_000D;
    }
    let words = usize::from(us.length / 2).min(260);
    let mut tmp = [0u16; 261];
    // SAFETY: `us.buffer` valid `words` unit UTF-16LE.
    unsafe {
        core::ptr::copy_nonoverlapping(us.buffer, tmp.as_mut_ptr(), words);
    }
    let h = crate::win32::kernel32::win64_load_library_w(tmp.as_ptr());
    if h == 0 {
        return 0xC000_0135; // STATUS_DLL_NOT_FOUND
    }
    // SAFETY: `module_handle_out` writable 8 byte.
    unsafe { module_handle_out.write_unaligned(h) };
    0
}

static LOADER_LOCK_OWNER: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static LOADER_LOCK_DEPTH: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static LOADER_LOCK_COOKIE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(1);

const LDR_LOCK_FLAG_TRY_ONLY: u32 = 0x0000_0002;
const LDR_LOCK_VALID_FLAGS: u32 = 0x0000_0003;
const LDR_DISPOSITION_LOCKED: u32 = 1;
const LDR_DISPOSITION_NOT_ACQUIRED: u32 = 2;

extern "win64" fn nt_ldr_lock_loader_lock(
    flags: u32,
    disposition: *mut u32,
    cookie_out: *mut usize,
) -> u32 {
    use core::sync::atomic::Ordering;
    if !disposition.is_null() {
        // SAFETY: `disposition` non-null dan writable 4 byte sesuai ABI Win64.
        unsafe { disposition.write_unaligned(0) };
    }
    if !cookie_out.is_null() {
        // SAFETY: `cookie_out` non-null dan writable `usize` sesuai ABI Win64.
        unsafe { cookie_out.write_unaligned(0) };
    }
    if (flags & !LDR_LOCK_VALID_FLAGS) != 0
        || cookie_out.is_null()
        || ((flags & LDR_LOCK_FLAG_TRY_ONLY) != 0 && disposition.is_null())
    {
        return 0xC000_000D; // STATUS_INVALID_PARAMETER
    }
    let tid = crate::platform::syscall::sys_gettid().max(1);
    loop {
        let cur = LOADER_LOCK_OWNER.load(Ordering::Acquire);
        if cur == tid {
            LOADER_LOCK_DEPTH.fetch_add(1, Ordering::Relaxed);
            break;
        }
        if cur == 0
            && LOADER_LOCK_OWNER
                .compare_exchange(0, tid, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
        {
            LOADER_LOCK_DEPTH.store(1, Ordering::Relaxed);
            break;
        }
        if (flags & LDR_LOCK_FLAG_TRY_ONLY) != 0 {
            if !disposition.is_null() {
                // SAFETY: `disposition` non-null dan writable.
                unsafe { disposition.write_unaligned(LDR_DISPOSITION_NOT_ACQUIRED) };
            }
            return 0;
        }
        let _ = crate::platform::syscall::sys_sched_yield();
    }
    let cookie = LOADER_LOCK_COOKIE.fetch_add(1, Ordering::Relaxed) | 0x4C44_0000;
    // SAFETY: `cookie_out` sudah diverifikasi non-null.
    unsafe { cookie_out.write_unaligned(cookie) };
    if !disposition.is_null() {
        // SAFETY: `disposition` non-null dan writable.
        unsafe { disposition.write_unaligned(LDR_DISPOSITION_LOCKED) };
    }
    0
}

extern "win64" fn nt_ldr_unlock_loader_lock(flags: u32, cookie: usize) -> u32 {
    use core::sync::atomic::Ordering;
    if cookie == 0 {
        return 0;
    }
    if (flags & !0x0000_0001) != 0 {
        return 0xC000_000D; // STATUS_INVALID_PARAMETER
    }
    let tid = crate::platform::syscall::sys_gettid().max(1);
    if LOADER_LOCK_OWNER.load(Ordering::Acquire) == tid {
        let prev = LOADER_LOCK_DEPTH.fetch_sub(1, Ordering::AcqRel);
        if prev <= 1 {
            LOADER_LOCK_DEPTH.store(0, Ordering::Relaxed);
            LOADER_LOCK_OWNER.store(0, Ordering::Release);
        }
    }
    0
}

extern "win64" fn nt_dbg_prompt(_prompt: *const u8, response: *mut u8, max_chars: u32) -> u32 {
    if !response.is_null() && max_chars > 0 {
        // SAFETY: `response` non-null dan memiliki kapasitas minimal 1 byte.
        unsafe { response.write(0) };
    }
    0
}

extern "win64" fn nt_rtl_set_last_error_from_ntstatus(status: u32) -> u32 {
    let dos = super::ntdll_rtl_nt_status_to_dos_error(status);
    super::ntdll_rtl_set_last_win32_error(dos);
    dos
}

extern "win64" fn nt_rtl_zero_memory(dst: *mut u8, len: usize) {
    if !dst.is_null() && len > 0 {
        // SAFETY: `dst` writable `len` byte.
        unsafe { core::ptr::write_bytes(dst, 0, len) };
    }
}

extern "win64" fn nt_rtl_fill_memory(dst: *mut u8, len: usize, val: u8) {
    if !dst.is_null() && len > 0 {
        // SAFETY: `dst` writable `len` byte.
        unsafe { core::ptr::write_bytes(dst, val, len) };
    }
}

extern "win64" fn nt_rtl_move_memory(dst: *mut u8, src: *const u8, len: usize) {
    if !dst.is_null() && !src.is_null() && len > 0 {
        // SAFETY: `src`/`dst` valid `len` byte.
        unsafe { core::ptr::copy(src, dst, len) };
    }
}

extern "win64" fn nt_rtl_compare_memory(a: *const u8, b: *const u8, len: usize) -> usize {
    if a.is_null() || b.is_null() {
        return 0;
    }
    let mut i = 0;
    while i < len {
        // SAFETY: `i < len`.
        if unsafe { a.add(i).read() != b.add(i).read() } {
            break;
        }
        i += 1;
    }
    i
}

extern "win64" fn nt_rtl_run_once_init(once: *mut usize) {
    if !once.is_null() {
        // SAFETY: `once` writable.
        unsafe { once.write(0) };
    }
}

extern "win64" fn nt_rtl_set_cs_spin(cs: *mut u8, spin: u32) -> u32 {
    if cs.is_null() {
        return 0;
    }
    // SAFETY: `CRITICAL_SECTION.SpinCount` at +0x20.
    unsafe {
        let p = cs.add(0x20).cast::<usize>();
        let old = p.read_unaligned();
        p.write_unaligned(usize::try_from(spin).unwrap_or(0));
        u32::try_from(old).unwrap_or(0)
    }
}

extern "win64" fn nt_rtl_query_unbiased_interrupt_time(out: *mut u64) -> u8 {
    if out.is_null() {
        return 0;
    }
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write_unaligned(0) };
    1
}

extern "win64" fn nt_rtl_encode_system_ptr(p: u64) -> u64 {
    p
}

extern "win64" fn nt_rtl_is_ec_code(_p: u64) -> u8 {
    0
}

extern "win64" fn nt_stub_zero() -> u32 {
    0
}

extern "win64" fn nt_stub_one() -> u32 {
    1
}

extern "win64" fn nt_stub_void() {}

#[repr(C)]
#[derive(Clone, Copy)]
struct ImageDelayloadDescriptor {
    attributes: u32,
    dll_name_rva: u32,
    module_handle_rva: u32,
    import_address_table_rva: u32,
    import_name_table_rva: u32,
    bound_import_address_table_rva: u32,
    unload_information_table_rva: u32,
    time_date_stamp: u32,
}

const _: () = assert!(core::mem::size_of::<ImageDelayloadDescriptor>() == 32);

/// ntdll_ldr_resolve_delay_loaded_api - Resolusi PE delay-load import selaras Wine `dlls/ntdll/loader.c`.
pub(crate) extern "win64" fn ntdll_ldr_resolve_delay_loaded_api(
    base: *const u8,
    desc: *const u8,
    dllhook: u64,
    syshook: u64,
    addr: *mut u64,
    _flags: u32,
) -> u64 {
    if base.is_null() || desc.is_null() || addr.is_null() {
        return 0;
    }
    // SAFETY: `desc` menunjuk `IMAGE_DELAYLOAD_DESCRIPTOR` 32 byte valid di dalam citra PE.
    let d = unsafe { desc.cast::<ImageDelayloadDescriptor>().read_unaligned() };
    let base_addr = base.addr();
    let phmod = core::ptr::with_exposed_provenance_mut::<u64>(
        base_addr.wrapping_add(usize::try_from(d.module_handle_rva).unwrap_or(0)),
    );
    let p_iat = core::ptr::with_exposed_provenance_mut::<u64>(
        base_addr.wrapping_add(usize::try_from(d.import_address_table_rva).unwrap_or(0)),
    );
    let p_int = core::ptr::with_exposed_provenance::<u64>(
        base_addr.wrapping_add(usize::try_from(d.import_name_table_rva).unwrap_or(0)),
    );
    let dll_name = core::ptr::with_exposed_provenance::<u8>(
        base_addr.wrapping_add(usize::try_from(d.dll_name_rva).unwrap_or(0)),
    );
    let byte_off = addr.addr().wrapping_sub(p_iat.addr());
    let idx = byte_off / 8;

    // SAFETY: `phmod` berada pada section data writable modul PE pemanggil.
    let mut hmod = unsafe { phmod.read_unaligned() };
    if hmod == 0 {
        hmod = crate::win32::kernel32::win64_load_library_a(dll_name);
        if hmod != 0 {
            // SAFETY: `phmod` writable 8 byte.
            unsafe { phmod.write_unaligned(hmod) };
        }
    }
    // SAFETY: `p_int[idx]` adalah entri `IMAGE_THUNK_DATA64` pada tabel INT delay-load.
    let thunk = unsafe { p_int.add(idx).read_unaligned() };
    let is_ordinal = (thunk & 0x8000_0000_0000_0000) != 0;
    let proc_param = if is_ordinal {
        core::ptr::with_exposed_provenance::<u8>(usize::try_from(thunk & 0xFFFF).unwrap_or(0))
    } else {
        core::ptr::with_exposed_provenance::<u8>(
            base_addr
                .wrapping_add(usize::try_from(thunk).unwrap_or(0))
                .wrapping_add(2),
        )
    };
    if hmod != 0 {
        let fp = crate::win32::kernel32::win64_get_proc_address(hmod, proc_param);
        if fp != 0 {
            // SAFETY: `p_iat[idx]` adalah slot IAT delay-load yang writable.
            unsafe { p_iat.add(idx).write_unaligned(fp) };
            return fp;
        }
    }
    if syshook != 0 && let Ok(sh_addr) = usize::try_from(syshook) {
        // SAFETY: `syshook` adalah fungsi callback kegagalan sistem ABI Win64 (`DelayLoadFailureHook`).
        let sh_fn: extern "win64" fn(*const u8, *const u8) -> u64 =
            unsafe { core::mem::transmute(core::ptr::with_exposed_provenance::<()>(sh_addr)) };
        return sh_fn(dll_name, proc_param);
    }
    let _ = dllhook;
    0
}

pub(crate) extern "win64" fn nt_vsnprintf(
    buffer: *mut u8,
    count: usize,
    format: *const u8,
    arg_list: *const u64,
) -> i32 {
    crate::win32::msvcrt::ucrt::ucrt_stdio_common_vsprintf(
        0,
        buffer,
        u64::try_from(count).unwrap_or(0),
        format,
        core::ptr::null(),
        arg_list,
    )
}

pub(crate) extern "win64" fn nt_vsnwprintf(
    buffer: *mut u16,
    count: usize,
    format: *const u16,
    arg_list: *const u64,
) -> i32 {
    crate::win32::msvcrt::ucrt_ext::ext_stdio_common_vswprintf_s(
        0,
        buffer,
        u64::try_from(count).unwrap_or(0),
        format,
        core::ptr::null(),
        arg_list,
    )
}

extern "win64" fn nt_wine_dbg_get_channel_flags(_channel: *mut u8) -> u8 {
    0
}

extern "win64" fn nt_wine_dbg_strdup(_s: *const u8) -> *const u8 {
    c"".as_ptr().cast::<u8>()
}

extern "win64" fn nt_wine_dbg_output(s: *const u8) -> i32 {
    super::sync_io::ntdll_wine_dbg_output(s)
}

extern "win64" fn nt_wine_dbg_header(_cls: i32, _channel: *mut u8, _func: *const u8) -> i32 {
    -1
}

extern "win64" fn nt_noop_chkstk() {}

extern "win64" fn nt_rtl_is_cs_locked_by_thread(cs: *const u8) -> u8 {
    if cs.is_null() {
        return 0;
    }
    // SAFETY: `RTL_CRITICAL_SECTION.OwningThread` berada pada offset +0x18 (8 byte).
    let owner = unsafe { cs.add(0x18).cast::<usize>().read_unaligned() };
    let tid = usize::try_from(crate::platform::syscall::sys_gettid()).unwrap_or(0);
    u8::from(owner != 0 && owner == tid)
}

extern "win64" fn nt_rtl_wait_on_address(
    address: *const u8,
    compare_address: *const u8,
    address_size: usize,
    timeout: *const i64,
) -> u32 {
    let ms = if timeout.is_null() {
        u32::MAX
    } else {
        // SAFETY: `timeout` menunjuk `LARGE_INTEGER` 8 byte valid bila non-null.
        let raw = unsafe { timeout.read_unaligned() };
        if raw == 0 {
            0
        } else if raw < 0 {
            let rel_100ns = raw.unsigned_abs();
            u32::try_from(rel_100ns / 10_000).unwrap_or(u32::MAX)
        } else {
            1
        }
    };
    let ok = crate::win32::kernel32::sync::k32_wait_on_address(
        address,
        compare_address,
        address_size,
        ms,
    );
    if ok != 0 {
        0 // STATUS_SUCCESS
    } else {
        0x0000_0102 // STATUS_TIMEOUT
    }
}

extern "win64" fn nt_rtl_utf8_to_unicode_n(
    dst: *mut u16,
    dst_bytes: u32,
    res_bytes: *mut u32,
    src: *const u8,
    src_bytes: u32,
) -> u32 {
    if res_bytes.is_null() || (src.is_null() && src_bytes != 0) {
        return 0xC000_000D; // STATUS_INVALID_PARAMETER
    }
    let slice = if src_bytes == 0 {
        &[][..]
    } else {
        // SAFETY: Pemanggil menjamin `src` readable sepanjang `src_bytes`.
        unsafe { core::slice::from_raw_parts(src, usize::try_from(src_bytes).unwrap_or(0)) }
    };
    let mut total_units = 0usize;
    let max_units = usize::try_from(dst_bytes / 2).unwrap_or(0);
    let mut truncated = false;
    let mut emit_unit = |u: u16| {
        if !dst.is_null() {
            if total_units < max_units {
                // SAFETY: `total_units < max_units` berada dalam kapasitas `dst_bytes`.
                unsafe { dst.add(total_units).write_unaligned(u) };
            } else {
                truncated = true;
            }
        }
        total_units += 1;
    };
    if let Ok(text) = core::str::from_utf8(slice) {
        for ch in text.chars() {
            let mut buf = [0u16; 2];
            for &u in ch.encode_utf16(&mut buf).iter() {
                emit_unit(u);
            }
        }
    } else {
        for &b in slice {
            emit_unit(u16::from(b));
        }
    }
    let written = if dst.is_null() {
        total_units
    } else {
        total_units.min(max_units)
    };
    // SAFETY: `res_bytes` telah diverifikasi non-null.
    unsafe {
        res_bytes.write_unaligned(u32::try_from(written.saturating_mul(2)).unwrap_or(u32::MAX));
    }
    if truncated {
        0x8000_0005 // STATUS_BUFFER_OVERFLOW
    } else {
        0 // STATUS_SUCCESS
    }
}

pub(crate) fn resolve_extra_ntdll_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "LdrLoadDll" => (nt_ldr_load_dll as *const ()).addr(),
        "LdrLockLoaderLock" => (nt_ldr_lock_loader_lock as *const ()).addr(),
        "LdrUnlockLoaderLock" => (nt_ldr_unlock_loader_lock as *const ()).addr(),
        "DbgPrompt" => (nt_dbg_prompt as *const ()).addr(),
        "LdrResolveDelayLoadedAPI" => (ntdll_ldr_resolve_delay_loaded_api as *const ()).addr(),
        "NtGetTickCount" | "ZwGetTickCount" => {
            (crate::win32::kernel32::k32_get_tick_count as *const ()).addr()
        }
        "RtlAreLongPathsEnabled" => (nt_stub_one as *const ()).addr(),
        "_vsnprintf" | "vsnprintf" => (nt_vsnprintf as *const ()).addr(),
        "_vsnwprintf" | "vsnwprintf" => (nt_vsnwprintf as *const ()).addr(),
        "__wine_dbg_get_channel_flags" => (nt_wine_dbg_get_channel_flags as *const ()).addr(),
        "__wine_dbg_strdup" => (nt_wine_dbg_strdup as *const ()).addr(),
        "__wine_dbg_output" => (nt_wine_dbg_output as *const ()).addr(),
        "__wine_dbg_header" => (nt_wine_dbg_header as *const ()).addr(),
        "RtlIsCriticalSectionLockedByThread" => (nt_rtl_is_cs_locked_by_thread as *const ()).addr(),
        "RtlWaitOnAddress" => (nt_rtl_wait_on_address as *const ()).addr(),
        "RtlUTF8ToUnicodeN" => (nt_rtl_utf8_to_unicode_n as *const ()).addr(),
        "RtlAddFunctionTable" => {
            return crate::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name(
                "RtlAddFunctionTable",
            ));
        }
        "RtlDeleteFunctionTable" => {
            return crate::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name(
                "RtlDeleteFunctionTable",
            ));
        }
        "RtlInitializeGenericTableAvl"
        | "RtlInsertElementGenericTableAvl"
        | "RtlLookupElementGenericTableAvl"
        | "RtlDeleteElementGenericTableAvl"
        | "RtlEnumerateGenericTableWithoutSplayingAvl"
        | "RtlNumberGenericTableElementsAvl" => (nt_stub_zero as *const ()).addr(),
        "RtlSetLastWin32ErrorAndNtStatusFromNtStatus" => {
            (nt_rtl_set_last_error_from_ntstatus as *const ()).addr()
        }
        "RtlZeroMemory" => (nt_rtl_zero_memory as *const ()).addr(),
        "RtlFillMemory" => (nt_rtl_fill_memory as *const ()).addr(),
        "RtlMoveMemory" | "RtlCopyMemory" | "RtlCopyMemoryNonTemporal" => {
            (nt_rtl_move_memory as *const ()).addr()
        }
        "RtlCompareMemory" => (nt_rtl_compare_memory as *const ()).addr(),
        "RtlRunOnceInitialize" => (nt_rtl_run_once_init as *const ()).addr(),
        "RtlSetCriticalSectionSpinCount" => (nt_rtl_set_cs_spin as *const ()).addr(),
        "RtlQueryUnbiasedInterruptTime" => (nt_rtl_query_unbiased_interrupt_time as *const ()).addr(),
        "RtlEncodeSystemPointer" | "RtlDecodeSystemPointer" => {
            (nt_rtl_encode_system_ptr as *const ()).addr()
        }
        "RtlIsEcCode" => (nt_rtl_is_ec_code as *const ()).addr(),
        "RtlAddVectoredContinueHandler" => {
            return crate::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name(
                "AddVectoredContinueHandler",
            ));
        }
        "RtlRemoveVectoredContinueHandler" => {
            return crate::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name(
                "RemoveVectoredContinueHandler",
            ));
        }
        "RtlTryAcquireSRWLockShared" => {
            return crate::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name(
                "TryAcquireSRWLockShared",
            ));
        }
        "RtlWakeAddressAll" => {
            return crate::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name(
                "WakeByAddressAll",
            ));
        }
        "RtlWakeAddressSingle" => {
            return crate::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name(
                "WakeByAddressSingle",
            ));
        }
        "RtlGetCurrentProcessorNumberEx" => {
            return crate::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name(
                "GetCurrentProcessorNumberEx",
            ));
        }
        "__chkstk" => (nt_noop_chkstk as *const ()).addr(),
        "EtwEventEnabled" | "EtwEventProviderEnabled" => (nt_stub_zero as *const ()).addr(),
        "TpIsTimerSet" => (nt_stub_zero as *const ()).addr(),
        "RtlInterlockedPushListSList"
        | "RtlInterlockedPushListSListEx"
        | "RtlRaiseStatus"
        | "RtlDosPathNameToNtPathName_U"
        | "TpCallbackLeaveCriticalSectionOnCompletion"
        | "TpCallbackReleaseMutexOnCompletion"
        | "TpCallbackReleaseSemaphoreOnCompletion"
        | "TpCallbackSetEventOnCompletion"
        | "TpCallbackUnloadDllOnCompletion"
        | "TpCancelAsyncIoOperation"
        | "TpDisassociateCallback"
        | "TpPostWork"
        | "TpReleaseCleanupGroup"
        | "TpReleaseCleanupGroupMembers"
        | "TpReleaseIoCompletion"
        | "TpReleasePool"
        | "TpReleaseTimer"
        | "TpReleaseWait"
        | "TpReleaseWork"
        | "TpSetPoolMaxThreads"
        | "TpSetPoolMinThreads"
        | "TpSetTimer"
        | "TpSetWait"
        | "TpStartAsyncIoOperation"
        | "TpWaitForIoCompletion"
        | "TpWaitForTimer"
        | "TpWaitForWait"
        | "TpWaitForWork"
        | "EtwEventActivityIdControl"
        | "EtwEventRegister"
        | "EtwEventSetInformation"
        | "EtwEventUnregister"
        | "EtwEventWrite"
        | "EtwEventWriteEx"
        | "EtwEventWriteString"
        | "EtwEventWriteTransfer"
        | "EtwGetTraceEnableFlags"
        | "EtwGetTraceEnableLevel"
        | "EtwGetTraceLoggerHandle"
        | "EtwLogTraceEvent"
        | "EtwRegisterTraceGuidsA"
        | "EtwRegisterTraceGuidsW"
        | "EtwTraceMessage"
        | "EtwTraceMessageVa"
        | "EtwUnregisterTraceGuids"
        | "A_SHAFinal"
        | "A_SHAInit"
        | "A_SHAUpdate"
        | "MD4Final"
        | "MD4Init"
        | "MD4Update"
        | "MD5Final"
        | "MD5Init"
        | "MD5Update"
        | "NtdllDefWindowProc_A"
        | "NtdllDefWindowProc_W"
        | "NtdllDialogWndProc_A"
        | "NtdllDialogWndProc_W"
        | "_local_unwind" => (nt_stub_zero as *const ()).addr(),
        _ => return None,
    };
    let _ = nt_stub_one;
    let _ = nt_stub_void;
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

use super::{
    GROWABLE_FUNCTION_TABLES, GrowableFunctionTableRecord, NEXT_GROWABLE_FT_HANDLE,
    STATUS_SUCCESS,
};
use crate::win32::kernel32::trace_named_call;
use core::sync::atomic::Ordering;

pub(crate) extern "win64" fn ntdll_rtl_add_growable_function_table(
    dynamic_table_out: *mut u64,
    function_table: *const u8,
    entry_count: u32,
    max_entry_count: u32,
    range_base: u64,
    range_end: u64,
) -> u32 {
    const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
    if dynamic_table_out.is_null()
        || function_table.is_null()
        || max_entry_count == 0
        || entry_count > max_entry_count
        || range_end <= range_base
    {
        trace_named_call(
            "ntdll.dll",
            "RtlAddGrowableFunctionTable",
            u64::from(STATUS_INVALID_PARAMETER),
        );
        return STATUS_INVALID_PARAMETER;
    }
    let handle = NEXT_GROWABLE_FT_HANDLE.fetch_add(1, Ordering::Relaxed);
    GROWABLE_FUNCTION_TABLES
        .lock()
        .push(GrowableFunctionTableRecord {
            handle,
            entry_count,
            max_entry_count,
        });
    // SAFETY: `dynamic_table_out` telah diverifikasi non-null 8 byte writable.
    unsafe { dynamic_table_out.write(handle) };
    trace_named_call(
        "ntdll.dll",
        "RtlAddGrowableFunctionTable",
        u64::from(STATUS_SUCCESS),
    );
    STATUS_SUCCESS
}

pub(crate) extern "win64" fn ntdll_rtl_grow_function_table(
    dynamic_table: u64,
    new_entry_count: u32,
) {
    let mut guard = GROWABLE_FUNCTION_TABLES.lock();
    if let Some(rec) = guard.iter_mut().find(|r| r.handle == dynamic_table) {
        let clamped = new_entry_count.min(rec.max_entry_count);
        if clamped > rec.entry_count {
            rec.entry_count = clamped;
        }
    }
    trace_named_call("ntdll.dll", "RtlGrowFunctionTable", 0);
}

pub(crate) extern "win64" fn ntdll_rtl_delete_growable_function_table(dynamic_table: u64) {
    GROWABLE_FUNCTION_TABLES
        .lock()
        .retain(|r| r.handle != dynamic_table);
    trace_named_call("ntdll.dll", "RtlDeleteGrowableFunctionTable", 0);
}
