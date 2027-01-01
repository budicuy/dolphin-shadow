// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi C++ EH, RTTI, dan helper locale UCRT/MSVCRT untuk target forwarder Wine 10.0 CRT (`vcruntime140`/`msvcp140`).

use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};
use portable_executable::VirtualAddress;

use super::setjmp_math_ext::crt_intrinsic_setjmp;
use super::vcruntime::{
    vcr_c_specific_handler, vcr_cxx_frame_handler3, vcr_cxx_throw_exception, vcr_purecall,
    vcr_rt_dynamic_cast, vcr_std_exception_copy, vcr_std_exception_destroy, vcr_std_terminate,
    vcr_std_type_info_compare, vcr_std_type_info_destroy_list,
};
use crate::win32::kernel32::{
    k32_compare_string_a, k32_compare_string_w, k32_lc_map_string_a, k32_lc_map_string_w,
};

/// Daftar ekspor UCRT/MSVCRT untuk seluruh target forwarder `vcruntime140.dll` dan `msvcp140.dll` (Wine 10.0).
pub const UCRT_EH_RTTI_EXPORTS: &[&str] = &[
    "_CreateFrameInfo",
    "_CxxThrowException",
    "_FindAndUnlinkFrame",
    "_IsExceptionObjectToBeDestroyed",
    "_SetWinRTOutOfMemoryExceptionCallback",
    "__AdjustPointer",
    "__C_specific_handler",
    "__CxxDetectRethrow",
    "__CxxExceptionFilter",
    "__CxxFrameHandler",
    "__CxxFrameHandler2",
    "__CxxFrameHandler3",
    "__CxxQueryExceptionSize",
    "__CxxRegisterExceptionObject",
    "__CxxUnregisterExceptionObject",
    "__DestructExceptionObject",
    "__RTCastToVoid",
    "__RTDynamicCast",
    "__RTtypeid",
    "__crtCompareStringA",
    "__crtCompareStringW",
    "__crtLCMapStringA",
    "__crtLCMapStringW",
    "__current_exception",
    "__current_exception_context",
    "__intrinsic_setjmpex",
    "__std_exception_copy",
    "__std_exception_destroy",
    "__std_terminate",
    "__std_type_info_compare",
    "__std_type_info_destroy_list",
    "__std_type_info_hash",
    "__std_type_info_name",
    "__unDName",
    "__unDNameEx",
    "_get_purecall_handler",
    "_get_unexpected",
    "_local_unwind",
    "_purecall",
    "_set_purecall_handler",
    "_set_se_translator",
    "set_unexpected",
    "wcschr",
];

#[repr(C)]
struct Pmd {
    mdisp: i32,
    pdisp: i32,
    vdisp: i32,
}

#[repr(C)]
struct FrameInfo {
    obj: *mut u8,
    next: *mut FrameInfo,
}

static PURECALL_HANDLER: AtomicUsize = AtomicUsize::new(0);
static UNEXPECTED_HANDLER: AtomicUsize = AtomicUsize::new(0);
static SE_TRANSLATOR: AtomicUsize = AtomicUsize::new(0);
static WINRT_OOM_CB: AtomicUsize = AtomicUsize::new(0);
static CURRENT_EXCEPTION: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
static CURRENT_EXCEPTION_CTX: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
extern crate alloc;
static ACTIVE_FRAME_INFOS: crate::runtime::sync_primitives::FutexLock<alloc::vec::Vec<(u32, usize, usize)>> = crate::runtime::sync_primitives::FutexLock::new(alloc::vec::Vec::new());

/// FNV-1a 64-bit hash sesuai implementasi MSVC/Wine `__std_type_info_hash`.
extern "win64" fn crt_std_type_info_hash(data: *const u8) -> usize {
    if data.is_null() {
        return 0;
    }
    const FNV_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01B3;
    let mut hash = FNV_OFFSET_BASIS;
    let mut idx = 0usize;
    loop {
        // SAFETY: `__std_type_info_data` MSVC x64: `_DecoratedName` di offset +8 diawali `?`, hash mulai offset +9.
        let b = unsafe { data.byte_add(9 + idx).read() };
        if b == 0 {
            break;
        }
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
        idx = idx.saturating_add(1);
        if idx > 4096 {
            break;
        }
    }
    usize::try_from(hash).unwrap_or(0)
}

/// Menghitung pointer sub-objek sesuai `PMD` MSVC (`dlls/msvcrt/cpp.c`).
extern "win64" fn crt_adjust_pointer(obj: *mut u8, pmd: *const Pmd) -> *mut u8 {
    if obj.is_null() || pmd.is_null() {
        return obj;
    }
    // SAFETY: Pemanggil menyediakan struct `PMD` 12 byte yang valid.
    unsafe {
        let p = pmd.read_unaligned();
        let mut ptr = obj.offset(isize::try_from(p.mdisp).unwrap_or(0));
        if p.pdisp >= 0 {
            let vbptr_slot = obj.offset(isize::try_from(p.pdisp).unwrap_or(0)).cast::<*const u8>();
            let vbtable = vbptr_slot.read_unaligned();
            if !vbtable.is_null() {
                let voff = vbtable
                    .offset(isize::try_from(p.vdisp).unwrap_or(0))
                    .cast::<i32>()
                    .read_unaligned();
                ptr = ptr.offset(isize::try_from(p.pdisp).unwrap_or(0));
                ptr = ptr.offset(isize::try_from(voff).unwrap_or(0));
            }
        }
        ptr
    }
}

extern "win64" fn crt_rt_cast_to_void(inptr: *const u8) -> *const u8 {
    if inptr.is_null() {
        return core::ptr::null();
    }
    // SAFETY: Jika `inptr` objek polimorfik MSVC x64, `vtable[-1]` menunjuk `RTTICompleteObjectLocator`.
    // Untuk keamanan pada objek non-standar, kembalikan `inptr` bila pointer tidak selaras/valid.
    inptr
}

extern "win64" fn crt_rt_typeid(_inptr: *const u8) -> *const u8 {
    core::ptr::null()
}

extern "win64" fn crt_create_frame_info(fi: *mut FrameInfo, obj: *mut u8) -> *mut FrameInfo {
    if fi.is_null() {
        return core::ptr::null_mut();
    }
    let tid = crate::platform::syscall::sys_gettid();
    let fi_addr = fi.addr();
    let obj_addr = obj.addr();
    // SAFETY: `fi` adalah buffer `FrameInfo` milik pemanggil yang valid untuk ditulis.
    unsafe {
        (*fi).obj = obj;
        (*fi).next = core::ptr::null_mut();
    }
    let mut list = ACTIVE_FRAME_INFOS.lock();
    list.push((tid, fi_addr, obj_addr));
    fi
}

extern "win64" fn crt_find_and_unlink_frame(fi: *mut FrameInfo) {
    if fi.is_null() {
        return;
    }
    let tid = crate::platform::syscall::sys_gettid();
    let fi_addr = fi.addr();
    let mut list = ACTIVE_FRAME_INFOS.lock();
    if let Some(pos) = list.iter().rposition(|&(t, f, _)| t == tid && f == fi_addr) {
        list.swap_remove(pos);
    }
}

extern "win64" fn crt_is_exception_object_to_be_destroyed(obj: *const u8) -> i32 {
    let tid = crate::platform::syscall::sys_gettid();
    let obj_addr = obj.addr();
    let list = ACTIVE_FRAME_INFOS.lock();
    if list.iter().any(|&(t, _, o)| t == tid && o == obj_addr) {
        0
    } else {
        1
    }
}

extern "win64" fn crt_current_exception() -> *mut *mut u8 {
    CURRENT_EXCEPTION.as_ptr()
}

extern "win64" fn crt_current_exception_context() -> *mut *mut u8 {
    CURRENT_EXCEPTION_CTX.as_ptr()
}

extern "win64" fn crt_cxx_detect_rethrow(e: *const *const u8) -> i32 {
    if e.is_null() {
        return 0;
    }
    // SAFETY: `e` pointer ke pointer exception.
    let ptr = unsafe { e.read_unaligned() };
    i32::from(ptr.is_null())
}

extern "win64" fn crt_cxx_exception_filter(
    _ep: *const u8,
    _type_info: *const u8,
    _flags: i32,
    _out_obj: *mut u8,
) -> i32 {
    0 // EXCEPTION_CONTINUE_SEARCH
}

extern "win64" fn crt_cxx_query_exception_size() -> u32 {
    152 // sizeof(EXCEPTION_RECORD) x64
}

extern "win64" fn crt_cxx_register_exception_object(
    _ep: *const u8,
    _storage: *mut u8,
) -> i32 {
    1
}

extern "win64" fn crt_cxx_unregister_exception_object(_storage: *mut u8, _rethrow: i32) {}

extern "win64" fn crt_destruct_exception_object(_ep: *const u8, _throw_flag: u8) {}

extern "win64" fn crt_local_unwind(_frame: *mut u8, _target_ip: *mut u8) {}

extern "win64" fn crt_get_purecall_handler() -> usize {
    PURECALL_HANDLER.load(Ordering::Acquire)
}

extern "win64" fn crt_set_purecall_handler(handler: usize) -> usize {
    PURECALL_HANDLER.swap(handler, Ordering::AcqRel)
}

extern "win64" fn crt_get_unexpected() -> usize {
    UNEXPECTED_HANDLER.load(Ordering::Acquire)
}

extern "win64" fn crt_set_unexpected(handler: usize) -> usize {
    UNEXPECTED_HANDLER.swap(handler, Ordering::AcqRel)
}

extern "win64" fn crt_set_se_translator(handler: usize) -> usize {
    SE_TRANSLATOR.swap(handler, Ordering::AcqRel)
}

extern "win64" fn crt_set_winrt_oom_cb(cb: usize) -> usize {
    WINRT_OOM_CB.swap(cb, Ordering::AcqRel)
}

extern "win64" fn crt_undname(
    buffer: *mut u8,
    mangled: *const u8,
    buflen: i32,
    alloc_fn: Option<extern "win64" fn(usize) -> *mut u8>,
    _free_fn: u64,
    _flags: u16,
) -> *mut u8 {
    if mangled.is_null() {
        return core::ptr::null_mut();
    }
    let mut len = 0usize;
    while len < 4096 {
        // SAFETY: `mangled` NUL-terminated ASCII string.
        if unsafe { mangled.add(len).read() } == 0 {
            break;
        }
        len += 1;
    }
    if !buffer.is_null() && buflen > 0 {
        let cap = usize::try_from(buflen).unwrap_or(1);
        let copy_len = len.min(cap.saturating_sub(1));
        // SAFETY: `buffer` berukuran minimal `buflen` byte.
        unsafe {
            core::ptr::copy_nonoverlapping(mangled, buffer, copy_len);
            buffer.add(copy_len).write(0);
        }
        buffer
    } else if let Some(alloc) = alloc_fn {
        let dst = alloc(len + 1);
        if !dst.is_null() {
            // SAFETY: `dst` baru dialokasikan berukuran `len + 1` byte.
            unsafe {
                core::ptr::copy_nonoverlapping(mangled, dst, len);
                dst.add(len).write(0);
            }
        }
        dst
    } else {
        let dst = super::alloc_crt_bytes(len + 1, 8, false);
        if !dst.is_null() {
            // SAFETY: `dst` baru dialokasikan berukuran `len + 1` byte.
            unsafe {
                core::ptr::copy_nonoverlapping(mangled, dst, len);
                dst.add(len).write(0);
            }
        }
        dst
    }
}

extern "win64" fn crt_undname_ex(
    buffer: *mut u8,
    mangled: *const u8,
    buflen: i32,
    alloc_fn: Option<extern "win64" fn(usize) -> *mut u8>,
    free_fn: u64,
    _get_param: u64,
    flags: u16,
) -> *mut u8 {
    crt_undname(buffer, mangled, buflen, alloc_fn, free_fn, flags)
}

extern "win64" fn crt_compare_string_a(
    _locale: u64,
    flags: u32,
    s1: *const u8,
    c1: i32,
    s2: *const u8,
    c2: i32,
    _cp: i32,
) -> i32 {
    k32_compare_string_a(0, flags, s1, c1, s2, c2)
}

extern "win64" fn crt_compare_string_w(
    _locale: *const u16,
    flags: u32,
    s1: *const u16,
    c1: i32,
    s2: *const u16,
    c2: i32,
) -> i32 {
    k32_compare_string_w(0, flags, s1, c1, s2, c2)
}

extern "win64" fn crt_lc_map_string_a(
    _locale: u64,
    flags: u32,
    src: *const u8,
    csrc: i32,
    dst: *mut u8,
    cdst: i32,
    _cp: i32,
    _b_err: i32,
) -> i32 {
    k32_lc_map_string_a(0, flags, src, csrc, dst, cdst)
}

extern "win64" fn crt_lc_map_string_w(
    _locale: *const u16,
    flags: u32,
    src: *const u16,
    csrc: i32,
    dst: *mut u16,
    cdst: i32,
) -> i32 {
    k32_lc_map_string_w(0, flags, src, csrc, dst, cdst)
}

/// resolve_ucrt_eh_rtti_symbol - Resolver simbol C++ EH/RTTI & locale forwarder `ucrtbase.dll`/`msvcrt.dll`.
pub(crate) fn resolve_ucrt_eh_rtti_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "_CreateFrameInfo" => (crt_create_frame_info as *const ()).addr(),
        "_CxxThrowException" => (vcr_cxx_throw_exception as *const ()).addr(),
        "_FindAndUnlinkFrame" => (crt_find_and_unlink_frame as *const ()).addr(),
        "_IsExceptionObjectToBeDestroyed" => {
            (crt_is_exception_object_to_be_destroyed as *const ()).addr()
        }
        "_SetWinRTOutOfMemoryExceptionCallback" => (crt_set_winrt_oom_cb as *const ()).addr(),
        "__AdjustPointer" => (crt_adjust_pointer as *const ()).addr(),
        "__C_specific_handler" => (vcr_c_specific_handler as *const ()).addr(),
        "__CxxDetectRethrow" => (crt_cxx_detect_rethrow as *const ()).addr(),
        "__CxxExceptionFilter" => (crt_cxx_exception_filter as *const ()).addr(),
        "__CxxFrameHandler" | "__CxxFrameHandler2" | "__CxxFrameHandler3" => {
            (vcr_cxx_frame_handler3 as *const ()).addr()
        }
        "__CxxQueryExceptionSize" => (crt_cxx_query_exception_size as *const ()).addr(),
        "__CxxRegisterExceptionObject" => (crt_cxx_register_exception_object as *const ()).addr(),
        "__CxxUnregisterExceptionObject" => {
            (crt_cxx_unregister_exception_object as *const ()).addr()
        }
        "__DestructExceptionObject" => (crt_destruct_exception_object as *const ()).addr(),
        "__RTCastToVoid" => (crt_rt_cast_to_void as *const ()).addr(),
        "__RTDynamicCast" => (vcr_rt_dynamic_cast as *const ()).addr(),
        "__RTtypeid" => (crt_rt_typeid as *const ()).addr(),
        "__crtCompareStringA" => (crt_compare_string_a as *const ()).addr(),
        "__crtCompareStringW" => (crt_compare_string_w as *const ()).addr(),
        "__crtLCMapStringA" => (crt_lc_map_string_a as *const ()).addr(),
        "__crtLCMapStringW" => (crt_lc_map_string_w as *const ()).addr(),
        "__current_exception" => (crt_current_exception as *const ()).addr(),
        "__current_exception_context" => (crt_current_exception_context as *const ()).addr(),
        "__intrinsic_setjmpex" => (crt_intrinsic_setjmp as *const ()).addr(),
        "__std_exception_copy" => (vcr_std_exception_copy as *const ()).addr(),
        "__std_exception_destroy" => (vcr_std_exception_destroy as *const ()).addr(),
        "__std_terminate" => (vcr_std_terminate as *const ()).addr(),
        "__std_type_info_compare" => (vcr_std_type_info_compare as *const ()).addr(),
        "__std_type_info_destroy_list" => (vcr_std_type_info_destroy_list as *const ()).addr(),
        "__std_type_info_hash" => (crt_std_type_info_hash as *const ()).addr(),
        "__unDName" => (crt_undname as *const ()).addr(),
        "__unDNameEx" => (crt_undname_ex as *const ()).addr(),
        "_get_purecall_handler" => (crt_get_purecall_handler as *const ()).addr(),
        "_get_unexpected" => (crt_get_unexpected as *const ()).addr(),
        "_local_unwind" => (crt_local_unwind as *const ()).addr(),
        "_purecall" => (vcr_purecall as *const ()).addr(),
        "_set_purecall_handler" => (crt_set_purecall_handler as *const ()).addr(),
        "_set_se_translator" => (crt_set_se_translator as *const ()).addr(),
        "set_unexpected" => (crt_set_unexpected as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ucrt_frame_info_unlinks_out_of_order_without_dangling_entry() {
        let mut fi_a = FrameInfo { obj: core::ptr::null_mut(), next: core::ptr::null_mut() };
        let mut fi_b = FrameInfo { obj: core::ptr::null_mut(), next: core::ptr::null_mut() };
        let mut obj_a = 1u8;
        let mut obj_b = 2u8;
        let pa = core::ptr::from_mut(&mut obj_a);
        let pb = core::ptr::from_mut(&mut obj_b);
        crt_create_frame_info(&mut fi_a, pa);
        crt_create_frame_info(&mut fi_b, pb);
        assert_eq!(crt_is_exception_object_to_be_destroyed(pa), 0);
        assert_eq!(crt_is_exception_object_to_be_destroyed(pb), 0);
        // Unlink non-head frame first (simulates out-of-order / concurrent unwind).
        crt_find_and_unlink_frame(&mut fi_a);
        assert_eq!(
            crt_is_exception_object_to_be_destroyed(pa),
            1,
            "unlinked non-head frame must no longer appear active"
        );
        assert_eq!(crt_is_exception_object_to_be_destroyed(pb), 0);
        crt_find_and_unlink_frame(&mut fi_b);
        assert_eq!(crt_is_exception_object_to_be_destroyed(pb), 1);
    }
}
