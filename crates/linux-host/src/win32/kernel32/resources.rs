// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi Win32 Resource API (`FindResource*`, `LoadResource`, `LockResource`, `SizeofResource`)
//! serta helper runtime/bootstrapper (`GetCurrentThreadStackLimits`, `CancelSynchronousIo`, `K32EnumDeviceDrivers*`).

use portable_executable::{
    ImageResourceDataEntry, RelativeVirtualAddress, ResourceId, find_resource_in_mapped_image,
};
use smallvec::SmallVec;
use windows_runtime::core::nt_types::{ModuleHandle, Win32Error};

use super::{set_current_last_error, trace_named_call, with_active_runtime};

const ERROR_RESOURCE_DATA_NOT_FOUND: u32 = 1812;
const ERROR_RESOURCE_TYPE_NOT_FOUND: u32 = 1813;
const ERROR_NOT_FOUND: u32 = 1168;

fn read_utf16_z(ptr: *const u16) -> Option<SmallVec<[u16; 64]>> {
    if ptr.is_null() {
        return None;
    }
    let mut out = SmallVec::<[u16; 64]>::new();
    for i in 0..1024usize {
        // SAFETY: String UTF-16LE null-terminated dari pemanggil Win32.
        let u = unsafe { ptr.add(i).read_unaligned() };
        if u == 0 {
            return Some(out);
        }
        out.push(u);
    }
    Some(out)
}

fn read_ansi_as_utf16(ptr: *const u8) -> Option<SmallVec<[u16; 64]>> {
    if ptr.is_null() {
        return None;
    }
    let mut out = SmallVec::<[u16; 64]>::new();
    for i in 0..1024usize {
        // SAFETY: String C ASCII/ANSI null-terminated dari pemanggil Win32.
        let b = unsafe { ptr.add(i).read() };
        if b == 0 {
            return Some(out);
        }
        out.push(u16::from(b));
    }
    Some(out)
}

fn parse_res_id_w<'a>(raw: *const u16, scratch: &'a mut SmallVec<[u16; 64]>) -> Option<ResourceId<'a>> {
    let addr = raw.addr();
    if addr == 0 {
        return None;
    }
    if addr < 0x10000 {
        return Some(ResourceId::Id(u16::try_from(addr).ok()?));
    }
    *scratch = read_utf16_z(raw)?;
    Some(ResourceId::Name(scratch.as_slice()))
}

fn parse_res_id_a<'a>(raw: *const u8, scratch: &'a mut SmallVec<[u16; 64]>) -> Option<ResourceId<'a>> {
    let addr = raw.addr();
    if addr == 0 {
        return None;
    }
    if addr < 0x10000 {
        return Some(ResourceId::Id(u16::try_from(addr).ok()?));
    }
    *scratch = read_ansi_as_utf16(raw)?;
    Some(ResourceId::Name(scratch.as_slice()))
}

fn find_resource_common(
    module: u64,
    res_type: ResourceId<'_>,
    res_name: ResourceId<'_>,
    language: u16,
) -> u64 {
    let found = with_active_runtime(|state| {
        let target_h = if module == 0 {
            state.main_module
        } else {
            ModuleHandle(module)
        };
        let (base_ptr, image_size, rsrc_rva, rsrc_size) =
            state.module_loader.image_resource_dir(target_h)?;
        // SAFETY: `base_ptr..base_ptr+image_size` adalah image PE terpetakan selama modul termuat.
        let image = unsafe { core::slice::from_raw_parts(base_ptr.as_ptr(), image_size) };
        let loc = find_resource_in_mapped_image(
            image,
            rsrc_rva,
            rsrc_size,
            res_type,
            res_name,
            language,
        )
        .ok()?;
        let data_entry_rva = rsrc_rva.as_u32().checked_add(loc.data_entry_offset)?;
        let data_entry_va = base_ptr.as_ptr().addr().checked_add(usize::try_from(data_entry_rva).ok()?)?;
        u64::try_from(data_entry_va).ok()
    })
    .flatten();
    match found {
        Some(va) => va,
        None => {
            set_current_last_error(ERROR_RESOURCE_TYPE_NOT_FOUND);
            0
        }
    }
}

pub(crate) extern "win64" fn k32_find_resource_ex_w(
    module: u64,
    res_type: *const u16,
    res_name: *const u16,
    language: u16,
) -> u64 {
    let mut type_buf = SmallVec::<[u16; 64]>::new();
    let mut name_buf = SmallVec::<[u16; 64]>::new();
    let (Some(tid), Some(nid)) = (
        parse_res_id_w(res_type, &mut type_buf),
        parse_res_id_w(res_name, &mut name_buf),
    ) else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "FindResourceExW", 0);
        return 0;
    };
    let ret = find_resource_common(module, tid, nid, language);
    trace_named_call("kernel32.dll", "FindResourceExW", ret);
    ret
}

pub(crate) extern "win64" fn k32_find_resource_w(
    module: u64,
    res_name: *const u16,
    res_type: *const u16,
) -> u64 {
    let ret = k32_find_resource_ex_w(module, res_type, res_name, 0);
    if res_type.addr() == 5 {
        let mut buf = [0u8; 128];
        let mut p = 0usize;
        let push = |dst: &mut [u8], pos: &mut usize, s: &[u8]| {
            let c = s.len().min(dst.len().saturating_sub(*pos));
            dst[*pos..*pos + c].copy_from_slice(&s[..c]);
            *pos += c;
        };
        let push_hex = |dst: &mut [u8], pos: &mut usize, mut v: u64| {
            let mut h = [0u8; 16];
            let mut d = 0usize;
            if v == 0 { h[0] = b'0'; d = 1; } else {
                while v > 0 { h[d] = b"0123456789abcdef"[(v & 0xF) as usize]; v >>= 4; d += 1; }
                h[..d].reverse();
            }
            push(dst, pos, &h[..d]);
        };
        push(&mut buf, &mut p, b"[RES-DLG] FindResourceW mod=0x");
        push_hex(&mut buf, &mut p, module);
        push(&mut buf, &mut p, b" id=0x");
        push_hex(&mut buf, &mut p, u64::try_from(res_name.addr()).unwrap_or(0));
        push(&mut buf, &mut p, b" -> 0x");
        push_hex(&mut buf, &mut p, ret);
        push(&mut buf, &mut p, b"\n");
        let _ = crate::platform::syscall::sys_write(
            crate::platform::syscall::FileDescriptor::from_raw(2),
            &buf[..p],
        );
    }
    trace_named_call("kernel32.dll", "FindResourceW", ret);
    ret
}

pub(crate) extern "win64" fn k32_find_resource_ex_a(
    module: u64,
    res_type: *const u8,
    res_name: *const u8,
    language: u16,
) -> u64 {
    let mut type_buf = SmallVec::<[u16; 64]>::new();
    let mut name_buf = SmallVec::<[u16; 64]>::new();
    let (Some(tid), Some(nid)) = (
        parse_res_id_a(res_type, &mut type_buf),
        parse_res_id_a(res_name, &mut name_buf),
    ) else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "FindResourceExA", 0);
        return 0;
    };
    let ret = find_resource_common(module, tid, nid, language);
    trace_named_call("kernel32.dll", "FindResourceExA", ret);
    ret
}

pub(crate) extern "win64" fn k32_find_resource_a(
    module: u64,
    res_name: *const u8,
    res_type: *const u8,
) -> u64 {
    let ret = k32_find_resource_ex_a(module, res_type, res_name, 0);
    trace_named_call("kernel32.dll", "FindResourceA", ret);
    ret
}

fn validate_and_read_data_entry(module: u64, h_res_info: u64) -> Option<(u64, ImageResourceDataEntry)> {
    if h_res_info == 0 {
        return None;
    }
    with_active_runtime(|state| {
        let target_h = if module == 0 {
            state.main_module
        } else {
            ModuleHandle(module)
        };
        let (base_ptr, image_size, rsrc_rva, rsrc_size) =
            state.module_loader.image_resource_dir(target_h)?;
        let base_u64 = u64::try_from(base_ptr.as_ptr().addr()).ok()?;
        let rsrc_start = base_u64.checked_add(u64::from(rsrc_rva.as_u32()))?;
        let rsrc_end = rsrc_start.checked_add(u64::from(rsrc_size))?;
        let entry_end = h_res_info.checked_add(16)?;
        if h_res_info < rsrc_start || entry_end > rsrc_end {
            return None;
        }
        let ptr = core::ptr::with_exposed_provenance::<ImageResourceDataEntry>(
            usize::try_from(h_res_info).ok()?,
        );
        // SAFETY: `h_res_info..h_res_info+16` diverifikasi berada di dalam direktori `.rsrc` image terpetakan.
        let entry = unsafe { ptr.read_unaligned() };
        let data_end = u64::from(entry.offset_to_data).checked_add(u64::from(entry.size))?;
        if data_end > u64::try_from(image_size).ok()? {
            return None;
        }
        let _ = RelativeVirtualAddress::new(entry.offset_to_data);
        Some((base_u64, entry))
    })
    .flatten()
}

pub(crate) extern "win64" fn k32_load_resource(module: u64, h_res_info: u64) -> u64 {
    let ret = match validate_and_read_data_entry(module, h_res_info) {
        Some((base, entry)) => base.checked_add(u64::from(entry.offset_to_data)).unwrap_or(0),
        None => {
            set_current_last_error(ERROR_RESOURCE_DATA_NOT_FOUND);
            0
        }
    };
    trace_named_call("kernel32.dll", "LoadResource", ret);
    ret
}

pub(crate) extern "win64" fn k32_lock_resource(h_res_data: u64) -> u64 {
    trace_named_call("kernel32.dll", "LockResource", h_res_data);
    h_res_data
}

pub(crate) extern "win64" fn k32_sizeof_resource(module: u64, h_res_info: u64) -> u32 {
    let ret = match validate_and_read_data_entry(module, h_res_info) {
        Some((_, entry)) => entry.size,
        None => {
            set_current_last_error(ERROR_RESOURCE_DATA_NOT_FOUND);
            0
        }
    };
    trace_named_call("kernel32.dll", "SizeofResource", u64::from(ret));
    ret
}

pub(crate) extern "win64" fn k32_get_current_thread_stack_limits(
    low_limit: *mut u64,
    high_limit: *mut u64,
) {
    let (low, high) = super::with_current_thread(|ctx| {
        let teb = ctx.teb();
        (teb.stack_limit, teb.stack_base)
    })
    .unwrap_or((0, 0));
    if !low_limit.is_null() {
        // SAFETY: Pemanggil menjamin `low_limit` writable 8 byte.
        unsafe { low_limit.write_unaligned(low) };
    }
    if !high_limit.is_null() {
        // SAFETY: Pemanggil menjamin `high_limit` writable 8 byte.
        unsafe { high_limit.write_unaligned(high) };
    }
}

pub(crate) extern "win64" fn k32_cancel_synchronous_io(_thread_handle: u64) -> i32 {
    set_current_last_error(ERROR_NOT_FOUND);
    0
}

pub(crate) extern "win64" fn k32_enum_device_drivers(
    _image_base: *mut u64,
    _cb: u32,
    cb_needed: *mut u32,
) -> i32 {
    if !cb_needed.is_null() {
        // SAFETY: Pemanggil menjamin `cb_needed` writable 4 byte.
        unsafe { cb_needed.write_unaligned(0) };
    }
    1
}

pub(crate) extern "win64" fn k32_get_device_driver_base_name_w(
    _image_base: u64,
    _base_name: *mut u16,
    _size: u32,
) -> u32 {
    set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
    0
}

/// k32_wine_get_unix_file_name - Mengonversi path Windows UTF-16 menjadi path Unix teralokasi heap.
pub(crate) extern "win64" fn k32_wine_get_unix_file_name(dos_w: *const u16) -> *mut u8 {
    let Some(units) = read_utf16_z(dos_w) else {
        return core::ptr::null_mut();
    };
    let mut win_utf8 = SmallVec::<[u8; 256]>::new();
    let mut enc = [0u8; 4];
    for c in core::char::decode_utf16(units).flatten() {
        win_utf8.extend_from_slice(c.encode_utf8(&mut enc).as_bytes());
    }
    let Ok(win_path) = core::str::from_utf8(&win_utf8) else {
        return core::ptr::null_mut();
    };
    let unix_bytes = with_active_runtime(|state| {
        let fs = state.module_loader.filesystem();
        fs.resolve_existing_path(win_path)
            .or_else(|_| fs.resolve_path_for_create(win_path))
            .ok()
    })
    .flatten();
    let Some(bytes) = unix_bytes else {
        return core::ptr::null_mut();
    };
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let alloc_len = u64::try_from(len.saturating_add(1)).unwrap_or(0);
    if alloc_len == 0 {
        return core::ptr::null_mut();
    }
    let heap = super::win64_get_process_heap();
    let ptr = super::win64_heap_alloc(heap, 0, alloc_len);
    if ptr.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `ptr` dialokasikan sepanjang `len + 1` byte dari process heap.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, len);
        ptr.add(len).write(0);
    }
    ptr
}

/// k32_wine_get_dos_file_name - Mengonversi path Unix ASCII/UTF-8 menjadi path Windows UTF-16 teralokasi heap.
pub(crate) extern "win64" fn k32_wine_get_dos_file_name(unix_a: *const u8) -> *mut u16 {
    if unix_a.is_null() {
        return core::ptr::null_mut();
    }
    let Some(unix_str) = super::read_ansi_c_str(unix_a) else {
        return core::ptr::null_mut();
    };
    let win_bytes = with_active_runtime(|state| {
        state
            .module_loader
            .filesystem()
            .host_path_to_windows_path(unix_str.as_bytes())
    })
    .flatten();
    let Some(bytes) = win_bytes else {
        return core::ptr::null_mut();
    };
    let Ok(win_str) = core::str::from_utf8(&bytes) else {
        return core::ptr::null_mut();
    };
    let mut units = SmallVec::<[u16; 256]>::new();
    for u in win_str.encode_utf16() {
        units.push(u);
    }
    units.push(0);
    let Ok(byte_len) = u64::try_from(units.len().saturating_mul(2)) else {
        return core::ptr::null_mut();
    };
    let heap = super::win64_get_process_heap();
    let ptr = super::win64_heap_alloc(heap, 0, byte_len).cast::<u16>();
    if ptr.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `ptr` dialokasikan sepanjang `units.len() * 2` byte dari process heap.
    unsafe {
        core::ptr::copy_nonoverlapping(units.as_ptr(), ptr, units.len());
    }
    ptr
}

type AtomEntry = SmallVec<[u16; 64]>;
type GlobalAtomTable = Option<SmallVec<[AtomEntry; 16]>>;
static GLOBAL_ATOMS: crate::runtime::sync_primitives::FutexLock<GlobalAtomTable> =
    crate::runtime::sync_primitives::FutexLock::new(None);

pub(crate) extern "win64" fn k32_read_directory_changes_w(
    _dir: u64,
    _buf: *mut u8,
    _buf_len: u32,
    _watch_subtree: i32,
    _notify_filter: u32,
    bytes_returned: *mut u32,
    _overlapped: *mut u8,
    _completion: u64,
) -> i32 {
    if !bytes_returned.is_null() {
        // SAFETY: Pemanggil menjamin `bytes_returned` writable 4 byte.
        unsafe { bytes_returned.write_unaligned(0) };
    }
    set_current_last_error(50); // ERROR_NOT_SUPPORTED
    0
}

pub(crate) extern "win64" fn k32_get_system_wow64_directory_w(buf: *mut u16, size: u32) -> u32 {
    const SYSWOW64: &[u8] = b"C:\\windows\\syswow64";
    let needed = u32::try_from(SYSWOW64.len() + 1).unwrap_or(0);
    if buf.is_null() || size < needed {
        set_current_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return needed;
    }
    for (i, &b) in SYSWOW64.iter().enumerate() {
        // SAFETY: `size >= SYSWOW64.len() + 1`.
        unsafe { buf.add(i).write_unaligned(u16::from(b)) };
    }
    // SAFETY: NUL terminator.
    unsafe { buf.add(SYSWOW64.len()).write_unaligned(0) };
    u32::try_from(SYSWOW64.len()).unwrap_or(0)
}

pub(crate) extern "win64" fn k32_get_system_windows_directory_w(buf: *mut u16, size: u32) -> u32 {
    super::ext_env::k32_get_windows_dir_w(buf, size)
}

pub(crate) extern "win64" fn k32_is_bad_code_ptr(ptr: *const u8) -> i32 {
    super::ext_path_misc::k32_is_bad_read_ptr(ptr, 1)
}

fn ascii_lower_u16(c: u16) -> u16 {
    if (u16::from(b'A')..=u16::from(b'Z')).contains(&c) {
        c + 32
    } else {
        c
    }
}

fn find_global_atom_locked(atoms: &[SmallVec<[u16; 64]>], needle: &[u16]) -> Option<u16> {
    atoms.iter().enumerate().find_map(|(i, existing)| {
        if existing.len() == needle.len()
            && existing
                .iter()
                .zip(needle.iter())
                .all(|(&a, &b)| ascii_lower_u16(a) == ascii_lower_u16(b))
        {
            u16::try_from(0xC000usize.saturating_add(i)).ok()
        } else {
            None
        }
    })
}

pub(crate) extern "win64" fn k32_global_find_atom_w(name: *const u16) -> u16 {
    let Some(units) = read_utf16_z(name) else {
        set_current_last_error(2); // ERROR_FILE_NOT_FOUND
        return 0;
    };
    let guard = GLOBAL_ATOMS.lock();
    let Some(list) = guard.as_deref() else {
        set_current_last_error(2);
        return 0;
    };
    match find_global_atom_locked(list, &units) {
        Some(atom) => atom,
        None => {
            set_current_last_error(2);
            0
        }
    }
}

pub(crate) extern "win64" fn k32_global_add_atom_w(name: *const u16) -> u16 {
    let Some(units) = read_utf16_z(name) else {
        set_current_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    };
    let mut guard = GLOBAL_ATOMS.lock();
    let list = guard.get_or_insert_with(SmallVec::new);
    if let Some(atom) = find_global_atom_locked(list, &units) {
        return atom;
    }
    let idx = list.len();
    if idx >= 0x3FFF {
        set_current_last_error(8); // ERROR_NOT_ENOUGH_MEMORY
        return 0;
    }
    list.push(units);
    u16::try_from(0xC000usize.saturating_add(idx)).unwrap_or(0)
}

pub(crate) extern "win64" fn k32_global_add_atom_a(name: *const u8) -> u16 {
    let Some(units) = read_ansi_as_utf16(name) else {
        set_current_last_error(87);
        return 0;
    };
    let mut buf = SmallVec::<[u16; 64]>::new();
    buf.extend_from_slice(&units);
    buf.push(0);
    k32_global_add_atom_w(buf.as_ptr())
}

pub(crate) extern "win64" fn k32_global_find_atom_a(name: *const u8) -> u16 {
    let Some(units) = read_ansi_as_utf16(name) else {
        set_current_last_error(2);
        return 0;
    };
    let mut buf = SmallVec::<[u16; 64]>::new();
    buf.extend_from_slice(&units);
    buf.push(0);
    k32_global_find_atom_w(buf.as_ptr())
}

pub(crate) extern "win64" fn k32_global_delete_atom(atom: u16) -> u16 {
    if atom < 0xC000 {
        set_current_last_error(0);
        return 0;
    }
    let idx = usize::from(atom - 0xC000);
    let guard = GLOBAL_ATOMS.lock();
    if guard.as_deref().is_some_and(|list| idx < list.len()) {
        set_current_last_error(0);
        0
    } else {
        set_current_last_error(6); // ERROR_INVALID_HANDLE
        atom
    }
}

pub(crate) extern "win64" fn k32_global_get_atom_name_w(
    atom: u16,
    buf: *mut u16,
    size: i32,
) -> u32 {
    if buf.is_null() || size <= 0 || atom < 0xC000 {
        set_current_last_error(87);
        return 0;
    }
    let idx = usize::from(atom - 0xC000);
    let guard = GLOBAL_ATOMS.lock();
    let Some(entry) = guard.as_deref().and_then(|list| list.get(idx)) else {
        set_current_last_error(6);
        return 0;
    };
    let cap = usize::try_from(size).unwrap_or(0);
    let copy_len = entry.len().min(cap.saturating_sub(1));
    // SAFETY: `buf` memiliki kapasitas `cap` unit `u16`.
    unsafe {
        if copy_len > 0 {
            core::ptr::copy_nonoverlapping(entry.as_ptr(), buf, copy_len);
        }
        buf.add(copy_len).write_unaligned(0);
    }
    u32::try_from(copy_len).unwrap_or(0)
}

pub(crate) extern "win64" fn k32_global_get_atom_name_a(
    atom: u16,
    buf: *mut u8,
    size: i32,
) -> u32 {
    if buf.is_null() || size <= 0 || atom < 0xC000 {
        set_current_last_error(87);
        return 0;
    }
    let idx = usize::from(atom - 0xC000);
    let guard = GLOBAL_ATOMS.lock();
    let Some(entry) = guard.as_deref().and_then(|list| list.get(idx)) else {
        set_current_last_error(6);
        return 0;
    };
    let cap = usize::try_from(size).unwrap_or(0);
    let copy_len = entry.len().min(cap.saturating_sub(1));
    // SAFETY: `buf` memiliki kapasitas `cap` byte.
    unsafe {
        for (i, &u) in entry[..copy_len].iter().enumerate() {
            buf.add(i).write(u8::try_from(u & 0xFF).unwrap_or(b'?'));
        }
        buf.add(copy_len).write(0);
    }
    u32::try_from(copy_len).unwrap_or(0)
}

pub(crate) extern "win64" fn k32_create_job_object_a(sa: *const u8, name: *const u8) -> u64 {
    let wide = read_ansi_as_utf16(name);
    let mut wbuf = SmallVec::<[u16; 64]>::new();
    let wptr = match wide {
        Some(units) => {
            wbuf.extend_from_slice(&units);
            wbuf.push(0);
            wbuf.as_ptr()
        }
        None => core::ptr::null(),
    };
    crate::runtime::job_object::k32_create_job_object_w(sa, wptr)
}
