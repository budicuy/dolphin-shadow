// Copyright (c) budicuy by dolphin developer 2026
//! Registrasi kelas, pembuatan/penghancuran jendela, monitor, `SetWindowPos`, dan `SystemParametersInfoW`.

use super::*;

use core::sync::atomic::Ordering;

use smallvec::SmallVec;
use windows_runtime::input::window_types::{
    MsgLayout, RectLayout, WindowClassRecord, WindowHandle,
};
use windows_runtime::Win32Error;


use crate::backend::wayland::WaylandConnection;


pub(super) extern "win64" fn user32_register_class_ex_w(wc_ptr: *const WndClassExWLayout) -> u16 {
    if wc_ptr.is_null() {
        linux_host::set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
        linux_host::trace_named_call("user32.dll", "RegisterClassExW", 0);
        return 0;
    }
    // SAFETY: Pemanggil menjamin `wc_ptr` valid dan readable sepanjang 80 byte.
    let wc = unsafe { &*wc_ptr };
    let class_name = read_wide_cstr(wc.class_name, 128);
    if class_name.is_empty() {
        linux_host::set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
        linux_host::trace_named_call("user32.dll", "RegisterClassExW", 0);
        return 0;
    }
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let atom = guard.registry.register_class(WindowClassRecord {
        class_name,
        window_proc: wc.wnd_proc,
        instance: wc.instance,
        style: wc.style,
        cls_extra: wc.cls_extra,
        wnd_extra: wc.wnd_extra,
    });
    linux_host::trace_named_call("user32.dll", "RegisterClassExW", u64::from(atom));
    atom
}

fn read_ansi_cstr_as_wide(ptr: *const u8, max_len: usize) -> SmallVec<[u16; 64]> {
    let mut out = SmallVec::new();
    if ptr.is_null() || ptr.addr() <= 0xFFFF {
        return out;
    }
    // SAFETY: Pemanggil menjamin `ptr` C-string null-terminated valid.
    if let Some(bytes) = unsafe { linux_host::win32::guest_mem::read_ansi_bytes(ptr, max_len) } {
        for &b in bytes {
            out.push(u16::from(b));
        }
    }
    out
}

pub(super) extern "win64" fn user32_register_class_ex_a(wc_ptr: *const WndClassExWLayout) -> u16 {
    if wc_ptr.is_null() {
        linux_host::set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
        return 0;
    }
    // SAFETY: `WNDCLASSEXA` memiliki layout identik `WNDCLASSEXW` (80 byte) di Win64.
    let wc = unsafe { &*wc_ptr };
    let class_name = read_ansi_cstr_as_wide(wc.class_name.cast::<u8>(), 128);
    if class_name.is_empty() {
        linux_host::set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
        return 0;
    }
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let atom = guard.registry.register_class(WindowClassRecord {
        class_name,
        window_proc: wc.wnd_proc,
        instance: wc.instance,
        style: wc.style,
        cls_extra: wc.cls_extra,
        wnd_extra: wc.wnd_extra,
    });
    linux_host::trace_named_call("user32.dll", "RegisterClassExA", u64::from(atom));
    atom
}

pub(super) extern "win64" fn user32_register_class_a(wc_ptr: *const u8) -> u16 {
    if wc_ptr.is_null() {
        linux_host::set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
        return 0;
    }
    // SAFETY: `WNDCLASSA` Win64 berukuran 72 byte (`style:0`, `lpfnWndProc:8`, `cbClsExtra:16`,
    // `cbWndExtra:20`, `hInstance:24`, `lpszClassName:64`).
    let (style, wnd_proc, cls_extra, wnd_extra, instance, cname_ptr) = unsafe {
        (
            wc_ptr.cast::<u32>().read_unaligned(),
            wc_ptr.add(8).cast::<u64>().read_unaligned(),
            wc_ptr.add(16).cast::<i32>().read_unaligned(),
            wc_ptr.add(20).cast::<i32>().read_unaligned(),
            wc_ptr.add(24).cast::<u64>().read_unaligned(),
            wc_ptr.add(64).cast::<*const u8>().read_unaligned(),
        )
    };
    let class_name = read_ansi_cstr_as_wide(cname_ptr, 128);
    if class_name.is_empty() {
        linux_host::set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
        return 0;
    }
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let atom = guard.registry.register_class(WindowClassRecord {
        class_name,
        window_proc: wnd_proc,
        instance,
        style,
        cls_extra,
        wnd_extra,
    });
    linux_host::trace_named_call("user32.dll", "RegisterClassA", u64::from(atom));
    atom
}

/// user32_get_class_info_ex_w - Mengembalikan metadata `WNDCLASSEXW` kelas terdaftar lewat atom atau nama.
///
/// # Parameters
/// - `_instance`: Handle modul `HINSTANCE` (diabaikan untuk kelas lokal/global).
/// - `class_name_ptr`: Atom 16-bit (`addr <= 0xFFFF`) atau pointer string UTF-16LE.
/// - `out_ptr`: Pointer struct `WNDCLASSEXW` (80 byte) tujuan.
///
/// # Returns
/// `1` jika kelas ditemukan dan ditulis ke `out_ptr`, selain itu `0` dengan `ERROR_CLASS_DOES_NOT_EXIST`.
pub(crate) extern "win64" fn user32_get_class_info_ex_w(
    _instance: u64,
    class_name_ptr: *const u16,
    out_ptr: *mut WndClassExWLayout,
) -> i32 {
    const ERROR_CLASS_DOES_NOT_EXIST: u32 = 1411;
    if class_name_ptr.is_null() || out_ptr.is_null() {
        linux_host::set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
        linux_host::trace_named_call("user32.dll", "GetClassInfoExW", 0);
        return 0;
    }
    let addr = class_name_ptr.addr();
    let found = {
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let rec_opt = if addr <= 0xFFFF {
            let atom = u16::try_from(addr).unwrap_or(0);
            guard.registry.find_class_by_atom(atom)
        } else {
            let name = read_wide_cstr(class_name_ptr, 128);
            if name.is_empty() {
                None
            } else {
                guard.registry.find_class(&name)
            }
        };
        rec_opt.cloned()
    };
    let Some(rec) = found else {
        linux_host::set_last_error_code(ERROR_CLASS_DOES_NOT_EXIST);
        linux_host::trace_named_call("user32.dll", "GetClassInfoExW", 0);
        return 0;
    };
    let out = WndClassExWLayout {
        cb_size: 80,
        style: rec.style,
        wnd_proc: rec.window_proc,
        cls_extra: rec.cls_extra,
        wnd_extra: rec.wnd_extra,
        instance: rec.instance,
        icon: 0,
        cursor: 0,
        background: 0,
        menu_name: core::ptr::null(),
        class_name: class_name_ptr,
        icon_sm: 0,
    };
    // SAFETY: Pemanggil Win64 menjamin `out_ptr` non-null writable 80 byte (`WNDCLASSEXW`).
    unsafe { out_ptr.write(out) };
    linux_host::trace_named_call("user32.dll", "GetClassInfoExW", 1);
    1
}

pub(super) extern "win64" fn user32_create_window_ex_w(
    ex_style: u32,
    class_name_ptr: *const u16,
    window_name_ptr: *const u16,
    style: u32,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    parent: u64,
    menu: u64,
    instance: u64,
    param: *mut u8,
) -> u64 {
    let class_name = {
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(atom) = is_atom_ptr(class_name_ptr) {
            if atom == 0x8002 {
                SmallVec::from_slice(&[b'#' as u16, b'3' as u16, b'2' as u16, b'7' as u16, b'7' as u16, b'0' as u16])
            } else {
                match guard.registry.find_class_by_atom(atom) {
                    Some(rec) => rec.class_name.clone(),
                    None => SmallVec::new(),
                }
            }
        } else {
            read_wide_cstr(class_name_ptr, 128)
        }
    };
    if class_name.is_empty() {
        linux_host::set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
        linux_host::trace_named_call("user32.dll", "CreateWindowExW", 0);
        return 0;
    }
    let title = read_wide_cstr(window_name_ptr, 128);
    let title_utf8 = wide_to_utf8_string(&title);
    let is_message_only = parent == HWND_MESSAGE;
    let is_child = (style & WS_CHILD) != 0 && parent != 0;
    let is_hidden = (style & WS_VISIBLE) == 0;
    let is_tiny = width > 0 && height > 0 && width <= 1 && height <= 1;
    let skip_activation = is_message_only || is_child || is_hidden || is_tiny;
    let skip_wayland = skip_activation || should_skip_eager_toplevel(style, ex_style);
    let w = if width > 0 { width } else { 1280 };
    let h = if height > 0 { height } else { 720 };
    let left = if x == i32::MIN { 0 } else { x };
    let top = if y == i32::MIN { 0 } else { y };

    let mut class_registered = {
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        guard.registry.find_class(&class_name).is_some()
    };
    if !class_registered && !class_name.is_empty() {
        // Selaras Wine `user32`/`comctl32`: minta `comctl32.dll!RegisterClassNameW` mendaftarkan kelas kontrol umum.
        let cc_name = b"comctl32.dll\0";
        let h_cc = linux_host::win32::kernel32::win64_get_module_handle_a(cc_name.as_ptr());
        if h_cc != 0 {
            let p_reg = linux_host::win32::kernel32::win64_get_proc_address(
                h_cc,
                c"RegisterClassNameW".as_ptr().cast(),
            );
            if p_reg != 0 && let Ok(reg_addr) = usize::try_from(p_reg) {
                let mut wide_nul: SmallVec<[u16; 128]> = SmallVec::new();
                wide_nul.extend_from_slice(&class_name);
                wide_nul.push(0);
                // SAFETY: `p_reg` berasal dari ekspor `comctl32.dll!RegisterClassNameW` ber-ABI Win64.
                let reg_fn: extern "win64" fn(*const u16) -> i32 = unsafe {
                    core::mem::transmute(core::ptr::with_exposed_provenance::<()>(reg_addr))
                };
                if reg_fn(wide_nul.as_ptr()) != 0 {
                    class_registered = true;
                }
            }
        }
    }
    let _ = class_registered;

    let created_info = {
        let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        if guard.registry.find_class(&class_name).is_none() {
            let cname_lower = wide_to_utf8_string(&class_name).to_ascii_lowercase();
            let builtin_proc: Option<u64> = if cname_lower == "#32770" {
                Some(u64::try_from((dialog::user32_def_dlg_proc_w as *const ()).addr()).unwrap_or(0))
            } else if cname_lower == "button" {
                Some(u64::try_from((controls::button_wnd_proc as *const ()).addr()).unwrap_or(0))
            } else if cname_lower == "edit" {
                Some(u64::try_from((controls::edit_wnd_proc as *const ()).addr()).unwrap_or(0))
            } else if cname_lower == "static" {
                Some(u64::try_from((controls::static_wnd_proc as *const ()).addr()).unwrap_or(0))
            } else if matches!(
                cname_lower.as_str(),
                "listbox"
                    | "scrollbar"
                    | "combobox"
                    | "combolbox"
                    | "mdiclient"
                    | "syslistview32"
                    | "richedit20w"
                    | "richedit50w"
                    | "msctls_progress32"
                    | "systreeview32"
                    | "systabcontrol32"
                    | "tooltips_class32"
            ) {
                Some(u64::try_from((user32_def_window_proc_w as *const ()).addr()).unwrap_or(0))
            } else {
                None
            };
            if let Some(bp) = builtin_proc {
                let _ = guard.registry.register_class(WindowClassRecord {
                    class_name: class_name.clone(),
                    window_proc: bp,
                    instance: 0,
                    style: 0,
                    cls_extra: 0,
                    wnd_extra: 48,
                });
            }
        }
        if let Some(cls) = guard.registry.find_class(&class_name) {
            let wnd_proc = cls.window_proc;
            let win_rect = RectLayout {
                left,
                top,
                right: left.saturating_add(w),
                bottom: top.saturating_add(h),
            };
            let client_rect = RectLayout {
                left: 0,
                top: 0,
                right: w,
                bottom: h,
            };
            if skip_wayland {
                let created = guard.registry.create_window(
                    &class_name,
                    &title,
                    style,
                    ex_style,
                    win_rect,
                    client_rect,
                    instance,
                    0,
                );
                if let Some(hwnd) = created {
                    let creator_tid = linux_host::platform::syscall::sys_gettid();
                    guard.hwnd_owner_tids.push((hwnd.0, creator_tid));
                    let _ = guard.queue_for_tid_mut(creator_tid);
                    if is_message_only {
                        guard.message_only_hwnds.push(hwnd.0);
                    }
                    if is_child {
                        guard.child_hwnds.push(hwnd.0);
                    }
                    Some((hwnd.0, wnd_proc))
                } else {
                    None
                }
            } else {
                let wl_result = ensure_wayland(&mut guard)
                    .and_then(|conn| conn.create_window(&title_utf8, w, h));
                match wl_result {
                    Ok(wl_win) => {
                        let native_id = NEXT_NATIVE_ID.fetch_add(1, Ordering::Relaxed);
                        let created = guard.registry.create_window(
                            &class_name,
                            &title,
                            style,
                            ex_style,
                            win_rect,
                            client_rect,
                            instance,
                            native_id,
                        );
                        if let Some(hwnd) = created {
                            let creator_tid = linux_host::platform::syscall::sys_gettid();
                            guard.hwnd_owner_tids.push((hwnd.0, creator_tid));
                            let _ = guard.queue_for_tid_mut(creator_tid);
                            guard.windows.push((native_id, wl_win));
                            guard.active_hwnd = hwnd.0;
                            guard.focus_hwnd = hwnd.0;
                            Some((hwnd.0, wnd_proc))
                        } else {
                            if let Some(conn) = guard.wayland.as_mut() {
                                let _ = conn.dispatch_pending();
                                conn.destroy_window(wl_win);
                            }
                            None
                        }
                    }
                    Err(err) => {
                        debug_log!("user32: failed to create Wayland window: {err}");
                        None
                    }
                }
            }
        } else {
            None
        }
    };

    let Some((hwnd, mut wnd_proc)) = created_info else {
        linux_host::trace_named_call("user32.dll", "CreateWindowExW", 0);
        return 0;
    };
    let _ = (&title_utf8, skip_wayland);
    {
        let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let meta = guard.window_meta.entry(hwnd).or_default();
        meta.parent = parent;
        meta.ctrl_id = menu;
        meta.text = title.to_vec();
    }
    if !skip_activation {
        pump_wayland_events();
    }
    let cs = CreateStructWLayout {
        lp_create_params: u64::try_from(param.addr()).unwrap_or(0),
        h_instance: instance,
        h_menu: menu,
        hwnd_parent: parent,
        cy: h,
        cx: w,
        y: top,
        x: left,
        style: i32::from_ne_bytes(style.to_ne_bytes()),
        padding0: 0,
        lpsz_name: u64::try_from(window_name_ptr.addr()).unwrap_or(0),
        lpsz_class: u64::try_from(class_name_ptr.addr()).unwrap_or(0),
        dw_ex_style: ex_style,
        padding1: 0,
    };
    let cs_addr = u64::try_from(core::ptr::from_ref(&cs).addr()).unwrap_or(0);
    // Panggil thread-local `WH_CBT` (`id_hook = 5`) hook `HCBT_CREATEWND (3)` sebelum `WM_NCCREATE`.
    // Ini adalah mekanisme standar Windows yang dipakai MFC (`_AfxCbtFilterHook`) untuk meng-attach `CWnd*`
    // dan men-subclass `GWLP_WNDPROC` sebelum `WM_NCCREATE`/`WM_CREATE`.
    let cbt_procs: SmallVec<[u64; 4]> = {
        let cur_tid = linux_host::platform::syscall::sys_gettid();
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        guard
            .win_hooks
            .iter()
            .rev()
            .filter_map(|&(_, id_hook, lpfn, tid)| {
                if id_hook == 5 && tid == cur_tid && lpfn != 0 {
                    Some(lpfn)
                } else {
                    None
                }
            })
            .collect()
    };
    if !cbt_procs.is_empty() {
        #[repr(C)]
        struct CbtCreateWndWLayout {
            lpcs: u64,
            hwnd_insert_after: u64,
        }
        let cbt = CbtCreateWndWLayout {
            lpcs: cs_addr,
            hwnd_insert_after: 0,
        };
        let cbt_lp = i64::from_ne_bytes(
            u64::try_from(core::ptr::from_ref(&cbt).addr())
                .unwrap_or(0)
                .to_ne_bytes(),
        );
        for lpfn in cbt_procs {
            if let Ok(addr) = usize::try_from(lpfn) {
                let ptr = core::ptr::with_exposed_provenance::<()>(addr);
                // SAFETY: `lpfn` adalah `HOOKPROC` Win64 yang didaftarkan lewat `SetWindowsHookExW`.
                let hook_fn: extern "win64" fn(i32, u64, i64) -> i64 =
                    unsafe { core::mem::transmute(ptr) };
                let _ = hook_fn(3 /* HCBT_CREATEWND */, hwnd, cbt_lp);
            }
        }
        // Baca ulang `wnd_proc` karena CBT hook (seperti MFC) men-subclass `GWLP_WNDPROC`.
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = guard.registry.get(WindowHandle(hwnd)) {
            wnd_proc = rec.window_proc;
        }
    }
    if wnd_proc != 0 {
        let cs_lp = i64::from_ne_bytes(cs_addr.to_ne_bytes());
        let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_NCCREATE, 0, cs_lp);
        // Baca ulang `wnd_proc` jika diubah saat `WM_NCCREATE`.
        {
            let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            if let Some(rec) = guard.registry.get(WindowHandle(hwnd)) {
                wnd_proc = rec.window_proc;
            }
        }
        let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_CREATE, 0, cs_lp);
        if !is_message_only && (style & WS_VISIBLE) != 0 {
            let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            guard.mark_needs_paint(hwnd);
        }
        if !skip_activation && (style & WS_VISIBLE) != 0 {
            deliver_window_activation_messages(wnd_proc, hwnd, w, h);
        }
    }
    {
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        super::window_ipc::publish_windows_snapshot(&guard);
    }
    linux_host::trace_named_call("user32.dll", "CreateWindowExW", hwnd);
    hwnd
}

pub(super) fn should_skip_eager_toplevel(style: u32, ex_style: u32) -> bool {
    (style & WS_POPUP) != 0
        || (ex_style & (WS_EX_TOOLWINDOW | WS_EX_LAYERED | WS_EX_NOACTIVATE)) != 0
}

pub(super) fn deliver_window_activation_messages(wnd_proc: u64, hwnd: u64, w: i32, h: i32) {
    if wnd_proc == 0 {
        return;
    }
    let size_lp = i64::from(
        ((u32::from_ne_bytes(h.max(0).to_ne_bytes()) & 0xFFFF) << 16)
            | (u32::from_ne_bytes(w.max(0).to_ne_bytes()) & 0xFFFF),
    );
    let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_SHOWWINDOW, 1, 0);
    let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_SIZE, 0, size_lp);
    let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_ACTIVATEAPP, 1, 0);
    let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_ACTIVATE, 1, 0);
    let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_SETFOCUS, 0, 0);
}

pub(super) extern "win64" fn user32_def_window_proc_w(
    hwnd: u64,
    msg: u32,
    wparam: u64,
    lparam: i64,
) -> i64 {
    if let Some(res) = controls::handle_common_window_msg(hwnd, msg, wparam, lparam) {
        return res;
    }
    if msg == WM_CLOSE && hwnd != 0 {
        let _ = user32_destroy_window(hwnd);
        linux_host::trace_named_call("user32.dll", "DefWindowProcW", 0);
        return 0;
    }
    if msg == WM_SYSCOMMAND && hwnd != 0 && (wparam & 0xFFF0) == SC_CLOSE {
        let _ = user32_send_message_w(hwnd, WM_CLOSE, 0, 0);
        linux_host::trace_named_call("user32.dll", "DefWindowProcW", 0);
        return 0;
    }
    if msg == WM_PAINT && hwnd != 0 {
        let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        guard.clear_needs_paint(hwnd);
    }
    let ret = i64::from(msg == WM_NCCREATE || msg == WM_ERASEBKGND);
    linux_host::trace_named_call("user32.dll", "DefWindowProcW", u64::try_from(ret).unwrap_or(0));
    ret
}

pub(super) extern "win64" fn user32_destroy_window(hwnd: u64) -> i32 {
    let wnd_proc = {
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        guard.registry.get(WindowHandle(hwnd)).map(|r| r.window_proc)
    };
    let Some(wnd_proc) = wnd_proc else {
        linux_host::trace_named_call("user32.dll", "DestroyWindow", 0);
        return 0;
    };
    if wnd_proc != 0 {
        let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_DESTROY, 0, 0);
        let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_NCDESTROY, 0, 0);
    }
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    super::overlay_ipc::remove_publisher_overlay(&mut guard, hwnd);
    release_pointer_lock_for_hwnd(&mut guard, hwnd);
    guard.dev_notifications.retain(|&(_, h, _, _)| h != hwnd);
    guard.child_hwnds.retain(|&h| h != hwnd);
    guard.vulkan_hwnds.retain(|&h| h != hwnd);
    scroll::cleanup_scroll_state(hwnd);
    crate::win32::gdi32::canvas::drop_window_surface(hwnd);
    let Some(native_id) = guard.registry.destroy_window(WindowHandle(hwnd)) else {
        linux_host::trace_named_call("user32.dll", "DestroyWindow", 0);
        return 0;
    };
    guard.window_meta.remove(&hwnd);
    if let Some(pos) = guard.windows.iter().position(|(id, _)| *id == native_id) {
        let destroyed_surf = guard.windows[pos].1.surface;
        // Hancurkan seluruh child `wl_subsurface` yang menempel ke permukaan ini terlebih dahulu.
        let mut orphan_subsurfaces = Vec::new();
        let mut idx = 0;
        while idx < guard.windows.len() {
            if guard.windows[idx].0 != native_id
                && !guard.windows[idx].1.subsurface.is_null()
                && guard.windows[idx].1.parent_surface == destroyed_surf
            {
                let (child_nid, child_win) = guard.windows.swap_remove(idx);
                if let Some(child_hwnd) = guard.hwnd_owner_tids.iter().find_map(|&(h, _)| {
                    (lookup_native_window_id(&guard.registry, h) == Some(child_nid)).then_some(h)
                }) && let Some(rec) = guard.registry.get_mut(WindowHandle(child_hwnd))
                {
                    rec.native_handle = 0;
                }
                orphan_subsurfaces.push(child_win);
            } else {
                idx += 1;
            }
        }
        if let Some(conn) = guard.wayland.as_mut() {
            for child_win in orphan_subsurfaces {
                conn.destroy_window(child_win);
            }
        }
        if let Some(p2) = guard.windows.iter().position(|(id, _)| *id == native_id) {
            let (_, wl_win) = guard.windows.swap_remove(p2);
            if let Some(conn) = guard.wayland.as_mut() {
                conn.destroy_window(wl_win);
            }
        }
    }
    if guard.active_hwnd == hwnd || guard.focus_hwnd == hwnd {
        let candidate = pick_primary_hwnd(&guard);
        let fallback = if candidate != 0
            && candidate != hwnd
            && !guard.message_only_hwnds.contains(&candidate)
            && !guard.child_hwnds.contains(&candidate)
            && guard.registry.get(WindowHandle(candidate)).is_some_and(|r| {
                (r.style & WS_VISIBLE) != 0
                    && (r.style & WS_CHILD) == 0
                    && (r.style & 0x0800_0000) == 0 // !WS_DISABLED
            }) {
            candidate
        } else {
            0
        };
        if guard.active_hwnd == hwnd {
            guard.active_hwnd = fallback;
        }
        if guard.focus_hwnd == hwnd {
            guard.focus_hwnd = fallback;
        }
        if fallback != 0 {
            let pt = guard.cursor_pos;
            let time = guard.last_msg_time;
            for (message, wp) in [(WM_ACTIVATEAPP, 1u64), (WM_ACTIVATE, 1u64), (WM_SETFOCUS, 0u64)] {
                guard.push_msg_for_hwnd(
                    fallback,
                    MsgLayout {
                        hwnd: fallback,
                        message,
                        padding0: 0,
                        w_param: wp,
                        l_param: 0,
                        time,
                        pt,
                        padding1: 0,
                    },
                );
            }
        }
    }
    if guard.capture_hwnd == hwnd {
        guard.capture_hwnd = 0;
    }
    guard.message_only_hwnds.retain(|&h| h != hwnd);
    let mut removed_dcs: smallvec::SmallVec<[u64; 8]> = smallvec::SmallVec::new();
    guard.dc_windows.retain(|&(hdc, h)| {
        if h == hwnd {
            removed_dcs.push(hdc);
            false
        } else {
            true
        }
    });
    guard.hwnd_owner_tids.retain(|&(h, _)| h != hwnd);
    guard.timers.retain(|t| t.hwnd != hwnd);
    super::window_ipc::publish_windows_snapshot(&guard);
    drop(guard);
    super::stubs::cleanup_window_props(hwnd);
    for hdc in removed_dcs {
        crate::win32::gdi32::delete_dc_clip(hdc);
    }
    linux_host::trace_named_call("user32.dll", "DestroyWindow", 1);
    1
}

pub(super) extern "win64" fn user32_get_client_rect(hwnd: u64, rect_out: *mut RectLayout) -> i32 {
    if rect_out.is_null() {
        linux_host::trace_named_call("user32.dll", "GetClientRect", 0);
        return 0;
    }
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let rect = if let Some(rec) = guard.registry.get(WindowHandle(hwnd)) {
        rec.client_rect
    } else {
        drop(guard);
        let Some(remote) = super::window_ipc::query_remote_window(hwnd) else {
            linux_host::trace_named_call("user32.dll", "GetClientRect", 0);
            return 0;
        };
        remote.client_rect
    };
    // SAFETY: Pemanggil menjamin `rect_out` non-null dan writable 16 byte.
    unsafe { rect_out.write(rect) };
    linux_host::trace_named_call("user32.dll", "GetClientRect", 1);
    1
}

pub(super) extern "win64" fn user32_get_display_config_buffer_sizes(
    _flags: u32,
    num_path_out: *mut u32,
    num_mode_out: *mut u32,
) -> u32 {
    if num_path_out.is_null() || num_mode_out.is_null() {
        linux_host::trace_named_call(
            "user32.dll",
            "GetDisplayConfigBufferSizes",
            u64::from(Win32Error::ERROR_INVALID_PARAMETER.0),
        );
        return Win32Error::ERROR_INVALID_PARAMETER.0;
    }
    // SAFETY: Kedua pointer sudah diperiksa non-null.
    unsafe {
        num_path_out.write(0);
        num_mode_out.write(0);
    }
    linux_host::trace_named_call(
        "user32.dll",
        "GetDisplayConfigBufferSizes",
        u64::from(ERROR_SUCCESS),
    );
    ERROR_SUCCESS
}

pub(super) extern "win64" fn user32_get_foreground_window() -> u64 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let hwnd = if guard.active_hwnd != 0 && guard.registry.is_window(WindowHandle(guard.active_hwnd))
    {
        guard.active_hwnd
    } else if guard.focus_hwnd != 0 && guard.registry.is_window(WindowHandle(guard.focus_hwnd)) {
        guard.focus_hwnd
    } else {
        guard.registry.foreground_window().map_or(0, |h| h.0)
    };
    linux_host::trace_named_call("user32.dll", "GetForegroundWindow", hwnd);
    hwnd
}

pub(super) extern "win64" fn user32_get_menu(_hwnd: u64) -> u64 {
    linux_host::trace_named_call("user32.dll", "GetMenu", 0);
    0
}

pub(super) extern "win64" fn user32_get_monitor_info_w(
    monitor: u64,
    info_out: *mut MonitorInfoLayout,
) -> i32 {
    if info_out.is_null() || monitor == 0 {
        linux_host::trace_named_call("user32.dll", "GetMonitorInfoW", 0);
        return 0;
    }
    let (w, h) = {
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        guard
            .wayland
            .as_ref()
            .map_or((1920, 1080), WaylandConnection::output_dimensions)
    };
    let rect = RectLayout {
        left: 0,
        top: 0,
        right: w,
        bottom: h,
    };
    // SAFETY: Pemanggil menjamin `info_out` non-null dan readable minimal 4 byte `cb_size`.
    let cb_size = unsafe { (*info_out).cb_size };
    if cb_size < 40 {
        linux_host::trace_named_call("user32.dll", "GetMonitorInfoW", 0);
        return 0;
    }
    // SAFETY: `cb_size >= 40` diverifikasi sebelum menulis `MonitorInfoLayout` (40 byte).
    unsafe {
        let info = &mut *info_out;
        info.rc_monitor = rect;
        info.rc_work = rect;
        info.dw_flags = MONITORINFOF_PRIMARY;
        if cb_size >= MONITORINFOEXW_SIZE {
            // `MONITORINFOEXW.szDevice[32]` berada tepat di byte offset 40 (`\\.\DISPLAY1\0`).
            let sz_device = info_out.cast::<u8>().add(40).cast::<u16>();
            core::ptr::write_bytes(sz_device, 0, 32);
            for (idx, unit) in r"\\.\DISPLAY1".encode_utf16().enumerate() {
                sz_device.add(idx).write_unaligned(unit);
            }
        }
    }
    linux_host::trace_named_call("user32.dll", "GetMonitorInfoW", 1);
    1
}

pub(super) extern "win64" fn user32_get_window_long_ptr_a(hwnd: u64, index: i32) -> u64 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let val = guard.get_window_long_ext(hwnd, index);
    linux_host::trace_named_call("user32.dll", "GetWindowLongPtrA", val);
    val
}

pub(super) extern "win64" fn user32_get_window_long_w(hwnd: u64, index: i32) -> i32 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let val = guard.get_window_long_ext(hwnd, index);
    let truncated = u32::try_from(val & 0xFFFF_FFFF).unwrap_or(0);
    linux_host::trace_named_call("user32.dll", "GetWindowLongW", u64::from(truncated));
    i32::from_ne_bytes(truncated.to_ne_bytes())
}

pub(super) extern "win64" fn user32_get_window_rect(hwnd: u64, rect_out: *mut RectLayout) -> i32 {
    if rect_out.is_null() {
        linux_host::trace_named_call("user32.dll", "GetWindowRect", 0);
        return 0;
    }
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let screen_rect = if let Some(rec) = guard.registry.get(WindowHandle(hwnd)) {
        let (sx, sy) = window_screen_origin(&guard, hwnd);
        let w = rec.window_rect.right.saturating_sub(rec.window_rect.left);
        let h = rec.window_rect.bottom.saturating_sub(rec.window_rect.top);
        RectLayout {
            left: sx,
            top: sy,
            right: sx.saturating_add(w),
            bottom: sy.saturating_add(h),
        }
    } else {
        drop(guard);
        let Some(remote) = super::window_ipc::query_remote_window(hwnd) else {
            linux_host::trace_named_call("user32.dll", "GetWindowRect", 0);
            return 0;
        };
        remote.window_rect
    };
    // SAFETY: Pemanggil menjamin `rect_out` non-null dan writable 16 byte.
    unsafe { rect_out.write(screen_rect) };
    linux_host::trace_named_call("user32.dll", "GetWindowRect", 1);
    1
}

pub(super) extern "win64" fn user32_is_window(hwnd: u64) -> i32 {
    let local_alive = {
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        guard.registry.is_window(WindowHandle(hwnd))
    };
    let alive = i32::from(local_alive || super::window_ipc::query_remote_window(hwnd).is_some());
    linux_host::trace_named_call("user32.dll", "IsWindow", u64::from(alive != 0));
    alive
}

pub(super) extern "win64" fn user32_monitor_from_point(_pt_packed: u64, _flags: u32) -> u64 {
    linux_host::trace_named_call("user32.dll", "MonitorFromPoint", PRIMARY_MONITOR_HANDLE);
    PRIMARY_MONITOR_HANDLE
}

pub(super) use super::window_props::*;
