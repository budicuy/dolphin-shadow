// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi Win32 Dialog Manager (`CreateDialogIndirectParam*`, `DialogBox*`, `DefDlgProc*`, `GetDlgItem`, `EndDialog`).

use super::*;
use windows_runtime::input::window_types::{MsgLayout, RectLayout, WindowHandle};

const WM_INITDIALOG: u32 = 0x0110;
const WM_SETFONT: u32 = 0x0030;
const WM_CTLCOLORMSGBOX: u32 = 0x0132;
const WM_CTLCOLORSTATIC: u32 = 0x0138;
const WM_COMPAREITEM: u32 = 0x0039;
const WM_VKEYTOITEM: u32 = 0x002E;
const WM_CHARTOITEM: u32 = 0x002F;
const WM_QUERYDRAGICON: u32 = 0x0037;
const DS_SETFONT: u32 = 0x40;
const WS_CHILD: u32 = 0x4000_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const DWLP_MSGRESULT: i32 = 0;
const DWLP_DLGPROC: i32 = 8;

struct ParsedDialogTemplate {
    is_ex: bool,
    style: u32,
    ex_style: u32,
    cdit: u16,
    x: i16,
    y: i16,
    cx: i16,
    cy: i16,
    class_atom: u16,
    class_name: Vec<u16>,
    title: Vec<u16>,
    items_ptr: *const u8,
}

unsafe fn read_u16_advance(p: &mut *const u8) -> u16 {
    // SAFETY: Pemanggil menjamin pointer menunjuk ke buffer `DLGTEMPLATE` valid.
    let v = unsafe { (*p).cast::<u16>().read_unaligned() };
    // SAFETY: Maju 2 byte di dalam template.
    *p = unsafe { (*p).add(2) };
    v
}

unsafe fn read_u32_advance(p: &mut *const u8) -> u32 {
    // SAFETY: Pemanggil menjamin pointer menunjuk ke buffer `DLGTEMPLATE` valid.
    let v = unsafe { (*p).cast::<u32>().read_unaligned() };
    // SAFETY: Maju 4 byte di dalam template.
    *p = unsafe { (*p).add(4) };
    v
}

unsafe fn align_ptr_4(p: &mut *const u8) {
    let addr = p.addr();
    let aligned = (addr + 3) & !3;
    let delta = aligned - addr;
    if delta != 0 {
        // SAFETY: Penjajaran 4-byte sesuai format `DLGITEMTEMPLATE`.
        *p = unsafe { (*p).add(delta) };
    }
}

unsafe fn read_sz_or_ord(p: &mut *const u8) -> (u16, Vec<u16>) {
    // SAFETY: Membaca elemen `sz_Or_Ord` sesuai spesifikasi Win32 DLGTEMPLATE.
    let first = unsafe { read_u16_advance(p) };
    if first == 0 {
        return (0, Vec::new());
    }
    if first == 0xFFFF {
        // SAFETY: Caller guarantees `DLGTEMPLATE` memory block is valid and readable per Win32 ABI.
        let ord = unsafe { read_u16_advance(p) };
        return (ord, Vec::new());
    }
    let mut s = vec![first];
    loop {
        // SAFETY: Caller guarantees `DLGTEMPLATE` memory block is valid and readable per Win32 ABI.
        let ch = unsafe { read_u16_advance(p) };
        if ch == 0 {
            break;
        }
        s.push(ch);
        if s.len() >= 256 {
            break;
        }
    }
    s.push(0);
    (0, s)
}

unsafe fn read_wstr_z(p: &mut *const u8) -> Vec<u16> {
    let mut s = Vec::new();
    loop {
        // SAFETY: String UTF-16LE null-terminated dalam DLGTEMPLATE.
        let ch = unsafe { read_u16_advance(p) };
        s.push(ch);
        if ch == 0 || s.len() >= 256 {
            break;
        }
    }
    if s.last().copied() != Some(0) {
        s.push(0);
    }
    s
}

unsafe fn parse_dlg_template(raw: *const u8) -> Option<ParsedDialogTemplate> {
    if raw.is_null() {
        return None;
    }
    let mut p = raw;
    // SAFETY: Header DLGTEMPLATE/DLGTEMPLATEEX minimal 18 byte.
    let w0 = unsafe { p.cast::<u16>().read_unaligned() };
    // SAFETY: Caller guarantees `DLGTEMPLATE` memory block is valid and readable per Win32 ABI.
    let w1 = unsafe { p.add(2).cast::<u16>().read_unaligned() };
    let (is_ex, style, ex_style, cdit, x, y, cx, cy) = if w0 == 1 && w1 == 0xFFFF {
        // SAFETY: Caller guarantees `DLGTEMPLATE` memory block is valid and readable per Win32 ABI.
        unsafe {
            let _ver = read_u16_advance(&mut p);
            let _sig = read_u16_advance(&mut p);
            let _help_id = read_u32_advance(&mut p);
            let ex = read_u32_advance(&mut p);
            let st = read_u32_advance(&mut p);
            let cnt = read_u16_advance(&mut p);
            let vx = read_u16_advance(&mut p) as i16;
            let vy = read_u16_advance(&mut p) as i16;
            let vcx = read_u16_advance(&mut p) as i16;
            let vcy = read_u16_advance(&mut p) as i16;
            (true, st, ex, cnt, vx, vy, vcx, vcy)
        }
    } else {
        // SAFETY: Caller guarantees `DLGTEMPLATE` memory block is valid and readable per Win32 ABI.
        unsafe {
            let st = read_u32_advance(&mut p);
            let ex = read_u32_advance(&mut p);
            let cnt = read_u16_advance(&mut p);
            let vx = read_u16_advance(&mut p) as i16;
            let vy = read_u16_advance(&mut p) as i16;
            let vcx = read_u16_advance(&mut p) as i16;
            let vcy = read_u16_advance(&mut p) as i16;
            (false, st, ex, cnt, vx, vy, vcx, vcy)
        }
    };
    // Menu, WindowClass, Title
    // SAFETY: Caller guarantees `DLGTEMPLATE` memory block is valid and readable per Win32 ABI.
    let _menu = unsafe { read_sz_or_ord(&mut p) };
    // SAFETY: Caller guarantees `DLGTEMPLATE` memory block is valid and readable per Win32 ABI.
    let (class_atom, class_name) = unsafe { read_sz_or_ord(&mut p) };
    // SAFETY: Caller guarantees `DLGTEMPLATE` memory block is valid and readable per Win32 ABI.
    let title = unsafe { read_wstr_z(&mut p) };
    // Optional font block when DS_SETFONT (0x40) or DS_SHELLFONT (0x48) is set
    if (style & DS_SETFONT) != 0 {
        // SAFETY: Caller guarantees `DLGTEMPLATE` memory block is valid and readable per Win32 ABI.
        unsafe {
            let _point_size = read_u16_advance(&mut p);
            if is_ex {
                let _weight = read_u16_advance(&mut p);
                let _italic_charset = read_u16_advance(&mut p);
            }
            let _typeface = read_wstr_z(&mut p);
        }
    }
    Some(ParsedDialogTemplate {
        is_ex,
        style,
        ex_style,
        cdit,
        x,
        y,
        cx,
        cy,
        class_atom,
        class_name,
        title,
        items_ptr: p,
    })
}

fn builtin_ctrl_class_for_atom(atom: u16) -> &'static [u16] {
    match atom {
        0x0080 => &[b'B' as u16, b'u' as u16, b't' as u16, b't' as u16, b'o' as u16, b'n' as u16, 0],
        0x0081 => &[b'E' as u16, b'd' as u16, b'i' as u16, b't' as u16, 0],
        0x0082 => &[b'S' as u16, b't' as u16, b'a' as u16, b't' as u16, b'i' as u16, b'c' as u16, 0],
        0x0083 => &[b'L' as u16, b'i' as u16, b's' as u16, b't' as u16, b'B' as u16, b'o' as u16, b'x' as u16, 0],
        0x0084 => &[b'S' as u16, b'c' as u16, b'r' as u16, b'o' as u16, b'l' as u16, b'l' as u16, b'B' as u16, b'a' as u16, b'r' as u16, 0],
        0x0085 => &[b'C' as u16, b'o' as u16, b'm' as u16, b'b' as u16, b'o' as u16, b'B' as u16, b'o' as u16, b'x' as u16, 0],
        _ => &[b'S' as u16, b't' as u16, b'a' as u16, b't' as u16, b'i' as u16, b'c' as u16, 0],
    }
}

pub(super) extern "win64" fn user32_def_dlg_proc_w(
    hwnd: u64,
    msg: u32,
    w_param: u64,
    l_param: i64,
) -> i64 {
    let dlg_proc = user32_get_window_long_ptr_w(hwnd, DWLP_DLGPROC);
    if dlg_proc != 0 {
        let _ = user32_set_window_long_ptr_w(hwnd, DWLP_MSGRESULT, 0);
        if let Ok(addr) = usize::try_from(dlg_proc) {
            let ptr = core::ptr::with_exposed_provenance::<()>(addr);
            // SAFETY: `dlg_proc` adalah `DLGPROC` Win64 yang didaftarkan pada dialog.
            let func: extern "win64" fn(u64, u32, u64, i64) -> i64 =
                unsafe { core::mem::transmute(ptr) };
            let handled = func(hwnd, msg, w_param, l_param);
            if handled != 0 {
                let direct_ret = msg == WM_INITDIALOG
                    || (WM_CTLCOLORMSGBOX..=WM_CTLCOLORSTATIC).contains(&msg)
                    || msg == WM_COMPAREITEM
                    || msg == WM_VKEYTOITEM
                    || msg == WM_CHARTOITEM
                    || msg == WM_QUERYDRAGICON;
                if direct_ret {
                    return handled;
                }
                let res = user32_get_window_long_ptr_w(hwnd, DWLP_MSGRESULT);
                return i64::from_ne_bytes(res.to_ne_bytes());
            }
        }
    }
    user32_def_window_proc_w(hwnd, msg, w_param, l_param)
}

fn create_dialog_indirect_internal(
    h_inst: u64,
    template_ptr: *const u8,
    owner: u64,
    dlg_proc: u64,
    init_param: i64,
) -> u64 {
    // SAFETY: `template_ptr` berasal dari `CreateDialogIndirectParam*` / `LoadResource`.
    let Some(tpl) = (unsafe { parse_dlg_template(template_ptr) }) else {
        return 0;
    };
    // Dialog base units default Windows (96 DPI): xBase=8, yBase=16.
    let x_px = (i32::from(tpl.x) * 8) / 4;
    let y_px = (i32::from(tpl.y) * 16) / 8;
    let w_px = ((i32::from(tpl.cx) * 8) / 4).max(16);
    let h_px = ((i32::from(tpl.cy) * 16) / 8).max(16);

    static DIALOG_CLASS_W: [u16; 7] = [
        b'#' as u16, b'3' as u16, b'2' as u16, b'7' as u16, b'7' as u16, b'0' as u16, 0,
    ];
    let class_ptr: *const u16 = if !tpl.class_name.is_empty() {
        tpl.class_name.as_ptr()
    } else if tpl.class_atom != 0 {
        core::ptr::with_exposed_provenance::<u16>(usize::from(tpl.class_atom))
    } else {
        DIALOG_CLASS_W.as_ptr()
    };
    let title_ptr: *const u16 = if !tpl.title.is_empty() {
        tpl.title.as_ptr()
    } else {
        core::ptr::null()
    };

    let create_style = tpl.style & !WS_VISIBLE;
    let hwnd = user32_create_window_ex_w(
        tpl.ex_style,
        class_ptr,
        title_ptr,
        create_style,
        x_px,
        y_px,
        w_px,
        h_px,
        owner,
        0,
        h_inst,
        core::ptr::null_mut(),
    );
    if hwnd == 0 {
        return 0;
    }

    let _ = user32_set_window_long_ptr_w(hwnd, DWLP_DLGPROC, dlg_proc);

    // Buat semua child controls sesuai `DLGITEMTEMPLATE` / `DLGITEMTEMPLATEEX`.
    let mut p = tpl.items_ptr;
    let mut first_child: u64 = 0;
    for _ in 0..tpl.cdit {
        // SAFETY: Setiap item template sejajar 4-byte di dalam resource dialog.
        unsafe {
            align_ptr_4(&mut p);
            let (item_ex, item_style, ix, iy, icx, icy, item_id) = if tpl.is_ex {
                let _help_id = read_u32_advance(&mut p);
                let ex = read_u32_advance(&mut p);
                let st = read_u32_advance(&mut p);
                let vx = read_u16_advance(&mut p) as i16;
                let vy = read_u16_advance(&mut p) as i16;
                let vcx = read_u16_advance(&mut p) as i16;
                let vcy = read_u16_advance(&mut p) as i16;
                let id = u64::from(read_u32_advance(&mut p));
                (ex, st, vx, vy, vcx, vcy, id)
            } else {
                let st = read_u32_advance(&mut p);
                let ex = read_u32_advance(&mut p);
                let vx = read_u16_advance(&mut p) as i16;
                let vy = read_u16_advance(&mut p) as i16;
                let vcx = read_u16_advance(&mut p) as i16;
                let vcy = read_u16_advance(&mut p) as i16;
                let id = u64::from(read_u16_advance(&mut p));
                (ex, st, vx, vy, vcx, vcy, id)
            };
            let (c_atom, c_name) = read_sz_or_ord(&mut p);
            let (_t_atom, t_name) = read_sz_or_ord(&mut p);
            let extra_cnt = read_u16_advance(&mut p);
            if extra_cnt > 0 {
                p = p.add(usize::from(extra_cnt));
            }
            let ctrl_cls_ptr: *const u16 = if !c_name.is_empty() {
                c_name.as_ptr()
            } else {
                builtin_ctrl_class_for_atom(c_atom).as_ptr()
            };
            let ctrl_title_ptr: *const u16 = if !t_name.is_empty() {
                t_name.as_ptr()
            } else {
                core::ptr::null()
            };
            let child = user32_create_window_ex_w(
                item_ex,
                ctrl_cls_ptr,
                ctrl_title_ptr,
                item_style | WS_CHILD,
                (i32::from(ix) * 8) / 4,
                (i32::from(iy) * 16) / 8,
                ((i32::from(icx) * 8) / 4).max(1),
                ((i32::from(icy) * 16) / 8).max(1),
                hwnd,
                item_id,
                h_inst,
                core::ptr::null_mut(),
            );
            if first_child == 0 && child != 0 {
                first_child = child;
            }
        }
    }

    if dlg_proc != 0 {
        let _ = user32_send_message_w(hwnd, WM_SETFONT, 0, 0);
        let _ = user32_send_message_w(hwnd, WM_INITDIALOG, first_child, init_param);
    }

    if (tpl.style & WS_VISIBLE) != 0 {
        let _ = user32_show_window(hwnd, 1);
    }
    hwnd
}

pub(super) extern "win64" fn user32_create_dialog_indirect_param_w(
    h_inst: u64,
    template: *const u8,
    owner: u64,
    dlg_proc: u64,
    init_param: i64,
) -> u64 {
    create_dialog_indirect_internal(h_inst, template, owner, dlg_proc, init_param)
}

pub(super) extern "win64" fn user32_create_dialog_indirect_param_aorw(
    h_inst: u64,
    template: *const u8,
    owner: u64,
    dlg_proc: u64,
    init_param: i64,
    _flags: u32,
) -> u64 {
    create_dialog_indirect_internal(h_inst, template, owner, dlg_proc, init_param)
}

pub(super) extern "win64" fn user32_create_dialog_param_w(
    h_inst: u64,
    template_name: *const u16,
    owner: u64,
    dlg_proc: u64,
    init_param: i64,
) -> u64 {
    use portable_executable::SymbolLookup;
    let resolve_k32 = |n: &str| -> Option<usize> {
        let va = linux_host::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name(n))?;
        usize::try_from(va.as_u64()).ok()
    };
    let (Some(find_a), Some(load_a), Some(lock_a)) = (
        resolve_k32("FindResourceW"),
        resolve_k32("LoadResource"),
        resolve_k32("LockResource"),
    ) else {
        return 0;
    };
    let find_fn: extern "win64" fn(u64, *const u16, *const u16) -> u64 =
        // SAFETY: Resolved kernel32 resource export matches the Win64 function pointer signature.
        unsafe { core::mem::transmute(core::ptr::with_exposed_provenance::<()>(find_a)) };
    let load_fn: extern "win64" fn(u64, u64) -> u64 =
        // SAFETY: Resolved kernel32 resource export matches the Win64 function pointer signature.
        unsafe { core::mem::transmute(core::ptr::with_exposed_provenance::<()>(load_a)) };
    let lock_fn: extern "win64" fn(u64) -> *const u8 =
        // SAFETY: Resolved kernel32 resource export matches the Win64 function pointer signature.
        unsafe { core::mem::transmute(core::ptr::with_exposed_provenance::<()>(lock_a)) };
    let rt_dialog = core::ptr::with_exposed_provenance::<u16>(5);
    let h_res = find_fn(h_inst, template_name, rt_dialog);
    if h_res == 0 {
        return 0;
    }
    let h_glob = load_fn(h_inst, h_res);
    let tpl = lock_fn(h_glob);
    if tpl.is_null() {
        return 0;
    }
    create_dialog_indirect_internal(h_inst, tpl, owner, dlg_proc, init_param)
}

fn run_modal_dialog_loop(hwnd: u64) -> i64 {
    let mut msg = MsgLayout::default();
    loop {
        let ended = {
            let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            if guard.registry.get(WindowHandle(hwnd)).is_none() {
                Some(guard.window_meta.get(&hwnd).map_or(0, |m| m.dlg_result))
            } else if let Some(m) = guard.window_meta.get(&hwnd)
                && m.dlg_ended
            {
                Some(m.dlg_result)
            } else {
                None
            }
        };
        if let Some(res) = ended {
            let _ = user32_destroy_window(hwnd);
            return res;
        }
        let r = user32_get_message_w(&mut msg, 0, 0, 0);
        if r <= 0 {
            let res = {
                let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                guard.window_meta.get(&hwnd).map_or(0, |m| m.dlg_result)
            };
            let _ = user32_destroy_window(hwnd);
            return res;
        }
        let _ = user32_translate_message(&msg);
        let _ = user32_dispatch_message_w(&msg);
    }
}

pub(super) extern "win64" fn user32_dialog_box_indirect_param_w(
    h_inst: u64,
    template: *const u8,
    owner: u64,
    dlg_proc: u64,
    init_param: i64,
) -> i64 {
    let hwnd = create_dialog_indirect_internal(h_inst, template, owner, dlg_proc, init_param);
    if hwnd == 0 {
        return -1;
    }
    run_modal_dialog_loop(hwnd)
}

pub(super) extern "win64" fn user32_dialog_box_param_w(
    h_inst: u64,
    template_name: *const u16,
    owner: u64,
    dlg_proc: u64,
    init_param: i64,
) -> i64 {
    let hwnd = user32_create_dialog_param_w(h_inst, template_name, owner, dlg_proc, init_param);
    if hwnd == 0 {
        return -1;
    }
    run_modal_dialog_loop(hwnd)
}

pub(super) extern "win64" fn user32_end_dialog(hwnd: u64, result: i64) -> i32 {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let meta = guard.window_meta.entry(hwnd).or_default();
    meta.dlg_ended = true;
    meta.dlg_result = result;
    MSG_WAKE_CV.notify_all();
    1
}

pub(super) extern "win64" fn user32_get_dlg_item(parent: u64, ctrl_id: i32) -> u64 {
    let target_id = u64::from(u32::from_ne_bytes(ctrl_id.to_ne_bytes()));
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    for (&hwnd, meta) in &guard.window_meta {
        if meta.parent == parent && (meta.ctrl_id & 0xFFFF_FFFF) == target_id {
            return hwnd;
        }
    }
    0
}

pub(super) extern "win64" fn user32_get_dlg_ctrl_id(hwnd: u64) -> i32 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let id = guard.window_meta.get(&hwnd).map_or(0, |m| m.ctrl_id);
    i32::from_ne_bytes(u32::try_from(id & 0xFFFF_FFFF).unwrap_or(0).to_ne_bytes())
}

pub(super) extern "win64" fn user32_set_dlg_item_text_w(
    parent: u64,
    ctrl_id: i32,
    text: *const u16,
) -> i32 {
    let child = user32_get_dlg_item(parent, ctrl_id);
    if child == 0 {
        return 0;
    }
    let _ = user32_send_message_w(
        child,
        0x000C, /* WM_SETTEXT */
        0,
        i64::from_ne_bytes(u64::try_from(text.addr()).unwrap_or(0).to_ne_bytes()),
    );
    1
}

pub(super) extern "win64" fn user32_set_dlg_item_text_a(
    parent: u64,
    ctrl_id: i32,
    text: *const u8,
) -> i32 {
    let s = read_ansi_lossy(text, 4096);
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    wide.push(0);
    user32_set_dlg_item_text_w(parent, ctrl_id, wide.as_ptr())
}

pub(super) extern "win64" fn user32_get_dlg_item_text_w(
    parent: u64,
    ctrl_id: i32,
    buf: *mut u16,
    max_chars: i32,
) -> u32 {
    let child = user32_get_dlg_item(parent, ctrl_id);
    if child == 0 {
        if !buf.is_null() && max_chars > 0 {
            // SAFETY: Output buffer pointer was null-checked and has space for the NUL terminator.
            unsafe { buf.write_unaligned(0) };
        }
        return 0;
    }
    let n = user32_send_message_w(
        child,
        0x000D, /* WM_GETTEXT */
        u64::try_from(max_chars.max(0)).unwrap_or(0),
        i64::from_ne_bytes(u64::try_from(buf.addr()).unwrap_or(0).to_ne_bytes()),
    );
    u32::try_from(n.max(0)).unwrap_or(0)
}

pub(super) extern "win64" fn user32_send_dlg_item_message_w(
    parent: u64,
    ctrl_id: i32,
    msg: u32,
    w_param: u64,
    l_param: i64,
) -> i64 {
    let child = user32_get_dlg_item(parent, ctrl_id);
    if child == 0 {
        return 0;
    }
    user32_send_message_w(child, msg, w_param, l_param)
}

pub(super) extern "win64" fn user32_is_dialog_message_w(_dlg: u64, _msg: *const MsgLayout) -> i32 {
    0
}

pub(super) extern "win64" fn user32_get_dialog_base_units() -> i32 {
    (16 << 16) | 8
}

pub(super) extern "win64" fn user32_map_dialog_rect(_dlg: u64, rect: *mut RectLayout) -> i32 {
    if rect.is_null() {
        return 0;
    }
    // SAFETY: `rect` diverifikasi non-null dan writable 16 byte.
    unsafe {
        let r = &mut *rect;
        r.left = (r.left * 8) / 4;
        r.right = (r.right * 8) / 4;
        r.top = (r.top * 16) / 8;
        r.bottom = (r.bottom * 16) / 8;
    }
    1
}

pub(super) extern "win64" fn user32_get_next_dlg_tab_item(
    parent: u64,
    _ctrl: u64,
    _prev: i32,
) -> u64 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    for (&hwnd, meta) in &guard.window_meta {
        if meta.parent == parent {
            return hwnd;
        }
    }
    0
}

pub(super) fn resolve_dialog_symbol(name: &str) -> Option<usize> {
    let raw = match name {
        "CreateDialogIndirectParamW" | "CreateDialogIndirectParamA" => {
            (user32_create_dialog_indirect_param_w as *const ()).addr()
        }
        "CreateDialogIndirectParamAorW" => {
            (user32_create_dialog_indirect_param_aorw as *const ()).addr()
        }
        "CreateDialogParamW" | "CreateDialogParamA" => {
            (user32_create_dialog_param_w as *const ()).addr()
        }
        "DialogBoxIndirectParamW" | "DialogBoxIndirectParamA" => {
            (user32_dialog_box_indirect_param_w as *const ()).addr()
        }
        "DialogBoxParamW" | "DialogBoxParamA" => (user32_dialog_box_param_w as *const ()).addr(),
        "DefDlgProcW" | "DefDlgProcA" => (user32_def_dlg_proc_w as *const ()).addr(),
        "EndDialog" => (user32_end_dialog as *const ()).addr(),
        "GetDlgItem" => (user32_get_dlg_item as *const ()).addr(),
        "GetDlgCtrlID" => (user32_get_dlg_ctrl_id as *const ()).addr(),
        "SetDlgItemTextW" => (user32_set_dlg_item_text_w as *const ()).addr(),
        "SetDlgItemTextA" => (user32_set_dlg_item_text_a as *const ()).addr(),
        "GetDlgItemTextW" => (user32_get_dlg_item_text_w as *const ()).addr(),
        "SendDlgItemMessageW" | "SendDlgItemMessageA" => {
            (user32_send_dlg_item_message_w as *const ()).addr()
        }
        "IsDialogMessageW" | "IsDialogMessageA" | "IsDialogMessage" => {
            (user32_is_dialog_message_w as *const ()).addr()
        }
        "GetDialogBaseUnits" => (user32_get_dialog_base_units as *const ()).addr(),
        "MapDialogRect" => (user32_map_dialog_rect as *const ()).addr(),
        "GetNextDlgTabItem" | "GetNextDlgGroupItem" => {
            (user32_get_next_dlg_tab_item as *const ()).addr()
        }
        _ => return None,
    };
    Some(raw)
}
