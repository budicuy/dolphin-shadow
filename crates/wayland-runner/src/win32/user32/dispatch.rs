// Copyright (c) budicuy by dolphin developer 2026
//! `SendMessageCallbackW`, `wvsprintfA/W`, dan resolver kanonik `resolve_user32_symbol`.

use super::*;


use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::symbols::{SymbolId, SymbolRegistry};




pub(super) extern "win64" fn user32_send_message_callback_w(
    hwnd: u64,
    msg: u32,
    w_param: u64,
    l_param: i64,
    callback: Option<extern "win64" fn(u64, u32, u64, i64)>,
    data: u64,
) -> i32 {
    let result = user32_send_message_w(hwnd, msg, w_param, l_param);
    if let Some(cb) = callback {
        cb(hwnd, msg, data, result);
    }
    1
}

pub(super) fn parse_format_uint(bytes: &[u8], idx: &mut usize) -> usize {
    let mut val = 0usize;
    while *idx < bytes.len() && bytes[*idx].is_ascii_digit() {
        val = val
            .saturating_mul(10)
            .saturating_add(usize::from(bytes[*idx] - b'0'))
            .min(1024);
        *idx += 1;
    }
    val
}

pub(super) fn push_padded_field(
    out: &mut Vec<u8>,
    prefix: &[u8],
    body: &[u8],
    width: usize,
    left_align: bool,
    zero_pad: bool,
) {
    let content_len = prefix.len().saturating_add(body.len());
    let pad = width.saturating_sub(content_len);
    if left_align {
        out.extend_from_slice(prefix);
        out.extend_from_slice(body);
        for _ in 0..pad {
            out.push(b' ');
        }
    } else if zero_pad {
        out.extend_from_slice(prefix);
        for _ in 0..pad {
            out.push(b'0');
        }
        out.extend_from_slice(body);
    } else {
        for _ in 0..pad {
            out.push(b' ');
        }
        out.extend_from_slice(prefix);
        out.extend_from_slice(body);
    }
}

pub(super) extern "win64" fn user32_wvsprintf_a(
    out_buf: *mut u8,
    fmt_ptr: *const u8,
    args_ptr: *const u64,
) -> i32 {
    if out_buf.is_null() || fmt_ptr.is_null() {
        return 0;
    }
    let fmt_str = read_ansi_lossy(fmt_ptr, 1024);
    let fmt = fmt_str.as_bytes();
    let mut out = Vec::<u8>::with_capacity(fmt.len().saturating_add(32));
    let mut idx = 0usize;
    let mut arg_idx = 0usize;
    while idx < fmt.len() && out.len() < 1023 {
        if fmt[idx] == b'%' && idx + 1 < fmt.len() {
            idx += 1;
            if fmt[idx] == b'%' {
                out.push(b'%');
                idx += 1;
                continue;
            }
            let mut left_align = false;
            let mut force_sign = false;
            let mut space_sign = false;
            let mut alt_form = false;
            let mut zero_pad = false;
            while idx < fmt.len() {
                match fmt[idx] {
                    b'-' => left_align = true,
                    b'+' => force_sign = true,
                    b' ' => space_sign = true,
                    b'#' => alt_form = true,
                    b'0' => zero_pad = true,
                    _ => break,
                }
                idx += 1;
            }
            let width = parse_format_uint(fmt, &mut idx);
            let precision = if idx < fmt.len() && fmt[idx] == b'.' {
                idx += 1;
                Some(parse_format_uint(fmt, &mut idx))
            } else {
                None
            };
            let mut is_wide_int = false;
            if idx < fmt.len() {
                if fmt[idx] == b'I'
                    && idx + 2 < fmt.len()
                    && fmt[idx + 1] == b'6'
                    && fmt[idx + 2] == b'4'
                {
                    is_wide_int = true;
                    idx += 3;
                } else if fmt[idx] == b'l' {
                    if idx + 1 < fmt.len() && fmt[idx + 1] == b'l' {
                        is_wide_int = true;
                        idx += 2;
                    } else {
                        // Windows x64 `long` is 32-bit; `val` is still read from a 64-bit slot.
                        idx += 1;
                    }
                } else if fmt[idx] == b'h' {
                    idx += 1;
                }
            }
            if idx >= fmt.len() {
                break;
            }
            let spec = fmt[idx];
            if spec == b'%' {
                out.push(b'%');
                idx += 1;
                continue;
            }
            let val = if args_ptr.is_null() {
                0u64
            } else {
                // SAFETY: Mengambil argumen variadik 64-bit berurutan dari slot `va_list`.
                let v = unsafe { args_ptr.add(arg_idx).read_unaligned() };
                arg_idx += 1;
                v
            };
            match spec {
                b'd' | b'i' => {
                    let signed = if is_wide_int {
                        val.cast_signed()
                    } else {
                        i64::from(
                            u32::try_from(val & 0xFFFF_FFFF)
                                .unwrap_or(0)
                                .cast_signed(),
                        )
                    };
                    let (prefix, mag) = if signed < 0 {
                        (&b"-"[..], signed.unsigned_abs())
                    } else if force_sign {
                        (&b"+"[..], signed.unsigned_abs())
                    } else if space_sign {
                        (&b" "[..], signed.unsigned_abs())
                    } else {
                        (&b""[..], signed.unsigned_abs())
                    };
                    let body = format!("{mag}");
                    push_padded_field(
                        &mut out,
                        prefix,
                        body.as_bytes(),
                        width,
                        left_align,
                        zero_pad && precision.is_none(),
                    );
                }
                b'u' => {
                    let mag = if is_wide_int { val } else { val & 0xFFFF_FFFF };
                    let body = format!("{mag}");
                    push_padded_field(
                        &mut out,
                        b"",
                        body.as_bytes(),
                        width,
                        left_align,
                        zero_pad && precision.is_none(),
                    );
                }
                b'x' | b'X' => {
                    let mag = if is_wide_int { val } else { val & 0xFFFF_FFFF };
                    let body = if spec == b'x' {
                        format!("{mag:x}")
                    } else {
                        format!("{mag:X}")
                    };
                    let prefix = if alt_form && mag != 0 {
                        if spec == b'x' { &b"0x"[..] } else { &b"0X"[..] }
                    } else {
                        &b""[..]
                    };
                    push_padded_field(
                        &mut out,
                        prefix,
                        body.as_bytes(),
                        width,
                        left_align,
                        zero_pad && precision.is_none(),
                    );
                }
                b'p' => {
                    let body = format!("{val:016x}");
                    push_padded_field(&mut out, b"", body.as_bytes(), width, left_align, false);
                }
                b's' => {
                    let sp =
                        core::ptr::with_exposed_provenance::<u8>(usize::try_from(val).unwrap_or(0));
                    let s = if sp.is_null() {
                        String::new()
                    } else {
                        read_ansi_lossy(sp, 512)
                    };
                    let slice = match precision {
                        Some(p) => &s.as_bytes()[..s.len().min(p)],
                        None => s.as_bytes(),
                    };
                    push_padded_field(&mut out, b"", slice, width, left_align, false);
                }
                b'c' => {
                    let ch = [u8::try_from(val & 0xFF).unwrap_or(b'?')];
                    push_padded_field(&mut out, b"", &ch, width, left_align, false);
                }
                other => {
                    out.push(b'%');
                    out.push(other);
                }
            }
            idx += 1;
        } else {
            out.push(fmt[idx]);
            idx += 1;
        }
    }
    let write_len = out.len().min(1023);
    // SAFETY: `out_buf` writable hingga `write_len + 1` byte (batas dokumen `wvsprintfA` 1024 byte).
    unsafe {
        core::ptr::copy_nonoverlapping(out.as_ptr(), out_buf, write_len);
        *out_buf.add(write_len) = 0;
    }
    i32::try_from(write_len).unwrap_or(0)
}

core::arch::global_asm!(
    ".globl user32_wsprintf_a_entry",
    "user32_wsprintf_a_entry:",
    "mov [rsp + 0x18], r8",
    "mov [rsp + 0x20], r9",
    "lea r8, [rsp + 0x18]",
    "jmp {target}",
    target = sym user32_wvsprintf_a,
);

unsafe extern "win64" {
    /// Trampoline ABI Win64 `wsprintfA` yang merakit `va_list` di shadow space pemanggil.
    pub(super) fn user32_wsprintf_a_entry();
}

pub fn resolve_user32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let direct = match name {
        "EnumDisplaySettingsA" => Some((user32_enum_display_settings_a as *const ()).addr()),
        "MapVirtualKeyExA" => Some((stubs::u32_map_virtual_key_ex_w as *const ()).addr()),
        "wsprintfA" => Some((user32_wsprintf_a_entry as *const ()).addr()),
        _ => None,
    };
    if let Some(raw) = direct {
        return Some(VirtualAddress::new(u64::try_from(raw).ok()?));
    }
    if let Some(raw) = resolve_user32_ext_base(name) {
        return Some(VirtualAddress::new(u64::try_from(raw).ok()?));
    }
    let Some(id) = SymbolRegistry::graphics_base().resolve("user32.dll", name) else {
        return super::compat_ext::resolve_user32_compat_ext_symbol(name);
    };
    let raw = match id {
        SymbolId::AdjustWindowRectEx => (user32_adjust_window_rect_ex as *const ()).addr(),
        SymbolId::ChangeDisplaySettingsExW => {
            (user32_change_display_settings_ex_w as *const ()).addr()
        }
        SymbolId::CreateWindowExW => (user32_create_window_ex_w as *const ()).addr(),
        SymbolId::DefWindowProcW => (user32_def_window_proc_w as *const ()).addr(),
        SymbolId::DestroyWindow => (user32_destroy_window as *const ()).addr(),
        SymbolId::DisplayConfigGetDeviceInfo => {
            (user32_display_config_get_device_info as *const ()).addr()
        }
        SymbolId::EnumDisplayMonitors => (user32_enum_display_monitors as *const ()).addr(),
        SymbolId::EnumDisplaySettingsW => (user32_enum_display_settings_w as *const ()).addr(),
        SymbolId::GetClientRect => (user32_get_client_rect as *const ()).addr(),
        SymbolId::GetDisplayConfigBufferSizes => {
            (user32_get_display_config_buffer_sizes as *const ()).addr()
        }
        SymbolId::GetForegroundWindow => (user32_get_foreground_window as *const ()).addr(),
        SymbolId::GetMenu => (user32_get_menu as *const ()).addr(),
        SymbolId::GetMonitorInfoW => (user32_get_monitor_info_w as *const ()).addr(),
        SymbolId::GetWindowLongPtrA => (user32_get_window_long_ptr_a as *const ()).addr(),
        SymbolId::GetWindowLongW => (user32_get_window_long_w as *const ()).addr(),
        SymbolId::GetWindowRect => (user32_get_window_rect as *const ()).addr(),
        SymbolId::IsWindow => (user32_is_window as *const ()).addr(),
        SymbolId::MonitorFromPoint => (user32_monitor_from_point as *const ()).addr(),
        SymbolId::MoveWindow => (user32_move_window as *const ()).addr(),
        SymbolId::OffsetRect => (user32_offset_rect as *const ()).addr(),
        SymbolId::QueryDisplayConfig => (user32_query_display_config as *const ()).addr(),
        SymbolId::RegisterClassExW => (user32_register_class_ex_w as *const ()).addr(),
        SymbolId::SetRect => (user32_set_rect as *const ()).addr(),
        SymbolId::SetWindowLongW => (user32_set_window_long_w as *const ()).addr(),
        SymbolId::SetWindowPos => (user32_set_window_pos as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(raw).ok()?))
}

