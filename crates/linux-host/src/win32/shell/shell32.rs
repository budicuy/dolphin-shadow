// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi `shell32.dll` (`CommandLineToArgvW`, `SHGetFolderPath`/`KnownFolderPath`, dll.).

extern crate alloc;

use crate::win32::advapi32::registry_store::*;

// --- `shell32.dll` ---

extern "win64" fn shell32_sh_get_known_folder_path(
    rfid: *const [u8; 16],
    _flags: u32,
    _token: u64,
    path_out: *mut *mut u16,
) -> u32 {
    if rfid.is_null() || path_out.is_null() {
        return 0x8007_0057; // E_INVALIDARG
    }
    // SAFETY: `rfid` menunjuk GUID 16 byte.
    let guid = unsafe { rfid.read() };
    let path_str = if guid == FOLDERID_LOCAL_APP_DATA_LOW {
        r"C:\users\player\AppData\LocalLow"
    } else if guid == FOLDERID_LOCAL_APP_DATA {
        r"C:\users\player\AppData\Local"
    } else if guid == FOLDERID_ROAMING_APP_DATA {
        r"C:\users\player\AppData\Roaming"
    } else {
        r"C:\users\player"
    };
    let wide = utf8_to_utf16le(path_str);
    let byte_len = u64::try_from((wide.len() + 1) * 2).unwrap_or(64);
    let buf = win64_heap_alloc(windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0, 8, byte_len)
        .cast::<u16>();
    if buf.is_null() {
        return 0x8007_000E;
    }
    for (i, &u) in wide.iter().enumerate() {
        // SAFETY: `buf` dialokasikan sepanjang `(wide.len() + 1) * 2` byte.
        unsafe { buf.add(i).write_unaligned(u) };
    }
    // SAFETY: null terminator di akhir buffer.
    unsafe { buf.add(wide.len()).write_unaligned(0) };
    // SAFETY: `path_out` non-null writable 8 byte.
    unsafe { path_out.write(buf) };
    0
}

extern "win64" fn shell32_sh_get_folder_path_w(
    _hwnd: u64,
    csidl: i32,
    _token: u64,
    _flags: u32,
    out: *mut u16,
) -> u32 {
    let base = csidl & 0xFF;
    let path = match base {
        0x1A => r"C:\users\player\AppData\Roaming",
        0x1C => r"C:\users\player\AppData\Local",
        _ => r"C:\users\player",
    };
    let _ = write_wide_out(out, 260, path);
    0
}

extern "win64" fn shell32_sh_get_folder_path_a(
    _hwnd: u64,
    csidl: i32,
    _token: u64,
    _flags: u32,
    out: *mut u8,
) -> u32 {
    let base = csidl & 0xFF;
    let path = match base {
        0x1A => r"C:\users\player\AppData\Roaming",
        0x1C => r"C:\users\player\AppData\Local",
        _ => r"C:\users\player",
    };
    let _ = write_ansi_out(out, 260, path);
    0
}

/// parse_windows_command_line_argv - Mengurai command line sesuai aturan resmi `CommandLineToArgvW`.
///
/// Menangani `argv[0]` tanpa escaping backslash, aturan `2n`/`2n+1` backslash sebelum tanda kutip
/// ganda (`\"`, `\\"`), double-quote `""` di dalam kutipan, serta argumen kosong `""`.
pub(crate) fn parse_windows_command_line_argv(s: &str) -> alloc::vec::Vec<alloc::string::String> {
    let mut parts = alloc::vec::Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let len = bytes.len();

    while i < len && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    if i >= len {
        parts.push(alloc::string::String::from("app.exe"));
        return parts;
    }

    // `argv[0]`: backslash diperlakukan literal; hanya tanda kutip ganda yang membatasi spasi.
    let mut first = alloc::string::String::new();
    if bytes[i] == b'"' {
        i += 1;
        let start = i;
        while i < len && bytes[i] != b'"' {
            i += 1;
        }
        first.push_str(s.get(start..i).unwrap_or(""));
        if i < len && bytes[i] == b'"' {
            i += 1;
        }
    } else {
        let start = i;
        while i < len && !matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        first.push_str(s.get(start..i).unwrap_or(""));
    }
    parts.push(first);

    // Argumen selanjutnya mengikuti aturan escaping `2n` / `2n+1` backslash Windows CRT.
    loop {
        while i < len && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= len {
            break;
        }
        let mut arg = alloc::string::String::new();
        let mut in_quote = false;
        while i < len {
            let mut bs = 0usize;
            while i < len && bytes[i] == b'\\' {
                bs += 1;
                i += 1;
            }
            if i < len && bytes[i] == b'"' {
                for _ in 0..(bs / 2) {
                    arg.push('\\');
                }
                if bs % 2 == 1 {
                    arg.push('"');
                } else if in_quote && i + 1 < len && bytes[i + 1] == b'"' {
                    arg.push('"');
                    i += 1;
                } else {
                    in_quote = !in_quote;
                }
                i += 1;
            } else {
                for _ in 0..bs {
                    arg.push('\\');
                }
                if i >= len || (!in_quote && matches!(bytes[i], b' ' | b'\t')) {
                    break;
                }
                if let Some(ch) = s.get(i..).and_then(|rest| rest.chars().next()) {
                    arg.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
        }
        parts.push(arg);
    }
    parts
}

extern "win64" fn shell32_command_line_to_argv_w(
    cmd: *const u16,
    argc_out: *mut i32,
) -> *mut *mut u16 {
    if argc_out.is_null() {
        return core::ptr::null_mut();
    }
    let text = read_wide_bytes(cmd).unwrap_or_default();
    let s = core::str::from_utf8(&text).unwrap_or("app.exe");
    let parts = parse_windows_command_line_argv(s);
    let ptr_table_bytes = u64::try_from(parts.len() * 8).unwrap_or(8);
    let table = win64_heap_alloc(
        windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0,
        8,
        ptr_table_bytes,
    )
    .cast::<*mut u16>();
    if table.is_null() {
        return core::ptr::null_mut();
    }
    for (i, part) in parts.iter().enumerate() {
        let wide = utf8_to_utf16le(part);
        let buf = win64_heap_alloc(
            windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0,
            8,
            u64::try_from((wide.len() + 1) * 2).unwrap_or(2),
        )
        .cast::<u16>();
        if !buf.is_null() {
            for (j, &u) in wide.iter().enumerate() {
                // SAFETY: `j < wide.len()`.
                unsafe { buf.add(j).write_unaligned(u) };
            }
            // SAFETY: null terminator.
            unsafe { buf.add(wide.len()).write_unaligned(0) };
        }
        // SAFETY: `i < parts.len()`.
        unsafe { table.add(i).write(buf) };
    }
    // SAFETY: `argc_out` writable 4 byte.
    unsafe { argc_out.write(i32::try_from(parts.len()).unwrap_or(1)) };
    table
}

define_traced_stub!(sh32_stub_file_op, "shell32.dll", "SHFileOperationW", StubReturnKind::Zero);
define_traced_stub!(sh32_stub_exec, "shell32.dll", "ShellExecuteW", StubReturnKind::Win32Error(120));

/// resolve_shell32_symbol - Resolver modul builtin `shell32.dll`.
pub fn resolve_shell32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let name = match lookup {
        SymbolLookup::Name(n) => n,
        SymbolLookup::Ordinal(_) => return crate::cef_os_wave5b::resolve_shell32_wave5b_symbol(lookup),
    };
    let addr = match name {
        "SHGetKnownFolderPath" => (shell32_sh_get_known_folder_path as *const ()).addr(),
        "SHGetFolderPathW" => (shell32_sh_get_folder_path_w as *const ()).addr(),
        "SHGetFolderPathA" => (shell32_sh_get_folder_path_a as *const ()).addr(),
        "CommandLineToArgvW" => (shell32_command_line_to_argv_w as *const ()).addr(),
        "SHFileOperationW" => (sh32_stub_file_op as *const ()).addr(),
        "ShellExecuteW" => (sh32_stub_exec as *const ()).addr(),
        _ => return crate::cef_os_wave5b::resolve_shell32_wave5b_symbol(lookup),
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

