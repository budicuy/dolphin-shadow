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
    let path = csidl_special_folder_path(csidl);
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
    let path = csidl_special_folder_path(csidl);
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
        SymbolLookup::Ordinal(_) => return resolve_shell32_ext_symbol(lookup),
    };
    let addr = match name {
        "SHGetKnownFolderPath" => (shell32_sh_get_known_folder_path as *const ()).addr(),
        "SHGetFolderPathW" => (shell32_sh_get_folder_path_w as *const ()).addr(),
        "SHGetFolderPathA" => (shell32_sh_get_folder_path_a as *const ()).addr(),
        "CommandLineToArgvW" => (shell32_command_line_to_argv_w as *const ()).addr(),
        "SHFileOperationW" => (sh32_stub_file_op as *const ()).addr(),
        "ShellExecuteW" => (sh32_stub_exec as *const ()).addr(),
        _ => return resolve_shell32_ext_symbol(lookup),
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}



fn csidl_special_folder_path(csidl: i32) -> &'static str {
    match csidl & 0x00FF {
        0x001A => r"C:\users\player\AppData\Roaming",
        0x001C => r"C:\users\player\AppData\Local",
        0x0023 => r"C:\ProgramData",
        0x0024 => r"C:\windows",
        0x0025 => r"C:\windows\system32",
        0x0026 => r"C:\Program Files",
        0x0029 => r"C:\windows\syswow64",
        0x002A => r"C:\Program Files (x86)",
        0x002E => r"C:\users\Public\Documents",
        _ => r"C:\users\player\AppData\Local",
    }
}

extern "win64" fn shell32_sh_get_special_folder_path_w(
    _hwnd: u64,
    out_buf: *mut u16,
    csidl: i32,
    _create: i32,
) -> i32 {
    if out_buf.is_null() {
        return 0;
    }
    let fallback = windows_runtime::core::unicode::utf8_to_utf16le(csidl_special_folder_path(csidl));
    // SAFETY: Kontrak `SHGetSpecialFolderPathW` menjamin buffer `MAX_PATH` (260 unit UTF-16).
    unsafe {
        core::ptr::copy_nonoverlapping(fallback.as_ptr(), out_buf, fallback.len());
        out_buf.add(fallback.len()).write(0);
    }
    1
}

extern "win64" fn shell32_sh_get_special_folder_path_a(
    _hwnd: u64,
    out_buf: *mut u8,
    csidl: i32,
    _create: i32,
) -> i32 {
    if out_buf.is_null() {
        return 0;
    }
    let path = csidl_special_folder_path(csidl).as_bytes();
    // SAFETY: Kontrak `SHGetSpecialFolderPathA` menjamin buffer `MAX_PATH` (260 byte).
    unsafe {
        core::ptr::copy_nonoverlapping(path.as_ptr(), out_buf, path.len());
        out_buf.add(path.len()).write(0);
    }
    1
}

pub(crate) extern "win64" fn sh32_ord_680() -> i32 {
    i32::from(crate::win32::advapi32::is_process_elevated())
}

extern "win64" fn shell32_init_network_address_control() -> i32 {
    1
}

extern "win64" fn shell32_sh_get_folder_path_and_sub_dir_w(
    hwnd: u64,
    csidl: i32,
    token: u64,
    flags: u32,
    sub_dir: *const u16,
    out: *mut u16,
) -> u32 {
    let hr = shell32_sh_get_folder_path_w(hwnd, csidl, token, flags, out);
    if hr != 0 || out.is_null() || sub_dir.is_null() {
        return hr;
    }
    let mut base_len = 0usize;
    while base_len < 259 {
        // SAFETY: `out` berkapasitas `MAX_PATH` (260) unit UTF-16LE.
        if unsafe { out.add(base_len).read_unaligned() } == 0 {
            break;
        }
        base_len += 1;
    }
    let mut sub_len = 0usize;
    while sub_len < 259 {
        // SAFETY: `sub_dir` NUL-terminated UTF-16LE.
        if unsafe { sub_dir.add(sub_len).read_unaligned() } == 0 {
            break;
        }
        sub_len += 1;
    }
    if sub_len > 0 && base_len + 1 + sub_len < 260 {
        // SAFETY: Berada dalam kapasitas `MAX_PATH`.
        unsafe {
            out.add(base_len).write_unaligned(u16::from(b'\\'));
            core::ptr::copy_nonoverlapping(sub_dir, out.add(base_len + 1), sub_len);
            out.add(base_len + 1 + sub_len).write_unaligned(0);
        }
    }
    0
}

extern "win64" fn shell32_stub_zero() -> u64 {
    0
}

extern "win64" fn shell32_stub_e_notimpl() -> u32 {
    0x8000_4001
}

// --- `shell32.dll` (+19 bernama, +3 ordinal) ---
define_traced_stub!(shell32_ext_070, "shell32.dll", "DragQueryFileW", StubReturnKind::Zero);
define_traced_stub!(shell32_ext_071, "shell32.dll", "SHAppBarMessage", StubReturnKind::Zero);
define_traced_stub!(shell32_ext_072, "shell32.dll", "SHBrowseForFolderW", StubReturnKind::Zero);
define_traced_stub!(shell32_ext_073, "shell32.dll", "SHChangeNotify", StubReturnKind::Zero);
define_traced_stub!(shell32_ext_074, "shell32.dll", "SHCreateItemFromParsingName", StubReturnKind::Hresult(0x8000_4001u32));
define_traced_stub!(shell32_ext_075, "shell32.dll", "SHGetDesktopFolder", StubReturnKind::Hresult(0x8000_4001u32));
define_traced_stub!(shell32_ext_076, "shell32.dll", "SHGetFileInfoW", StubReturnKind::Zero);
define_traced_stub!(shell32_ext_077, "shell32.dll", "SHGetMalloc", StubReturnKind::Hresult(0x8000_4001u32));
define_traced_stub!(shell32_ext_078, "shell32.dll", "SHGetPathFromIDListW", StubReturnKind::Zero);
define_traced_stub!(shell32_ext_079, "shell32.dll", "SHGetPropertyStoreForWindow", StubReturnKind::Hresult(0x8000_4001u32));
define_traced_stub!(shell32_ext_080, "shell32.dll", "SHGetSpecialFolderLocation", StubReturnKind::Hresult(0x8000_4001u32));
define_traced_stub!(shell32_ext_081, "shell32.dll", "SHGetStockIconInfo", StubReturnKind::Hresult(0x8000_4001u32));
define_traced_stub!(shell32_ext_082, "shell32.dll", "SHOpenFolderAndSelectItems", StubReturnKind::Hresult(0x8000_4001u32));
define_traced_stub!(shell32_ext_083, "shell32.dll", "SHOpenWithDialog", StubReturnKind::Hresult(0x8000_4001u32));
define_traced_stub!(shell32_ext_084, "shell32.dll", "SHQueryUserNotificationState", StubReturnKind::Hresult(0x8000_4001u32));
define_traced_stub!(shell32_ext_085, "shell32.dll", "ShellExecuteA", StubReturnKind::Zero);
#[repr(C)]
struct ShellExecuteInfoWLayout {
    cb_size: u32,
    f_mask: u32,
    hwnd: u64,
    lp_verb: *const u16,
    lp_file: *const u16,
    lp_parameters: *const u16,
    lp_directory: *const u16,
    n_show: i32,
    _pad0: u32,
    h_inst_app: u64,
    lp_id_list: u64,
    lp_class: *const u16,
    hkey_class: u64,
    dw_hot_key: u32,
    _pad1: u32,
    h_icon_or_monitor: u64,
    h_process: u64,
}

const _: () = assert!(core::mem::size_of::<ShellExecuteInfoWLayout>() == 112);
const _: () = assert!(core::mem::offset_of!(ShellExecuteInfoWLayout, h_inst_app) == 56);
const _: () = assert!(core::mem::offset_of!(ShellExecuteInfoWLayout, h_process) == 104);

extern "win64" fn shell32_shell_execute_ex_w(info_ptr: *mut ShellExecuteInfoWLayout) -> i32 {
    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    if info_ptr.is_null() {
        return 0;
    }
    // SAFETY: Pemanggil Win64 menjamin `info_ptr` readable/writable minimal `cb_size` (112 byte).
    let info = unsafe { &mut *info_ptr };
    if info.cb_size < 60 || info.lp_file.is_null() {
        info.h_inst_app = 2; // SE_ERR_FNF
        return 0;
    }
    let mut cmd_w: alloc::vec::Vec<u16> = alloc::vec::Vec::new();
    cmd_w.push(u16::from(b'"'));
    let mut i = 0usize;
    while i < 1024 {
        // SAFETY: `lp_file` UTF-16LE null-terminated.
        let ch = unsafe { info.lp_file.add(i).read_unaligned() };
        if ch == 0 {
            break;
        }
        cmd_w.push(ch);
        i += 1;
    }
    cmd_w.push(u16::from(b'"'));
    if !info.lp_parameters.is_null() {
        let mut first = true;
        let mut j = 0usize;
        while j < 4096 {
            // SAFETY: `lp_parameters` UTF-16LE null-terminated.
            let ch = unsafe { info.lp_parameters.add(j).read_unaligned() };
            if ch == 0 {
                break;
            }
            if first {
                cmd_w.push(u16::from(b' '));
                first = false;
            }
            cmd_w.push(ch);
            j += 1;
        }
    }
    cmd_w.push(0);
    let si = crate::StartupInfoWLayout::default();
    let mut pi = crate::ProcessInformationLayout::default();
    let ok = crate::win32::kernel32::k32_create_process_w(
        info.lp_file,
        cmd_w.as_mut_ptr(),
        0,
        0,
        0,
        0,
        0,
        info.lp_directory,
        &si,
        &mut pi,
    );
    if ok == 0 {
        info.h_inst_app = 2; // SE_ERR_FNF
        if info.cb_size >= 112 {
            info.h_process = 0;
        }
        return 0;
    }
    info.h_inst_app = 42; // > 32 = sukses sesuai kontrak ShellExecuteExW
    if pi.thread_handle != 0 {
        let _ = crate::win32::kernel32::win64_close_handle(pi.thread_handle);
    }
    if (info.f_mask & SEE_MASK_NOCLOSEPROCESS) != 0 && info.cb_size >= 112 {
        info.h_process = pi.process_handle;
    } else {
        if pi.process_handle != 0 {
            let _ = crate::win32::kernel32::win64_close_handle(pi.process_handle);
        }
        if info.cb_size >= 112 {
            info.h_process = 0;
        }
    }
    1
}
define_traced_stub!(shell32_ext_087, "shell32.dll", "Shell_NotifyIconW", StubReturnKind::Zero);
define_traced_stub!(shell32_ext_ord_2, "shell32.dll", "#2", StubReturnKind::Zero);
define_traced_stub!(shell32_ext_ord_4, "shell32.dll", "#4", StubReturnKind::Zero);

extern "win64" fn shell32_sh_create_directory_ex_w(
    _hwnd: u64,
    psz_path: *const u16,
    _psa: *const u8,
) -> i32 {
    if psz_path.is_null() {
        return 87; // ERROR_INVALID_PARAMETER
    }
    let mut bytes = smallvec::SmallVec::<[u8; 256]>::new();
    for i in 0..512 {
        // SAFETY: Pointer offset stays within the validated guest buffer/instruction/string bounds.
        let c = unsafe { psz_path.add(i).read_unaligned() };
        if c == 0 { break; }
        bytes.push(u8::try_from(c).unwrap_or(b'?'));
    }
    let Ok(full) = core::str::from_utf8(&bytes) else {
        return 123;
    };
    let _ = crate::runtime::state::with_active_runtime(|state| {
        let fs = state.module_loader.filesystem();
        // Buat seluruh komponen direktori secara bertahap (mis. C:\users\player\AppData\Roaming\...)
        let b = full.as_bytes();
        for i in 0..b.len() {
            if (b[i] == b'\\' || b[i] == b'/') && i >= 3
                && let Ok(prefix) = core::str::from_utf8(&b[..i])
            {
                let _ = fs.create_directory(prefix);
            }
        }
        let _ = fs.create_directory(full);
    });
    0 // ERROR_SUCCESS
}

extern "win64" fn shell32_sh_create_directory(hwnd: u64, path: *const u16) -> i32 {
    shell32_sh_create_directory_ex_w(hwnd, path, core::ptr::null())
}

/// resolve_shell32_ext_symbol - Resolver perluasan `shell32.dll` tambahan (nama & ordinal).
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan tambahan.
///
/// # Context
/// Dipanggil dari fallback resolver `shell32.dll`.
pub fn resolve_shell32_ext_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("DragQueryFileW") => (shell32_ext_070 as *const ()).addr(),
        SymbolLookup::Name("SHAppBarMessage") => (shell32_ext_071 as *const ()).addr(),
        SymbolLookup::Name("SHBrowseForFolderW") => (shell32_ext_072 as *const ()).addr(),
        SymbolLookup::Name("SHChangeNotify") => (shell32_ext_073 as *const ()).addr(),
        SymbolLookup::Name("SHCreateDirectory") | SymbolLookup::Ordinal(165) => {
            (shell32_sh_create_directory as *const ()).addr()
        }
        SymbolLookup::Name("SHCreateDirectoryExW") => (shell32_sh_create_directory_ex_w as *const ()).addr(),
        SymbolLookup::Name("SHCreateItemFromParsingName") => (shell32_ext_074 as *const ()).addr(),
        SymbolLookup::Name("SHGetDesktopFolder") => (shell32_ext_075 as *const ()).addr(),
        SymbolLookup::Name("SHGetFileInfoW") => (shell32_ext_076 as *const ()).addr(),
        SymbolLookup::Name("SHGetMalloc") => (shell32_ext_077 as *const ()).addr(),
        SymbolLookup::Name("SHGetPathFromIDListW") => (shell32_ext_078 as *const ()).addr(),
        SymbolLookup::Name("SHGetPropertyStoreForWindow") => (shell32_ext_079 as *const ()).addr(),
        SymbolLookup::Name("SHGetSpecialFolderLocation") => (shell32_ext_080 as *const ()).addr(),
        SymbolLookup::Name("SHGetSpecialFolderPathA") => (shell32_sh_get_special_folder_path_a as *const ()).addr(),
        SymbolLookup::Name("SHGetSpecialFolderPathW") => (shell32_sh_get_special_folder_path_w as *const ()).addr(),
        SymbolLookup::Name("SHGetStockIconInfo") => (shell32_ext_081 as *const ()).addr(),
        SymbolLookup::Name("SHOpenFolderAndSelectItems") => (shell32_ext_082 as *const ()).addr(),
        SymbolLookup::Name("SHOpenWithDialog") => (shell32_ext_083 as *const ()).addr(),
        SymbolLookup::Name("SHQueryUserNotificationState") => (shell32_ext_084 as *const ()).addr(),
        SymbolLookup::Name("ShellExecuteA") => (shell32_ext_085 as *const ()).addr(),
        SymbolLookup::Name("ShellExecuteExW") => (shell32_shell_execute_ex_w as *const ()).addr(),
        SymbolLookup::Name("Shell_NotifyIconW") => (shell32_ext_087 as *const ()).addr(),
        SymbolLookup::Name("InitNetworkAddressControl") => {
            (shell32_init_network_address_control as *const ()).addr()
        }
        SymbolLookup::Name("SHGetFolderPathAndSubDirW") => {
            (shell32_sh_get_folder_path_and_sub_dir_w as *const ()).addr()
        }
        SymbolLookup::Name("SHCreateAssociationRegistration") => {
            (shell32_stub_e_notimpl as *const ()).addr()
        }
        SymbolLookup::Name("DragAcceptFiles")
        | SymbolLookup::Name("DragFinish")
        | SymbolLookup::Name("ExtractIconW")
        | SymbolLookup::Name("SHAddToRecentDocs") => (shell32_stub_zero as *const ()).addr(),
        SymbolLookup::Ordinal(2) => (shell32_ext_ord_2 as *const ()).addr(),
        SymbolLookup::Ordinal(4) => (shell32_ext_ord_4 as *const ()).addr(),
        SymbolLookup::Name("IsUserAnAdmin") | SymbolLookup::Ordinal(680) => {
            (sh32_ord_680 as *const ()).addr()
        }
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

