// Copyright (c) budicuy by dolphin developer 2026
//! Binary Linux x86-64 murni `#![no_std]` `#![no_main]` untuk menjalankan PE32+ Windows.

#![no_std]
#![no_main]

extern crate alloc;

mod cli;
mod memory_intrinsics;

use alloc::vec::Vec;
use core::fmt::Write as _;
use linux_host::platform::syscall::{
    FileDescriptor, O_CLOEXEC, O_RDONLY, sys_close, sys_exit_group, sys_fstat_size, sys_openat,
    sys_read, sys_write,
};
use linux_host::{
    CompatOptions, DriveLetter, DriveMap, HostError, HostFilesystem, MmapAllocator, PrefixMode,
    RunnerOptions, SymbolRegistry, inspect_executable_with_registry,
    load_and_run_executable_with_options,
};
use linux_host::StackLineBuf;
use smallvec::SmallVec;

#[global_allocator]
static GLOBAL_ALLOCATOR: MmapAllocator = MmapAllocator::new();

fn write_stderr(message: &[u8]) {
    let mut offset = 0usize;
    while offset < message.len() {
        let Some(tail) = message.get(offset..) else {
            break;
        };
        let Ok(written) = sys_write(FileDescriptor::STANDARD_ERROR, tail) else {
            break;
        };
        if written == 0 {
            break;
        }
        offset = offset.saturating_add(written);
    }
}

fn report_host_error(error: HostError) {
    let mut writer = StackLineBuf::new();
    let _ = match error {
        HostError::NtSyncUnavailable(errno) => {
            writeln!(
                writer,
                "error: /dev/ntsync unavailable (errno={}); NTSync is required with no fallback",
                errno.0
            )
        }
        HostError::SyscallFailed(errno) => {
            writeln!(writer, "error: Linux syscall failed (errno={})", errno.0)
        }
        HostError::PortableExecutable(pe_err) => {
            writeln!(writer, "error: invalid PE32+ image ({pe_err:?})")
        }
        HostError::IoError(detail) => writeln!(writer, "error: {detail}"),
        HostError::TrapTableOverflow => writeln!(writer, "error: missing-symbol trap table overflow"),
    };
    write_stderr(writer.as_bytes());
}

fn read_entire_file(path_nul: &[u8]) -> Result<Vec<u8>, HostError> {
    let fd = sys_openat(FileDescriptor::AT_FDCWD, path_nul, O_RDONLY | O_CLOEXEC, 0)
        .map_err(HostError::SyscallFailed)?;
    let size_u64 = match sys_fstat_size(fd) {
        Ok(size) => size,
        Err(err) => {
            let _ = sys_close(fd);
            return Err(HostError::SyscallFailed(err));
        }
    };
    let size = match usize::try_from(size_u64) {
        Ok(len) => len,
        Err(_) => {
            let _ = sys_close(fd);
            return Err(HostError::IoError("file size exceeds host address space"));
        }
    };

    let mut contents = alloc::vec![0; size];

    let mut offset = 0usize;
    while offset < size {
        let Some(slice) = contents.get_mut(offset..) else {
            let _ = sys_close(fd);
            return Err(HostError::IoError("file read slice out of bounds"));
        };
        match sys_read(fd, slice) {
            Ok(0) => {
                contents.truncate(offset);
                break;
            }
            Ok(read_bytes) => {
                offset = offset.saturating_add(read_bytes);
            }
            Err(err) => {
                let _ = sys_close(fd);
                return Err(HostError::SyscallFailed(err));
            }
        }
    }

    let _ = sys_close(fd);
    Ok(contents)
}

/// # Safety
/// `ptr` wajib menunjuk string C null-terminated valid dari stack `argv` Linux.
unsafe fn c_str_with_nul<'a>(ptr: *const u8) -> &'a [u8] {
    let mut len = 0usize;
    // SAFETY: Linux menjamin setiap entri `argv` diakhiri byte null.
    while unsafe { ptr.add(len).read() } != 0 {
        len = len.saturating_add(1);
    }
    // SAFETY: Mencakup tepat isi string beserta byte null penutup.
    unsafe { core::slice::from_raw_parts(ptr, len.saturating_add(1)) }
}

fn quote_windows_arg(arg: &str, force_quote: bool, out: &mut alloc::string::String) {
    let needs_quote = force_quote || arg.is_empty() || arg.contains([' ', '\t', '"']);
    if !needs_quote {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
}

fn parent_dir_of(path_nul: &[u8]) -> &[u8] {
    let trimmed = path_nul.strip_suffix(&[0]).unwrap_or(path_nul);
    if let Some(pos) = trimmed.iter().rposition(|byte| *byte == b'/') {
        if pos == 0 {
            b"/"
        } else {
            &trimmed[..pos]
        }
    } else {
        b"."
    }
}

fn init_debug_from_envp(envp: *const *const u8) {
    if envp.is_null() {
        return;
    }
    for index in 0..4096usize {
        // SAFETY: Kernel Linux menjamin `envp` adalah array pointer C-string berakhiran null.
        let raw_ptr = unsafe { envp.add(index).read() };
        if raw_ptr.is_null() {
            break;
        }
        // SAFETY: `raw_ptr` non-null dari `envp` kernel yang null-terminated.
        let slice = unsafe { c_str_with_nul(raw_ptr) };
        if slice.starts_with(b"DEBUG_INFO=") {
            linux_host::debug::set_enabled(linux_host::debug::env_entries_enable_debug(&[slice]));
            return;
        }
    }
}

extern "C" fn runner_main(argc: usize, argv: *const *const u8, envp: *const *const u8) -> ! {
    init_debug_from_envp(envp);
    let mut args = SmallVec::<[&[u8]; 8]>::new();
    if argc > 1 && !argv.is_null() {
        for index in 1..argc {
            // SAFETY: Kernel menjamin `argv[0..argc]` valid dan berisi pointer C-string.
            let raw_ptr = unsafe { argv.add(index).read() };
            if raw_ptr.is_null() {
                break;
            }
            // SAFETY: `raw_ptr` berasal dari `argv` kernel yang null-terminated.
            args.push(unsafe { c_str_with_nul(raw_ptr) });
        }
    }

    let command = match cli::parse_args(&args) {
        Ok(cmd) => cmd,
        Err(usage) => {
            write_stderr(usage.as_bytes());
            sys_exit_group(2);
        }
    };

    let result = match command {
        cli::Command::Inspect { path_nul } => read_entire_file(path_nul)
            .and_then(|bytes| {
                inspect_executable_with_registry(
                    &bytes,
                    FileDescriptor::STANDARD_OUTPUT,
                    &SymbolRegistry::full(),
                )
            })
            .map(|()| 0),
        cli::Command::Run {
            path_nul,
            prefix_nul,
            drives,
            parent_process,
            block_first_net_req,
            stub_wintrust,
            compat_builtin_dos_stub,
            elevated_token,
            driver_mode,
            trace_filter,
            loader_trace,
            guest_args,
        } => {
            let exe_parent = parent_dir_of(path_nul);
            let exe_trimmed = path_nul.strip_suffix(&[0]).unwrap_or(path_nul);
            let (prefix, prefix_mode, drive_map_opt) = match prefix_nul {
                Some(p) => {
                    let pfx = p.strip_suffix(&[0]).unwrap_or(p);
                    let mut map = DriveMap::thin_prefix(pfx);
                    let mut has_d = false;
                    for (letter, host_p) in &drives {
                        if *letter == DriveLetter::D {
                            has_d = true;
                        }
                        let _ = map.add_drive(*letter, host_p);
                    }
                    if !has_d {
                        let in_drive_c = !pfx.is_empty() && {
                            let mut c_root = SmallVec::<[u8; 256]>::new();
                            c_root.extend_from_slice(pfx);
                            if !c_root.ends_with(b"/") {
                                c_root.push(b'/');
                            }
                            c_root.extend_from_slice(b"drive_c");
                            exe_parent == c_root.as_slice()
                                || (exe_parent.starts_with(c_root.as_slice())
                                    && exe_parent.get(c_root.len()) == Some(&b'/'))
                        };
                        if !in_drive_c {
                            let _ = map.add_drive(DriveLetter::D, exe_parent);
                        }
                    }
                    let fs_init =
                        HostFilesystem::new_with_drives(map.clone(), PrefixMode::ThinPrefix);
                    let _ = fs_init.initialize_thin_prefix();
                    let _ = fs_init.sync_system_fonts();
                    (pfx, PrefixMode::ThinPrefix, Some(map))
                }
                None => (exe_parent, PrefixMode::FlatLegacy, None),
            };
            let parent_buf = parent_process.map(|bytes| {
                let mut buf = SmallVec::<[u8; 64]>::new();
                buf.extend_from_slice(bytes);
                buf
            });
            let compat_options = CompatOptions {
                prefix_mode,
                parent_process_name: parent_buf,
                block_first_net_req,
                stub_wintrust,
                driver_mode,
                compat_builtin_dos_stub,
                elevated_token,
                disabled_exes: SmallVec::new(),
                system32_override_dlls: SmallVec::new(),
                virtual_files: SmallVec::new(),
            };
            let mut rebuilt_cmdline = alloc::string::String::new();
            let guest_cmdline_opt = if !guest_args.is_empty() {
                let exe_dos_buf = drive_map_opt.as_ref().and_then(|map| {
                    let fs = HostFilesystem::new_with_drives(map.clone(), prefix_mode);
                    fs.host_path_to_windows_path(exe_trimmed)
                });
                let exe_s = exe_dos_buf
                    .as_deref()
                    .and_then(|b| core::str::from_utf8(b).ok())
                    .or_else(|| core::str::from_utf8(exe_trimmed).ok())
                    .unwrap_or("app.exe");
                quote_windows_arg(exe_s, true, &mut rebuilt_cmdline);
                for arg_raw in &guest_args {
                    let arg_trim = arg_raw.strip_suffix(&[0]).unwrap_or(arg_raw);
                    if let Ok(arg_s) = core::str::from_utf8(arg_trim) {
                        rebuilt_cmdline.push(' ');
                        quote_windows_arg(arg_s, false, &mut rebuilt_cmdline);
                    }
                }
                Some(rebuilt_cmdline.as_str())
            } else {
                None
            };
            let mut ipc_root_buf = SmallVec::<[u8; 256]>::new();
            let ipc_root_opt = if prefix_mode == PrefixMode::ThinPrefix {
                ipc_root_buf.extend_from_slice(prefix.trim_ascii_end());
                if let Some(stripped) = ipc_root_buf.strip_suffix(b"/") {
                    let new_len = stripped.len();
                    ipc_root_buf.truncate(new_len);
                }
                ipc_root_buf.extend_from_slice(b"/.runtime-ipc");
                Some(ipc_root_buf.as_slice())
            } else {
                None
            };
            let options = RunnerOptions {
                trace_filter,
                loader_trace,
                compat_options,
                drive_map: drive_map_opt,
                main_exe_host_path: Some(exe_trimmed),
                guest_command_line: guest_cmdline_opt,
                ipc_root_dir: ipc_root_opt,
                ..RunnerOptions::default()
            };
            read_entire_file(path_nul)
                .and_then(|bytes| load_and_run_executable_with_options(&bytes, prefix, options))
        }
    };

    match result {
        Ok(exit_code) => sys_exit_group(exit_code),
        Err(err) => {
            report_host_error(err);
            sys_exit_group(1);
        }
    }
}

// Emit ELF `GNU_PROPERTY_X86_ISA_1_NEEDED` (`x86-64-v3`) dan rutin pre-check baseline x86-64
// murni yang dipanggil di awal `_start` sebelum instruksi AVX2/BMI2 mana pun dieksekusi.
#[cfg(all(target_arch = "x86_64", target_os = "linux", not(test)))]
core::arch::global_asm!(
    ".pushsection .note.gnu.property, \"a\", @note",
    ".p2align 3",
    ".long 4",
    ".long 16",
    ".long 5",
    ".asciz \"GNU\"",
    ".p2align 3",
    ".long 0xc0008002",
    ".long 4",
    ".long 7",
    ".long 0",
    ".popsection",
    ".pushsection .rodata.isa_guard, \"a\", @progbits",
    ".L_erunner_isa_msg:",
    ".ascii \"error: CPU does not support required x86-64-v3 ISA (AVX2/BMI2/FMA)\\n\"",
    ".popsection",
    ".pushsection .text.startup.isa_guard, \"ax\", @progbits",
    ".p2align 4",
    "win64_runner_verify_x86_64_v3_isa:",
    "push rbx",
    "xor eax, eax",
    "cpuid",
    "cmp eax, 7",
    "jb 9f",
    "mov eax, 1",
    "cpuid",
    "and ecx, 0x38D83201",
    "cmp ecx, 0x38D83201",
    "jne 9f",
    "xor ecx, ecx",
    "xgetbv",
    "and al, 6",
    "cmp al, 6",
    "jne 9f",
    "mov eax, 7",
    "xor ecx, ecx",
    "cpuid",
    "and ebx, 0x128",
    "cmp ebx, 0x128",
    "jne 9f",
    "mov eax, 0x80000000",
    "cpuid",
    "cmp eax, 0x80000001",
    "jb 9f",
    "mov eax, 0x80000001",
    "cpuid",
    "and ecx, 0x21",
    "cmp ecx, 0x21",
    "jne 9f",
    "pop rbx",
    "ret",
    "9:",
    "mov eax, 1",
    "mov edi, 2",
    "lea rsi, [rip + .L_erunner_isa_msg]",
    "mov edx, 67",
    "syscall",
    "mov eax, 231",
    "mov edi, 1",
    "syscall",
    "ud2",
    ".popsection",
);

/// _start - Entry point ELF x86-64 langsung dari kernel Linux tanpa `crt1.o`.
///
/// # Safety
/// Hanya boleh dipanggil oleh kernel Linux saat memulai proses baru.
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start() -> ! {
    core::arch::naked_asm!(
        "call win64_runner_verify_x86_64_v3_isa",
        "mov rdi, [rsp]",
        "lea rsi, [rsp + 8]",
        "lea rdx, [rsp + rdi * 8 + 16]",
        "and rsp, -16",
        "call {entry}",
        "ud2",
        entry = sym runner_main,
    );
}

#[cfg(not(test))]
#[panic_handler]
fn handle_panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let mut writer = StackLineBuf::new();
    let _ = writeln!(writer, "panic: {info}");
    write_stderr(writer.as_bytes());
    sys_exit_group(101);
}

/// rust_eh_personality - Stub personality symbol untuk menautkan `liballoc` prebuilt dengan `-nostdlib`.
///
/// # Context
/// Binary ini dikompilasi dengan `panic = "abort"`, sehingga handler unwind tidak pernah dipanggil.
#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "C" fn rust_eh_personality() -> ! {
    sys_exit_group(101)
}
