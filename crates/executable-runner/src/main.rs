// Copyright (c) budicuy by dolphin developer 2026
//! Binary Linux x86-64 murni `#![no_std]` `#![no_main]` untuk menjalankan PE32+ Windows.

#![no_std]
#![no_main]

extern crate alloc;

mod cli;
mod memory_intrinsics;

use alloc::vec::Vec;
use core::fmt::Write as _;
use linux_host::syscall::{
    FileDescriptor, O_CLOEXEC, O_RDONLY, sys_close, sys_exit_group, sys_fstat_size, sys_openat,
    sys_read, sys_write,
};
use linux_host::{
    HostError, MmapAllocator, inspect_executable, load_and_run_executable_filtered,
};
use smallvec::SmallVec;

#[global_allocator]
static GLOBAL_ALLOCATOR: MmapAllocator = MmapAllocator::new();

struct ErrorWriter {
    bytes: SmallVec<[u8; 256]>,
}

impl ErrorWriter {
    fn new() -> Self {
        Self {
            bytes: SmallVec::new(),
        }
    }
}

impl core::fmt::Write for ErrorWriter {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.bytes.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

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
    let mut writer = ErrorWriter::new();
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
    write_stderr(&writer.bytes);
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

extern "C" fn runner_main(argc: usize, argv: *const *const u8) -> ! {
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
            .and_then(|bytes| inspect_executable(&bytes, FileDescriptor::STANDARD_OUTPUT))
            .map(|()| 0),
        cli::Command::Run {
            path_nul,
            prefix_nul,
            trace_filter,
        } => {
            let prefix = match prefix_nul {
                Some(p) => p.strip_suffix(&[0]).unwrap_or(p),
                None => parent_dir_of(path_nul),
            };
            read_entire_file(path_nul)
                .and_then(|bytes| load_and_run_executable_filtered(&bytes, prefix, trace_filter))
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

/// _start - Entry point ELF x86-64 langsung dari kernel Linux tanpa `crt1.o`.
///
/// # Safety
/// Hanya boleh dipanggil oleh kernel Linux saat memulai proses baru.
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start() -> ! {
    core::arch::naked_asm!(
        "mov rdi, [rsp]",
        "lea rsi, [rsp + 8]",
        "and rsp, -16",
        "call {entry}",
        "ud2",
        entry = sym runner_main,
    );
}

#[cfg(not(test))]
#[panic_handler]
fn handle_panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let mut writer = ErrorWriter::new();
    let _ = writeln!(writer, "panic: {info}");
    write_stderr(&writer.bytes);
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
