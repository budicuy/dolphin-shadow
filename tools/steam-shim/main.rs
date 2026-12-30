// Copyright (c) budicuy by dolphin developer 2026
//! Shim PE64 `#![no_std]` clean-room (`steam.exe`): meneruskan command line anak via `CreateProcessW`.

#![no_std]
#![no_main]

use core::panic::PanicInfo;

#[repr(C)]
struct StartupInfoW {
    cb: u32,
    pad0: u32,
    reserved: u64,
    desktop: u64,
    title: u64,
    x: u32,
    y: u32,
    x_size: u32,
    y_size: u32,
    x_count_chars: u32,
    y_count_chars: u32,
    fill_attribute: u32,
    flags: u32,
    show_window: u16,
    cb_reserved2: u16,
    pad1: u32,
    reserved2: u64,
    std_input: u64,
    std_output: u64,
    std_error: u64,
}

#[repr(C)]
struct ProcessInformation {
    process: u64,
    thread: u64,
    process_id: u32,
    thread_id: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCommandLineW() -> *const u16;
    fn CreateProcessW(
        app_name: *const u16,
        command_line: *mut u16,
        proc_attr: *const u8,
        thread_attr: *const u8,
        inherit_handles: i32,
        creation_flags: u32,
        environment: *const u8,
        current_dir: *const u16,
        startup_info: *const StartupInfoW,
        process_info: *mut ProcessInformation,
    ) -> i32;
    fn WaitForSingleObject(handle: u64, ms: u32) -> u32;
    fn GetExitCodeProcess(handle: u64, exit_code: *mut u32) -> i32;
    fn CloseHandle(handle: u64) -> i32;
    fn ExitProcess(code: u32) -> !;
}

const INFINITE: u32 = 0xFFFF_FFFF;
const MAX_CMDLINE_WORDS: usize = 1024;

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    // SAFETY: `ExitProcess` langsung mengakhiri shim tanpa stack unwinding.
    unsafe { ExitProcess(1) }
}

fn skip_argv0(cmdline: *const u16) -> *const u16 {
    if cmdline.is_null() {
        return core::ptr::null();
    }
    let mut p = cmdline;
    // SAFETY: `GetCommandLineW` mengembalikan string UTF-16LE null-terminated valid.
    unsafe {
        let mut in_quote = false;
        while *p != 0 {
            let ch = *p;
            if ch == u16::from(b'"') {
                in_quote = !in_quote;
            } else if !in_quote && (ch == u16::from(b' ') || ch == u16::from(b'\t')) {
                break;
            }
            p = p.add(1);
        }
        while *p == u16::from(b' ') || *p == u16::from(b'\t') {
            p = p.add(1);
        }
    }
    p
}

#[unsafe(no_mangle)]
pub extern "system" fn mainCRTStartup() -> ! {
    let mut child_buf = [0u16; MAX_CMDLINE_WORDS];
    // SAFETY: Memanggil fungsi ABI `kernel32.dll` standar Windows x64.
    unsafe {
        let tail = skip_argv0(GetCommandLineW());
        if tail.is_null() || *tail == 0 {
            ExitProcess(2);
        }
        let mut len = 0usize;
        while len + 1 < MAX_CMDLINE_WORDS && *tail.add(len) != 0 {
            child_buf[len] = *tail.add(len);
            len += 1;
        }
        child_buf[len] = 0;

        let si = StartupInfoW {
            cb: core::mem::size_of::<StartupInfoW>() as u32,
            pad0: 0,
            reserved: 0,
            desktop: 0,
            title: 0,
            x: 0,
            y: 0,
            x_size: 0,
            y_size: 0,
            x_count_chars: 0,
            y_count_chars: 0,
            fill_attribute: 0,
            flags: 0,
            show_window: 0,
            cb_reserved2: 0,
            pad1: 0,
            reserved2: 0,
            std_input: 0,
            std_output: 0,
            std_error: 0,
        };
        let mut pi = ProcessInformation {
            process: 0,
            thread: 0,
            process_id: 0,
            thread_id: 0,
        };
        let ok = CreateProcessW(
            core::ptr::null(),
            child_buf.as_mut_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            1,
            0,
            core::ptr::null(),
            core::ptr::null(),
            &si,
            &mut pi,
        );
        if ok == 0 || pi.process == 0 {
            ExitProcess(3);
        }
        let _ = WaitForSingleObject(pi.process, INFINITE);
        let mut exit_code: u32 = 0;
        let _ = GetExitCodeProcess(pi.process, &mut exit_code);
        let _ = CloseHandle(pi.thread);
        let _ = CloseHandle(pi.process);
        ExitProcess(exit_code);
    }
}
