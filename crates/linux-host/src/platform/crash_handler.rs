// Copyright (c) budicuy by dolphin developer 2026
//! Handler crash async-signal-safe (`SIGSEGV`/`SIGILL`/`SIGFPE`/`SIGBUS`) dengan backtrace `<modul>+0xRVA`.

use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};

use crate::HostError;
use crate::platform::syscall::{
    FileDescriptor, MAP_ANONYMOUS, MAP_PRIVATE, O_CLOEXEC, O_RDONLY, PROT_READ, PROT_WRITE,
    SA_ONSTACK, SA_RESTORER, SA_SIGINFO, SigAction, SigAltStack, sys_close, sys_exit_group,
    sys_mmap, sys_munmap, sys_openat, sys_read, sys_rt_sigaction, sys_sigaltstack, sys_write,
};

/// Kapasitas maksimum snapshot modul untuk lookup async-signal-safe saat crash.
pub const MAX_CRASH_MODULES: usize = 64;

const CRASH_STACK_SIZE: usize = 64 * 1024;
const MAX_MOD_NAME_LEN: usize = 64;
const SIGILL: i32 = 4;
const SIGTRAP: i32 = 5;
const SIGBUS: i32 = 7;
const SIGFPE: i32 = 8;
const SIGSEGV: i32 = 11;

const UCONTEXT_GREGS_OFFSET: usize = 40;
const REG_R8: usize = 0;
const REG_R9: usize = 1;
const REG_R10: usize = 2;
const REG_R11: usize = 3;
const REG_R12: usize = 4;
const REG_R13: usize = 5;
const REG_R14: usize = 6;
const REG_R15: usize = 7;
const REG_RDI: usize = 8;
const REG_RSI: usize = 9;
const REG_RBP: usize = 10;
const REG_RBX: usize = 11;
const REG_RDX: usize = 12;
const REG_RAX: usize = 13;
const REG_RCX: usize = 14;
const REG_RSP: usize = 15;
const REG_RIP: usize = 16;

struct CrashModuleSlot {
    base: AtomicU64,
    size: AtomicU64,
    name_len: AtomicUsize,
    name_bytes: [AtomicU8; MAX_MOD_NAME_LEN],
}

impl CrashModuleSlot {
    const fn empty() -> Self {
        Self {
            base: AtomicU64::new(0),
            size: AtomicU64::new(0),
            name_len: AtomicUsize::new(0),
            name_bytes: [const { AtomicU8::new(0) }; MAX_MOD_NAME_LEN],
        }
    }
}

static CRASH_MODULES: [CrashModuleSlot; MAX_CRASH_MODULES] =
    [const { CrashModuleSlot::empty() }; MAX_CRASH_MODULES];
static CRASH_STACK_INSTALLED: AtomicBool = AtomicBool::new(false);
static MAIN_CRASH_STACK_BASE: AtomicU64 = AtomicU64::new(0);

/// main_alt_stack_bounds - Mengembalikan `(lo, hi)` `sigaltstack` thread utama bila sudah terpasang.
pub(crate) fn main_alt_stack_bounds() -> Option<(u64, u64)> {
    let base = MAIN_CRASH_STACK_BASE.load(Ordering::Acquire);
    if base == 0 {
        None
    } else {
        Some((base, base.saturating_add(u64::try_from(CRASH_STACK_SIZE).unwrap_or(0))))
    }
}

/// publish_module_snapshot - Menyimpan rentang memori & nama modul ke tabel statis lock-free.
///
/// # Parameters
/// - `base`: Alamat basis image terpetakan.
/// - `size`: Ukuran image virtual dalam byte.
/// - `name`: Nama berkas modul (dipotong maksimal 64 byte ASCII).
///
/// # Context
/// Dipanggil dari `ModuleLoader` saat modul selesai dipetakan; dibaca dari signal handler tanpa lock.
pub fn publish_module_snapshot(base: u64, size: u64, name: &str) {
    if size == 0 {
        return;
    }
    let bytes = name.as_bytes();
    let copy_len = bytes.len().min(MAX_MOD_NAME_LEN);
    for slot in &CRASH_MODULES {
        if slot
            .size
            .compare_exchange(0, size, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            for (idx, dst) in slot.name_bytes.iter().enumerate().take(copy_len) {
                dst.store(bytes[idx], Ordering::Relaxed);
            }
            slot.name_len.store(copy_len, Ordering::Release);
            slot.base.store(base, Ordering::Release);
            return;
        }
    }
}

/// remove_module_snapshot - Menghapus entri snapshot modul untuk `base` saat rollback/unload.
///
/// # Parameters
/// - `base`: Alamat basis image yang gagal dimuat atau dilepas.
///
/// # Context
/// Aman dipanggil dari `ModuleLoader::rollback_failed_module`.
pub fn remove_module_snapshot(base: u64) {
    if base == 0 {
        return;
    }
    for slot in &CRASH_MODULES {
        if slot.base.load(Ordering::Acquire) == base {
            slot.base.store(0, Ordering::Release);
            slot.name_len.store(0, Ordering::Release);
            slot.size.store(0, Ordering::Release);
            return;
        }
    }
}

/// clear_module_snapshots - Mengosongkan seluruh slot snapshot modul crash.
///
/// # Context
/// Dipakai oleh unit test untuk isolasi antar-test.
pub fn clear_module_snapshots() {
    for slot in &CRASH_MODULES {
        slot.base.store(0, Ordering::Release);
        slot.name_len.store(0, Ordering::Release);
        slot.size.store(0, Ordering::Release);
    }
}

/// format_fault_location - Memformat `rip` menjadi `<nama_modul>+0x<RVA>` atau `unknown+0x<RIP>`.
///
/// # Parameters
/// - `rip`: Instruction pointer saat sinyal fault terjadi.
/// - `out`: Buffer tujuan stack (async-signal-safe, nol alokasi heap).
///
/// # Returns
/// Jumlah byte valid yang ditulis ke `out`.
///
/// # Context
/// 100% async-signal-safe: tidak mengambil `FutexLock` maupun allocator heap.
pub fn format_fault_location(rip: u64, out: &mut [u8]) -> usize {
    let mut pos = 0usize;
    for slot in &CRASH_MODULES {
        let base = slot.base.load(Ordering::Acquire);
        let size = slot.size.load(Ordering::Acquire);
        if size == 0 || base == 0 {
            continue;
        }
        let Some(end) = base.checked_add(size) else {
            continue;
        };
        if rip >= base && rip < end {
            let name_len = slot.name_len.load(Ordering::Acquire).min(MAX_MOD_NAME_LEN);
            let mut local_name = [0u8; MAX_MOD_NAME_LEN];
            for (idx, dst) in local_name.iter_mut().enumerate().take(name_len) {
                *dst = slot.name_bytes[idx].load(Ordering::Relaxed);
            }
            push_bytes(out, &mut pos, &local_name[..name_len]);
            push_bytes(out, &mut pos, b"+0x");
            push_hex_u64(out, &mut pos, rip.saturating_sub(base));
            return pos;
        }
    }
    push_bytes(out, &mut pos, b"unknown+0x");
    push_hex_u64(out, &mut pos, rip);
    pos
}

#[unsafe(naked)]
pub(crate) unsafe extern "C" fn signal_restorer() {
    // SYS_rt_sigreturn = 15 (Linux x86-64).
    core::arch::naked_asm!("mov eax, 15", "syscall");
}

fn push_bytes(out: &mut [u8], pos: &mut usize, src: &[u8]) {
    let avail = out.len().saturating_sub(*pos);
    let count = avail.min(src.len());
    if count > 0 {
        out[*pos..*pos + count].copy_from_slice(&src[..count]);
        *pos += count;
    }
}

fn push_hex_u64(out: &mut [u8], pos: &mut usize, mut value: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut digits = [0u8; 16];
    let mut len = 0usize;
    if value == 0 {
        digits[0] = b'0';
        len = 1;
    } else {
        while value != 0 && len < 16 {
            let nibble = usize::try_from(value & 0xF).unwrap_or(0);
            digits[len] = HEX[nibble];
            len += 1;
            value >>= 4;
        }
    }
    while len > 0 {
        len -= 1;
        push_bytes(out, pos, &digits[len..len + 1]);
    }
}

fn push_dec_u32(out: &mut [u8], pos: &mut usize, mut value: u32) {
    let mut digits = [0u8; 10];
    let mut len = 0usize;
    if value == 0 {
        digits[0] = b'0';
        len = 1;
    } else {
        while value != 0 && len < 10 {
            let digit = u8::try_from(value % 10).unwrap_or(0);
            digits[len] = b'0' + digit;
            len += 1;
            value /= 10;
        }
    }
    while len > 0 {
        len -= 1;
        push_bytes(out, pos, &digits[len..len + 1]);
    }
}

fn format_crash_header(pid: u32, sig_name: &[u8], rip: u64, si_addr: u64, out: &mut [u8]) -> usize {
    let mut pos = 0usize;
    push_bytes(out, &mut pos, b"[CRASH pid=");
    push_dec_u32(out, &mut pos, pid);
    push_bytes(out, &mut pos, b"] ");
    push_bytes(out, &mut pos, sig_name);
    push_bytes(out, &mut pos, b" at ");
    let loc_len = format_fault_location(rip, &mut out[pos..]);
    pos = pos.saturating_add(loc_len);
    push_bytes(out, &mut pos, b" (si_addr=0x");
    push_hex_u64(out, &mut pos, si_addr);
    push_bytes(out, &mut pos, b")\n");
    pos
}

fn read_greg(ucontext: *const u8, index: usize) -> u64 {
    if ucontext.is_null() {
        return 0;
    }
    let offset = UCONTEXT_GREGS_OFFSET.saturating_add(index.saturating_mul(8));
    // SAFETY: Kernel Linux x86-64 menjamin `ucontext_t.uc_mcontext.gregs` berada di offset 40.
    unsafe { core::ptr::read_unaligned(ucontext.add(offset).cast::<u64>()) }
}

fn parse_hex_prefix(line: &[u8]) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut i = 0usize;
    while i < line.len() {
        let d = match line[i] {
            b'0'..=b'9' => u64::from(line[i] - b'0'),
            b'a'..=b'f' => u64::from(line[i] - b'a') + 10,
            b'A'..=b'F' => u64::from(line[i] - b'A') + 10,
            _ => break,
        };
        val = val.checked_shl(4)?.saturating_add(d);
        i += 1;
    }
    if i == 0 { None } else { Some((val, i)) }
}

fn parse_maps_line_file_offset(line: &[u8], rip: u64) -> Option<u64> {
    let (lo, p1) = parse_hex_prefix(line)?;
    if line.get(p1) != Some(&b'-') {
        return None;
    }
    let (hi, p2) = parse_hex_prefix(&line[p1 + 1..])?;
    if rip < lo || rip >= hi {
        return None;
    }
    let after_range = &line[p1 + 1 + p2..];
    let after_space1 = after_range.iter().position(|&b| b == b' ')?;
    let perms_rest = &after_range[after_space1 + 1..];
    let perms_end = perms_rest.iter().position(|&b| b == b' ')?;
    let off_start = &perms_rest[perms_end + 1..];
    let (file_off, _) = parse_hex_prefix(off_start)?;
    rip.checked_sub(lo)?.checked_add(file_off)
}

fn dump_host_map_for_rip(rip: u64, si_addr: u64) {
    let Ok(fd) = sys_openat(FileDescriptor::AT_FDCWD, b"/proc/self/maps\0", O_RDONLY | O_CLOEXEC, 0)
    else {
        return;
    };
    let mut raw = [0u8; 4096];
    let mut carry = [0u8; 256];
    let mut carry_len = 0usize;
    while let Ok(n) = sys_read(fd, &mut raw) {
        if n == 0 {
            break;
        }
        let mut start = 0usize;
        while start < n {
            let nl = raw[start..n].iter().position(|&b| b == b'\n');
            let chunk_end = nl.map_or(n, |p| start + p);
            let mut line_buf = [0u8; 256];
            let mut line_len = carry_len;
            line_buf[..carry_len].copy_from_slice(&carry[..carry_len]);
            let copy_n = (chunk_end - start).min(line_buf.len().saturating_sub(line_len));
            line_buf[line_len..line_len + copy_n].copy_from_slice(&raw[start..start + copy_n]);
            line_len += copy_n;
            carry_len = 0;
            if nl.is_none() {
                carry[..line_len].copy_from_slice(&line_buf[..line_len]);
                carry_len = line_len;
                break;
            }
            let line = &line_buf[..line_len];
            if let Some((lo, p1)) = parse_hex_prefix(line)
                && line.get(p1) == Some(&b'-')
                && let Some((hi, _)) = parse_hex_prefix(&line[p1 + 1..])
                && ((rip >= lo && rip < hi) || (si_addr != 0 && si_addr >= lo && si_addr < hi))
            {
                let mut out = [0u8; 320];
                let mut opos = 0usize;
                push_bytes(&mut out, &mut opos, b"  map: ");
                push_bytes(&mut out, &mut opos, line);
                // Hitung offset file eksak dari kolom offset baris pemetaan itu sendiri
                // (bukan dari baris pertama `/proc/self/maps`).
                if rip >= lo
                    && rip < hi
                    && line.contains(&b'/')
                    && let Some(file_off) = parse_maps_line_file_offset(line, rip)
                {
                    push_bytes(&mut out, &mut opos, b" (file_off=0x");
                    push_hex_u64(&mut out, &mut opos, file_off);
                    push_bytes(&mut out, &mut opos, b")");
                }
                push_bytes(&mut out, &mut opos, b"\n");
                let _ = sys_write(FileDescriptor::STANDARD_ERROR, &out[..opos]);
            }
            start = chunk_end + 1;
        }
    }
    let _ = sys_close(fd);
}

fn read_si_code(siginfo: *const u8) -> i32 {
    if siginfo.is_null() {
        return 0;
    }
    // SAFETY: Kernel Linux x86-64 menempatkan `siginfo_t.si_code` di offset 8 (`i32`).
    unsafe { core::ptr::read_unaligned(siginfo.add(8).cast::<i32>()) }
}

fn read_si_addr(siginfo: *const u8) -> u64 {
    if siginfo.is_null() {
        return 0;
    }
    // SAFETY: Kernel Linux x86-64 menempatkan `siginfo_t.si_addr` di offset 16.
    unsafe { core::ptr::read_unaligned(siginfo.add(16).cast::<u64>()) }
}

const TRAP_TRACE: i32 = 2;
const REG_EFL: usize = 17;
const REG_ERR: usize = 19;
const UCONTEXT_FPREGS_OFFSET: usize = 224;
const FPSTATE_MXCSR_OFFSET: usize = 24;
const FPSTATE_XMM_OFFSET: usize = 160;
const SA_NODEFER: u64 = 0x4000_0000;
const RFLAGS_TF_BIT: u64 = 1 << 8;

fn write_greg(ucontext: *mut u8, index: usize, value: u64) {
    if ucontext.is_null() {
        return;
    }
    let offset = UCONTEXT_GREGS_OFFSET.saturating_add(index.saturating_mul(8));
    // SAFETY: Kernel Linux x86-64 menjamin `ucontext_t.uc_mcontext.gregs` writable di offset 40.
    unsafe { core::ptr::write_unaligned(ucontext.add(offset).cast::<u64>(), value) };
}

fn build_x64_context_from_ucontext(ucontext: *const u8) -> windows_runtime::core::unwind::X64Context {
    let mut ctx = windows_runtime::core::unwind::X64Context {
        context_flags: windows_runtime::core::unwind::CONTEXT_FULL,
        rax: read_greg(ucontext, REG_RAX),
        rcx: read_greg(ucontext, REG_RCX),
        rdx: read_greg(ucontext, REG_RDX),
        rbx: read_greg(ucontext, REG_RBX),
        rsp: read_greg(ucontext, REG_RSP),
        rbp: read_greg(ucontext, REG_RBP),
        rsi: read_greg(ucontext, REG_RSI),
        rdi: read_greg(ucontext, REG_RDI),
        r8: read_greg(ucontext, REG_R8),
        r9: read_greg(ucontext, REG_R9),
        r10: read_greg(ucontext, REG_R10),
        r11: read_greg(ucontext, REG_R11),
        r12: read_greg(ucontext, REG_R12),
        r13: read_greg(ucontext, REG_R13),
        r14: read_greg(ucontext, REG_R14),
        r15: read_greg(ucontext, REG_R15),
        rip: read_greg(ucontext, REG_RIP),
        eflags: u32::try_from(read_greg(ucontext, REG_EFL) & 0xFFFF_FFFF).unwrap_or(0),
        ..windows_runtime::core::unwind::X64Context::default()
    };
    if !ucontext.is_null() {
        // SAFETY: `uc_mcontext.fpregs` berada di offset 224 pada Linux x86-64.
        let fp_ptr = unsafe {
            core::ptr::read_unaligned(ucontext.add(UCONTEXT_FPREGS_OFFSET).cast::<*const u8>())
        };
        if !fp_ptr.is_null() {
            // SAFETY: `_libc_fpstate` valid dari kernel Linux x86-64.
            unsafe {
                ctx.mx_csr = core::ptr::read_unaligned(fp_ptr.add(FPSTATE_MXCSR_OFFSET).cast::<u32>());
                let xmm_src = fp_ptr.add(FPSTATE_XMM_OFFSET);
                let dst_base = core::ptr::from_mut(&mut ctx.xmm0).cast::<u8>();
                core::ptr::copy_nonoverlapping(xmm_src, dst_base, 16 * 16);
            }
        }
    }
    ctx
}

fn write_x64_context_to_ucontext(
    ucontext: *mut u8,
    ctx: &windows_runtime::core::unwind::X64Context,
) {
    write_greg(ucontext, REG_RAX, ctx.rax);
    write_greg(ucontext, REG_RCX, ctx.rcx);
    write_greg(ucontext, REG_RDX, ctx.rdx);
    write_greg(ucontext, REG_RBX, ctx.rbx);
    write_greg(ucontext, REG_RSP, ctx.rsp);
    write_greg(ucontext, REG_RBP, ctx.rbp);
    write_greg(ucontext, REG_RSI, ctx.rsi);
    write_greg(ucontext, REG_RDI, ctx.rdi);
    write_greg(ucontext, REG_R8, ctx.r8);
    write_greg(ucontext, REG_R9, ctx.r9);
    write_greg(ucontext, REG_R10, ctx.r10);
    write_greg(ucontext, REG_R11, ctx.r11);
    write_greg(ucontext, REG_R12, ctx.r12);
    write_greg(ucontext, REG_R13, ctx.r13);
    write_greg(ucontext, REG_R14, ctx.r14);
    write_greg(ucontext, REG_R15, ctx.r15);
    write_greg(ucontext, REG_RIP, ctx.rip);
    write_greg(ucontext, REG_EFL, u64::from(ctx.eflags));
    if !ucontext.is_null() {
        // SAFETY: `uc_mcontext.fpregs` berada di offset 224 pada Linux x86-64.
        let fp_ptr = unsafe {
            core::ptr::read_unaligned(ucontext.add(UCONTEXT_FPREGS_OFFSET).cast::<*mut u8>())
        };
        if !fp_ptr.is_null() {
            // SAFETY: `_libc_fpstate` writable dari kernel Linux x86-64.
            unsafe {
                core::ptr::write_unaligned(fp_ptr.add(FPSTATE_MXCSR_OFFSET).cast::<u32>(), ctx.mx_csr);
                let xmm_dst = fp_ptr.add(FPSTATE_XMM_OFFSET);
                let src_base = core::ptr::from_ref(&ctx.xmm0).cast::<u8>();
                core::ptr::copy_nonoverlapping(src_base, xmm_dst, 16 * 16);
            }
        }
    }
}

fn is_guest_rip_fastfail_int29(rip: u64) -> bool {
    let Ok(addr) = usize::try_from(rip) else {
        return false;
    };
    let ptr = core::ptr::with_exposed_provenance::<u8>(addr);
    // SAFETY: `rip` adalah alamat instruksi guest yang baru saja mengeksekusi `#GP`.
    unsafe { ptr.read_unaligned() == 0xCD && ptr.add(1).read_unaligned() == 0x29 }
}

/// handle_trap_trace_if_applicable - Membersihkan bit `RFLAGS.TF` saat `SIGTRAP`/`TRAP_TRACE` terjadi.
///
/// # Returns
/// `true` bila sinyal ditangani sebagai `TRAP_TRACE` dan eksekusi dapat dilanjutkan.
pub(crate) fn handle_trap_trace_if_applicable(
    sig: i32,
    si_code: i32,
    ucontext: *mut u8,
) -> bool {
    if sig != SIGTRAP || si_code != TRAP_TRACE || ucontext.is_null() {
        return false;
    }
    let efl_offset = UCONTEXT_GREGS_OFFSET + REG_EFL * 8;
    // SAFETY: `ucontext` non-null dan memuat `uc_mcontext.gregs[REG_EFL]` di offset 40 + 17*8.
    unsafe {
        let efl_ptr = ucontext.add(efl_offset).cast::<u64>();
        let old = efl_ptr.read_unaligned();
        efl_ptr.write_unaligned(old & !RFLAGS_TF_BIT);
    }
    true
}

extern "C" fn crash_signal_handler(sig: i32, siginfo: *const u8, ucontext: *mut u8) {
    let si_code = read_si_code(siginfo);
    if handle_trap_trace_if_applicable(sig, si_code, ucontext) {
        return;
    }
    let rip = read_greg(ucontext, REG_RIP);
    let si_addr = read_si_addr(siginfo);
    if !ucontext.is_null()
        && rip > 0x10000
        && rip < crate::runtime::guest_va::GUEST_VA_MAX
        && !(sig == SIGSEGV && si_code == 128 && is_guest_rip_fastfail_int29(rip))
    {
        let (exc_code, num_params, info0, info1) = match sig {
            SIGSEGV | SIGBUS => {
                let err = read_greg(ucontext, REG_ERR);
                let write_flag = if (err & 2) != 0 { 1u64 } else { 0u64 };
                let fault_addr = if si_code == 128 { u64::MAX } else { si_addr };
                (0xC000_0005u32, 2u32, write_flag, fault_addr)
            }
            SIGILL => (0xC000_001Du32, 0u32, 0u64, 0u64),
            SIGFPE => (0xC000_0094u32, 0u32, 0u64, 0u64),
            _ => (0u32, 0u32, 0u64, 0u64),
        };
        if exc_code != 0 {
            let mut x64_ctx = build_x64_context_from_ucontext(ucontext);
            if (sig == SIGSEGV || sig == SIGILL)
                && crate::win32::ntoskrnl::instr_emu::is_enabled()
            {
                if crate::win32::ntoskrnl::instr_emu::try_emulate_kernel_instruction(&mut x64_ctx) {
                    write_x64_context_to_ucontext(ucontext, &x64_ctx);
                    return;
                }
                let mut fb = [0u8; 160];
                let mut flen = 0usize;
                push_bytes(&mut fb, &mut flen, b"[DRV-FAULT] sig=");
                push_dec_u32(&mut fb, &mut flen, u32::try_from(sig).unwrap_or(0));
                push_bytes(&mut fb, &mut flen, b" rip=0x");
                push_hex_u64(&mut fb, &mut flen, rip);
                push_bytes(&mut fb, &mut flen, b" si_addr=0x");
                push_hex_u64(&mut fb, &mut flen, si_addr);
                push_bytes(&mut fb, &mut flen, b" code=");
                if let Ok(raddr) = usize::try_from(rip) {
                    let p = core::ptr::with_exposed_provenance::<u8>(raddr);
                    for i in 0..8usize {
                        // SAFETY: `rip` berada pada kode guest executable yang baru dieksekusi.
                        let b = unsafe { p.add(i).read() };
                        push_hex_u64(&mut fb, &mut flen, u64::from(b));
                        push_bytes(&mut fb, &mut flen, b" ");
                    }
                }
                push_bytes(&mut fb, &mut flen, b"\n");
                let _ = sys_write(FileDescriptor::STANDARD_ERROR, &fb[..flen]);
            }
            if sig == SIGSEGV && si_code == 128 {
                let mut gb = [0u8; 768];
                let mut glen = 0usize;
                push_bytes(&mut gb, &mut glen, b"[GP-FAULT] rip=0x");
                push_hex_u64(&mut gb, &mut glen, rip);
                push_bytes(&mut gb, &mut glen, b" rsp=0x");
                push_hex_u64(&mut gb, &mut glen, x64_ctx.rsp);
                push_bytes(&mut gb, &mut glen, b" rax=0x");
                push_hex_u64(&mut gb, &mut glen, x64_ctx.rax);
                push_bytes(&mut gb, &mut glen, b" rbx=0x");
                push_hex_u64(&mut gb, &mut glen, x64_ctx.rbx);
                push_bytes(&mut gb, &mut glen, b" rcx=0x");
                push_hex_u64(&mut gb, &mut glen, x64_ctx.rcx);
                push_bytes(&mut gb, &mut glen, b" rdx=0x");
                push_hex_u64(&mut gb, &mut glen, x64_ctx.rdx);
                push_bytes(&mut gb, &mut glen, b" rsi=0x");
                push_hex_u64(&mut gb, &mut glen, x64_ctx.rsi);
                push_bytes(&mut gb, &mut glen, b" rdi=0x");
                push_hex_u64(&mut gb, &mut glen, x64_ctx.rdi);
                push_bytes(&mut gb, &mut glen, b" r8=0x");
                push_hex_u64(&mut gb, &mut glen, x64_ctx.r8);
                push_bytes(&mut gb, &mut glen, b" r9=0x");
                push_hex_u64(&mut gb, &mut glen, x64_ctx.r9);
                push_bytes(&mut gb, &mut glen, b" rbp=0x");
                push_hex_u64(&mut gb, &mut glen, x64_ctx.rbp);
                push_bytes(&mut gb, &mut glen, b" bytes=");
                if let Ok(raddr) = usize::try_from(rip) {
                    let p = core::ptr::with_exposed_provenance::<u8>(raddr);
                    for i in 0..16usize {
                        // SAFETY: Pointer offset stays within the validated guest buffer/instruction/string bounds.
                        let b = unsafe { p.add(i).read() };
                        push_hex_u64(&mut gb, &mut glen, u64::from(b));
                        push_bytes(&mut gb, &mut glen, b" ");
                    }
                }
                push_bytes(&mut gb, &mut glen, b"\n[GP-STK]");
                if let Ok(saddr) = usize::try_from(x64_ctx.rsp) {
                    let sp = core::ptr::with_exposed_provenance::<u64>(saddr);
                    for i in 0..16usize {
                        // SAFETY: `saddr` was checked readable in `/proc/self/maps` or alt-stack bounds.
                        let v = unsafe { sp.add(i).read_unaligned() };
                        if (0x1_0000_0000..0x3_0000_0000).contains(&v) {
                            push_bytes(&mut gb, &mut glen, b" +");
                            push_hex_u64(&mut gb, &mut glen, u64::try_from(i * 8).unwrap_or(0));
                            push_bytes(&mut gb, &mut glen, b"=0x");
                            push_hex_u64(&mut gb, &mut glen, v);
                        }
                    }
                }
                push_bytes(&mut gb, &mut glen, b"\n");
                let _ = sys_write(FileDescriptor::STANDARD_ERROR, &gb[..glen]);
            }
            let ctx_ptr = core::ptr::from_mut(&mut x64_ctx);
            let handled = if let Some((lim, base)) =
                crate::win32::kernel32::with_current_thread(|ctx| ctx.stack_bounds())
                && x64_ctx.rsp > lim.saturating_add(0x4000)
                && x64_ctx.rsp <= base
            {
                let mut cur_rsp: u64;
                // SAFETY: Membaca `rsp` aktif untuk mendeteksi apakah kita berada di `sigaltstack`.
                unsafe {
                    core::arch::asm!("mov {}, rsp", out(reg) cur_rsp, options(nomem, nostack, preserves_flags));
                }
                if cur_rsp < lim || cur_rsp > base {
                    // Jalankan dispatch VEH/SEH di atas stack guest (selaras Wine `setup_exception_record`),
                    // bukan di `sigaltstack` 64 KiB di luar `[TEB.StackLimit..TEB.StackBase]`.
                    #[repr(C)]
                    struct PivotArgs {
                        exc_code: u32,
                        num_params: u32,
                        rip: u64,
                        info0: u64,
                        info1: u64,
                        ctx: *mut windows_runtime::core::unwind::X64Context,
                    }
                    extern "C" fn pivot_entry(raw: *mut PivotArgs) -> u8 {
                        // SAFETY: `raw` valid selama panggilan ini; `ctx` hidup di frame caller.
                        let a = unsafe { &*raw };
                        u8::from(crate::win32::kernel32::try_dispatch_hardware_exception(
                            a.exc_code,
                            a.rip,
                            a.num_params,
                            a.info0,
                            a.info1,
                            a.ctx,
                        ))
                    }
                    let mut pargs = PivotArgs {
                        exc_code,
                        num_params,
                        rip,
                        info0,
                        info1,
                        ctx: ctx_ptr,
                    };
                    let target_rsp = (x64_ctx.rsp.saturating_sub(0x200)) & !0xF;
                    let ret_flag: u8;
                    // SAFETY: `target_rsp` berada di dalam `[TEB.StackLimit + 0x3E00 .. TEB.StackBase]`,
                    // dan `r12` callee-saved menyimpan `rsp` `sigaltstack` asli.
                    unsafe {
                        core::arch::asm!(
                            "mov r12, rsp",
                            "mov rsp, {target_rsp}",
                            "call {entry}",
                            "mov rsp, r12",
                            target_rsp = in(reg) target_rsp,
                            entry = in(reg) pivot_entry as *const (),
                            in("rdi") core::ptr::from_mut(&mut pargs),
                            lateout("al") ret_flag,
                            out("r12") _,
                            clobber_abi("C"),
                        );
                    }
                    ret_flag != 0
                } else {
                    crate::win32::kernel32::try_dispatch_hardware_exception(
                        exc_code,
                        rip,
                        num_params,
                        info0,
                        info1,
                        ctx_ptr,
                    )
                }
            } else {
                crate::win32::kernel32::try_dispatch_hardware_exception(
                    exc_code,
                    rip,
                    num_params,
                    info0,
                    info1,
                    ctx_ptr,
                )
            };
            if handled {
                write_x64_context_to_ucontext(ucontext, &x64_ctx);
                return;
            }
        }
    }
    let mut buf = [0u8; 512];
    let sig_name: &[u8] = match sig {
        SIGILL => b"SIGILL",
        SIGTRAP => b"SIGTRAP",
        SIGBUS => b"SIGBUS",
        SIGFPE => b"SIGFPE",
        SIGSEGV => b"SIGSEGV",
        _ => b"SIGNAL",
    };
    let pid = crate::platform::syscall::sys_getpid();
    let tid = crate::platform::syscall::sys_gettid();
    let mut pos = format_crash_header(pid, sig_name, rip, si_addr, &mut buf);
    if si_code != 0 {
        let fs_base: u64;
        let gs_base: u64;
        // SAFETY: `rdfsbase`/`rdgsbase` read active thread FS/GS base registers when FSGSBASE is enabled.
        unsafe {
            core::arch::asm!("rdfsbase {}", out(reg) fs_base, options(nomem, nostack, preserves_flags));
            core::arch::asm!("rdgsbase {}", out(reg) gs_base, options(nomem, nostack, preserves_flags));
        }
        push_bytes(&mut buf, &mut pos, b"  tid=");
        push_dec_u32(&mut buf, &mut pos, tid);
        push_bytes(&mut buf, &mut pos, b" si_code=");
        push_dec_u32(&mut buf, &mut pos, u32::try_from(si_code).unwrap_or(0));
        push_bytes(&mut buf, &mut pos, b" fs=0x");
        push_hex_u64(&mut buf, &mut pos, fs_base);
        push_bytes(&mut buf, &mut pos, b" gs=0x");
        push_hex_u64(&mut buf, &mut pos, gs_base);
        push_bytes(&mut buf, &mut pos, b"\n");
    }

    let regs: [(&[u8], usize); 16] = [
        (b"rax", REG_RAX),
        (b"rbx", REG_RBX),
        (b"rcx", REG_RCX),
        (b"rdx", REG_RDX),
        (b"rsi", REG_RSI),
        (b"rdi", REG_RDI),
        (b"rbp", REG_RBP),
        (b"rsp", REG_RSP),
        (b"r8 ", REG_R8),
        (b"r9 ", REG_R9),
        (b"r10", REG_R10),
        (b"r11", REG_R11),
        (b"r12", REG_R12),
        (b"r13", REG_R13),
        (b"r14", REG_R14),
        (b"r15", REG_R15),
    ];
    for (idx, (label, reg_idx)) in regs.iter().enumerate() {
        push_bytes(&mut buf, &mut pos, if idx % 4 == 0 { b"  " } else { b" " });
        push_bytes(&mut buf, &mut pos, label);
        push_bytes(&mut buf, &mut pos, b"=0x");
        push_hex_u64(&mut buf, &mut pos, read_greg(ucontext, *reg_idx));
        if idx % 4 == 3 {
            push_bytes(&mut buf, &mut pos, b"\n");
        }
    }

    let _ = sys_write(FileDescriptor::STANDARD_ERROR, &buf[..pos]);
    dump_host_map_for_rip(rip, si_addr);
    // SAFETY: `current_thread_context` dan `dump_call_ring_to_stderr` 100% async-signal-safe (tanpa lock/heap).
    if let Some(ctx_ptr) = unsafe { crate::runtime::thread::ThreadContext::current_thread_context() }
    {
        // SAFETY: `ctx_ptr` menunjuk `ThreadContext` milik thread yang sedang mengalami crash.
        let (stack_limit, stack_base) = unsafe { (*ctx_ptr).stack_bounds() };
        let sp = read_greg(ucontext, REG_RSP);
        let near_guard = si_addr != 0 && sp.abs_diff(si_addr) <= 4096;
        if near_guard {
            let _ = sys_write(
                FileDescriptor::STANDARD_ERROR,
                b"  hint: fault near rsp (possible stack overflow); use gdb/coredumpctl for exact backtrace\n",
            );
        } else if stack_base > stack_limit && sp >= stack_limit && sp < stack_base {
            let mut bt_buf = [0u8; 768];
            let mut bt_pos = 0usize;
            push_bytes(&mut bt_buf, &mut bt_pos, b"  bt:");
            let mut frames = 0usize;
            let mut cur = sp & !7u64;
            let mut scanned = 0usize;
            let mut last_val = 0u64;
            while cur.saturating_add(8) <= stack_base && scanned < 256 && frames < 10 {
                let slot_ptr = core::ptr::with_exposed_provenance::<u64>(
                    usize::try_from(cur).unwrap_or(0),
                );
                // SAFETY: `cur` berada ketat di dalam `[stack_limit, stack_base)` thread ini dan tidak dekat guard page.
                let val = unsafe { core::ptr::read_unaligned(slot_ptr) };
                if val != last_val {
                    let mut tmp = [0u8; 96];
                    let tlen = format_fault_location(val, &mut tmp);
                    if tlen > 0 && !tmp[..tlen].starts_with(b"unknown+") {
                        push_bytes(&mut bt_buf, &mut bt_pos, if frames == 0 { b" " } else { b" <- " });
                        push_bytes(&mut bt_buf, &mut bt_pos, &tmp[..tlen]);
                        frames += 1;
                        last_val = val;
                    }
                }
                cur = cur.saturating_add(8);
                scanned += 1;
            }
            if frames > 0 {
                push_bytes(&mut bt_buf, &mut bt_pos, b"\n");
                let _ = sys_write(FileDescriptor::STANDARD_ERROR, &bt_buf[..bt_pos]);
            }
        }
        // SAFETY: `ctx_ptr` menunjuk `ThreadContext` milik thread yang sedang mengalami crash.
        unsafe { (*ctx_ptr).dump_call_ring_to_stderr() };
    }
    sys_exit_group(128i32.saturating_add(sig));
}

/// install_crash_handlers - Mengalokasikan `sigaltstack` 64 KiB dan memasang handler fault.
///
/// # Returns
/// `Ok(())` bila seluruh handler sinyal berhasil terpasang.
///
/// # Errors
/// Mengembalikan `HostError::SyscallFailed` jika `mmap`, `sigaltstack`, atau `rt_sigaction` gagal.
///
/// # Context
/// Dipanggil sekali di awal `load_and_run_executable`.
pub fn install_crash_handlers() -> Result<(), HostError> {
    if !CRASH_STACK_INSTALLED.swap(true, Ordering::AcqRel) {
        let Some(stack_len) = NonZeroUsize::new(CRASH_STACK_SIZE) else {
            return Err(HostError::IoError("invalid crash stack size"));
        };
        let stack_ptr = sys_mmap(
            None,
            stack_len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        )
        .map_err(HostError::SyscallFailed)?;
        let alt = SigAltStack {
            ss_sp: u64::try_from(stack_ptr.as_ptr().addr()).unwrap_or(0),
            ss_flags: 0,
            padding0: 0,
            ss_size: u64::try_from(CRASH_STACK_SIZE).unwrap_or(0),
        };
        // SAFETY: `stack_ptr` baru dipetakan sepanjang `CRASH_STACK_SIZE` dan tidak pernah di-unmap.
        unsafe { sys_sigaltstack(&alt, core::ptr::null_mut()) }.map_err(HostError::SyscallFailed)?;
        MAIN_CRASH_STACK_BASE.store(alt.ss_sp, Ordering::Release);
    }

    let action = SigAction {
        sa_handler: u64::try_from((crash_signal_handler as *const ()).addr()).unwrap_or(0),
        sa_flags: SA_SIGINFO | SA_ONSTACK | SA_RESTORER | SA_NODEFER,
        sa_restorer: u64::try_from((signal_restorer as *const ()).addr()).unwrap_or(0),
        sa_mask: 0,
    };
    for sig in [SIGILL, SIGTRAP, SIGBUS, SIGFPE, SIGSEGV] {
        // SAFETY: `crash_signal_handler` 100% async-signal-safe dan `signal_restorer` memanggil `rt_sigreturn`.
        unsafe { sys_rt_sigaction(sig, &action, core::ptr::null_mut()) }
            .map_err(HostError::SyscallFailed)?;
    }
    crate::runtime::thread::suspend::install_suspend_signal_handler()?;
    Ok(())
}

/// CrashAltStackGuard - Guard RAII untuk `sigaltstack` 64 KiB milik satu thread sekunder.
pub struct CrashAltStackGuard {
    stack_ptr: core::ptr::NonNull<u8>,
    stack_len: NonZeroUsize,
    previous_stack: SigAltStack,
}

impl CrashAltStackGuard {
    /// bounds - Mengembalikan rentang `(lo, hi)` stack alternatif thread ini.
    pub fn bounds(&self) -> (u64, u64) {
        let base = u64::try_from(self.stack_ptr.as_ptr().addr()).unwrap_or(0);
        let len = u64::try_from(self.stack_len.get()).unwrap_or(0);
        (base, base.saturating_add(len))
    }
}

impl Drop for CrashAltStackGuard {
    fn drop(&mut self) {
        // SAFETY: Mengembalikan `sigaltstack` sebelumnya sebelum me-`munmap` stack milik guard.
        if unsafe { sys_sigaltstack(&self.previous_stack, core::ptr::null_mut()) }.is_ok() {
            let _ = sys_munmap(self.stack_ptr, self.stack_len);
        }
    }
}

/// install_current_thread_sigaltstack - Memasang `sigaltstack` 64 KiB untuk thread aktif.
///
/// # Returns
/// `CrashAltStackGuard` yang memulihkan `sigaltstack` lama dan melepas halaman saat `drop`.
///
/// # Errors
/// Mengembalikan `HostError::SyscallFailed` jika `mmap` atau `sigaltstack` gagal.
pub fn install_current_thread_sigaltstack() -> Result<CrashAltStackGuard, HostError> {
    let Some(stack_len) = NonZeroUsize::new(CRASH_STACK_SIZE) else {
        return Err(HostError::IoError("invalid crash stack size"));
    };
    let stack_ptr = sys_mmap(
        None,
        stack_len,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        None,
        0,
    )
    .map_err(HostError::SyscallFailed)?;
    let alt = SigAltStack {
        ss_sp: u64::try_from(stack_ptr.as_ptr().addr()).unwrap_or(0),
        ss_flags: 0,
        padding0: 0,
        ss_size: u64::try_from(CRASH_STACK_SIZE).unwrap_or(0),
    };
    let mut previous_stack = SigAltStack::default();
    // SAFETY: `stack_ptr` baru dipetakan sepanjang `CRASH_STACK_SIZE` dan disimpan dalam guard RAII.
    if let Err(err) = unsafe { sys_sigaltstack(&alt, &mut previous_stack) } {
        let _ = sys_munmap(stack_ptr, stack_len);
        return Err(HostError::SyscallFailed(err));
    }
    Ok(CrashAltStackGuard {
        stack_ptr,
        stack_len,
        previous_stack,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crash_handler_formats_known_module_plus_rva_and_unknown_address_lock_free() {
        clear_module_snapshots();
        publish_module_snapshot(0x1_8000_0000, 0x10_0000, "dxgi.dll");
        let mut out = [0u8; 128];
        let len_known = format_fault_location(0x1_8000_1234, &mut out);
        assert_eq!(&out[..len_known], b"dxgi.dll+0x1234");

        let len_unknown = format_fault_location(0xDEAD_BEEF, &mut out);
        assert_eq!(&out[..len_unknown], b"unknown+0xdeadbeef");

        remove_module_snapshot(0x1_8000_0000);
        let len_removed = format_fault_location(0x1_8000_1234, &mut out);
        assert_eq!(&out[..len_removed], b"unknown+0x180001234");

        let mut hdr = [0u8; 256];
        let hdr_len = format_crash_header(4242, b"SIGSEGV", 0xDEAD_BEEF, 0x1000, &mut hdr);
        assert_eq!(
            &hdr[..hdr_len],
            b"[CRASH pid=4242] SIGSEGV at unknown+0xdeadbeef (si_addr=0x1000)\n"
        );
        let trap_len = format_crash_header(77, b"SIGTRAP", 0x0001_8362_C91C, 0, &mut hdr);
        assert_eq!(
            &hdr[..trap_len],
            b"[CRASH pid=77] SIGTRAP at unknown+0x18362c91c (si_addr=0x0)\n"
        );
    }

    #[test]
    fn crash_handler_install_and_sigaltstack_succeeds() {
        assert_eq!(install_crash_handlers(), Ok(()));
    }

    #[test]
    fn crash_handler_per_thread_altstack_install_and_drop_succeeds() {
        let guard = install_current_thread_sigaltstack();
        assert!(guard.is_ok());
        drop(guard);
    }

    #[test]
    fn crash_handler_parse_maps_line_file_offset_uses_entry_offset() {
        let line = b"55a016d2e000-55a016ed0000 r-xp 0009c000 00:24 9297310 /usr/bin/example";
        assert_eq!(
            parse_maps_line_file_offset(line, 0x55a0_16db_db1e),
            Some(0x12_bb1e)
        );
        assert_eq!(parse_maps_line_file_offset(line, 0x55a0_16d2_dfff), None);
        assert_eq!(parse_maps_line_file_offset(line, 0x55a0_16ed_0000), None);
        let anon = b"7fff1000-7fff2000 rw-p 00000000 00:00 0";
        assert_eq!(parse_maps_line_file_offset(anon, 0x7fff_1010), Some(0x10));
    }

    #[test]
    fn crash_handler_clears_rflags_tf_on_trap_trace() {
        let mut fake_uc = [0u8; 256];
        let efl_off = UCONTEXT_GREGS_OFFSET + 17 * 8;
        let orig_efl: u64 = 0x0000_0246 | (1 << 8);
        fake_uc[efl_off..efl_off + 8].copy_from_slice(&orig_efl.to_le_bytes());
        assert!(handle_trap_trace_if_applicable(SIGTRAP, 2, fake_uc.as_mut_ptr()));
        let cleared = u64::from_le_bytes([
            fake_uc[efl_off],
            fake_uc[efl_off + 1],
            fake_uc[efl_off + 2],
            fake_uc[efl_off + 3],
            fake_uc[efl_off + 4],
            fake_uc[efl_off + 5],
            fake_uc[efl_off + 6],
            fake_uc[efl_off + 7],
        ]);
        assert_eq!(cleared & (1 << 8), 0);
        assert_eq!(cleared, 0x0000_0246);
        assert!(!handle_trap_trace_if_applicable(SIGTRAP, 1, fake_uc.as_mut_ptr()));
    }
}
