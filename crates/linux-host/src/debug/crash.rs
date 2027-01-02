// Copyright (c) budicuy by dolphin developer 2026
//! Handler sinyal crash async-signal-safe (`SIGSEGV`/`SIGILL`/`SIGFPE`/`SIGBUS`/`SIGTRAP`) dan snapshot modul.

use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};

use crate::HostError;
use crate::platform::syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE, SA_ONSTACK, SA_RESTORER, SA_SIGINFO,
    SigAction, SigAltStack, sys_exit_group, sys_mmap, sys_munmap, sys_rt_sigaction,
    sys_sigaltstack,
};

pub use super::crash_format::format_fault_location;

/// Kapasitas maksimum snapshot modul untuk lookup async-signal-safe saat crash.
pub const MAX_CRASH_MODULES: usize = 64;

const CRASH_STACK_SIZE: usize = 64 * 1024;
pub(super) const MAX_MOD_NAME_LEN: usize = 64;
pub(super) const SIGILL: i32 = 4;
pub(super) const SIGTRAP: i32 = 5;
pub(super) const SIGBUS: i32 = 7;
pub(super) const SIGFPE: i32 = 8;
pub(super) const SIGSEGV: i32 = 11;

const UCONTEXT_GREGS_OFFSET: usize = 40;
pub(super) const REG_R8: usize = 0;
pub(super) const REG_R9: usize = 1;
pub(super) const REG_R10: usize = 2;
pub(super) const REG_R11: usize = 3;
pub(super) const REG_R12: usize = 4;
pub(super) const REG_R13: usize = 5;
pub(super) const REG_R14: usize = 6;
pub(super) const REG_R15: usize = 7;
pub(super) const REG_RDI: usize = 8;
pub(super) const REG_RSI: usize = 9;
pub(super) const REG_RBP: usize = 10;
pub(super) const REG_RBX: usize = 11;
pub(super) const REG_RDX: usize = 12;
pub(super) const REG_RAX: usize = 13;
pub(super) const REG_RCX: usize = 14;
pub(super) const REG_RSP: usize = 15;
const REG_RIP: usize = 16;
const TRAP_TRACE: i32 = 2;
const REG_EFL: usize = 17;
const REG_ERR: usize = 19;
const UCONTEXT_FPREGS_OFFSET: usize = 224;
const FPSTATE_MXCSR_OFFSET: usize = 24;
const FPSTATE_XMM_OFFSET: usize = 160;
const SA_NODEFER: u64 = 0x4000_0000;
const RFLAGS_TF_BIT: u64 = 1 << 8;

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
        Some((
            base,
            base.saturating_add(u64::try_from(CRASH_STACK_SIZE).unwrap_or(0)),
        ))
    }
}

pub(super) fn find_module_for_rip(rip: u64) -> Option<([u8; MAX_MOD_NAME_LEN], usize, u64)> {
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
            return Some((local_name, name_len, rip.saturating_sub(base)));
        }
    }
    None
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
#[cfg(test)]
pub(crate) fn clear_module_snapshots() {
    for slot in &CRASH_MODULES {
        slot.base.store(0, Ordering::Release);
        slot.name_len.store(0, Ordering::Release);
        slot.size.store(0, Ordering::Release);
    }
}

#[unsafe(naked)]
pub(crate) unsafe extern "C" fn signal_restorer() {
    // SYS_rt_sigreturn = 15 (Linux x86-64).
    core::arch::naked_asm!("mov eax, 15", "syscall");
}

pub(super) fn read_greg(ucontext: *const u8, index: usize) -> u64 {
    if ucontext.is_null() {
        return 0;
    }
    let offset = UCONTEXT_GREGS_OFFSET.saturating_add(index.saturating_mul(8));
    // SAFETY: Kernel Linux x86-64 menjamin `ucontext_t.uc_mcontext.gregs` berada di offset 40.
    unsafe { core::ptr::read_unaligned(ucontext.add(offset).cast::<u64>()) }
}

fn write_greg(ucontext: *mut u8, index: usize, value: u64) {
    if ucontext.is_null() {
        return;
    }
    let offset = UCONTEXT_GREGS_OFFSET.saturating_add(index.saturating_mul(8));
    // SAFETY: Kernel Linux x86-64 menjamin `ucontext_t.uc_mcontext.gregs` writable di offset 40.
    unsafe { core::ptr::write_unaligned(ucontext.add(offset).cast::<u64>(), value) };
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

fn build_x64_context_from_ucontext(
    ucontext: *const u8,
) -> windows_runtime::core::unwind::X64Context {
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
                ctx.mx_csr =
                    core::ptr::read_unaligned(fp_ptr.add(FPSTATE_MXCSR_OFFSET).cast::<u32>());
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
    for (idx, val) in [
        (REG_RAX, ctx.rax), (REG_RCX, ctx.rcx), (REG_RDX, ctx.rdx), (REG_RBX, ctx.rbx),
        (REG_RSP, ctx.rsp), (REG_RBP, ctx.rbp), (REG_RSI, ctx.rsi), (REG_RDI, ctx.rdi),
        (REG_R8, ctx.r8), (REG_R9, ctx.r9), (REG_R10, ctx.r10), (REG_R11, ctx.r11),
        (REG_R12, ctx.r12), (REG_R13, ctx.r13), (REG_R14, ctx.r14), (REG_R15, ctx.r15),
        (REG_RIP, ctx.rip), (REG_EFL, u64::from(ctx.eflags)),
    ] {
        write_greg(ucontext, idx, val);
    }
    if !ucontext.is_null() {
        // SAFETY: `uc_mcontext.fpregs` berada di offset 224 pada Linux x86-64.
        let fp_ptr = unsafe {
            core::ptr::read_unaligned(ucontext.add(UCONTEXT_FPREGS_OFFSET).cast::<*mut u8>())
        };
        if !fp_ptr.is_null() {
            // SAFETY: `_libc_fpstate` writable dari kernel Linux x86-64.
            unsafe {
                core::ptr::write_unaligned(
                    fp_ptr.add(FPSTATE_MXCSR_OFFSET).cast::<u32>(),
                    ctx.mx_csr,
                );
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
                super::crash_format::dump_drv_fault_if_debug(sig, rip, si_addr);
            }
            if sig == SIGSEGV && si_code == 128 {
                super::crash_format::dump_gp_fault_if_debug(rip, &x64_ctx);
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
                    core::arch::asm!(
                        "mov {}, rsp",
                        out(reg) cur_rsp,
                        options(nomem, nostack, preserves_flags)
                    );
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
                        exc_code, rip, num_params, info0, info1, ctx_ptr,
                    )
                }
            } else {
                crate::win32::kernel32::try_dispatch_hardware_exception(
                    exc_code, rip, num_params, info0, info1, ctx_ptr,
                )
            };
            if handled {
                write_x64_context_to_ucontext(ucontext, &x64_ctx);
                return;
            }
        }
    }
    super::crash_format::dump_fatal_crash_report(sig, si_code, rip, si_addr, ucontext);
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
        unsafe { sys_sigaltstack(&alt, core::ptr::null_mut()) }
            .map_err(HostError::SyscallFailed)?;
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
    fn crash_handler_clears_rflags_tf_on_trap_trace() {
        let mut fake_uc = [0u8; 256];
        let efl_off = UCONTEXT_GREGS_OFFSET + 17 * 8;
        let orig_efl: u64 = 0x0000_0246 | (1 << 8);
        fake_uc[efl_off..efl_off + 8].copy_from_slice(&orig_efl.to_le_bytes());
        assert!(handle_trap_trace_if_applicable(
            SIGTRAP,
            2,
            fake_uc.as_mut_ptr()
        ));
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&fake_uc[efl_off..efl_off + 8]);
        let cleared = u64::from_le_bytes(bytes);
        assert_eq!(cleared & (1 << 8), 0);
        assert_eq!(cleared, 0x0000_0246);
        assert!(!handle_trap_trace_if_applicable(
            SIGTRAP,
            1,
            fake_uc.as_mut_ptr()
        ));
    }
}
