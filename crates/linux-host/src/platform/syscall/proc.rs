// Copyright (c) budicuy by dolphin developer 2026
//! Syscall proses, thread (`clone`), sinyal, `arch_prctl`, dan waktu.

use super::*;
use core::sync::atomic::{AtomicUsize, Ordering};

/// Fungsi vDSO `clock_gettime(clk_id, tp) -> i32` yang didaftarkan oleh binary `std`.
static VDSO_CLOCK_GETTIME: AtomicUsize = AtomicUsize::new(0);

/// register_vdso_clock_gettime - Mendaftarkan `clock_gettime` vDSO glibc agar pembacaan jam tanpa syscall kernel.
pub fn register_vdso_clock_gettime(func: extern "C" fn(i32, *mut LinuxTimespec) -> i32) {
    VDSO_CLOCK_GETTIME.store((func as *const ()).addr(), Ordering::Release);
}

#[inline]
fn read_clock_timespec(clock_id: i32) -> Result<LinuxTimespec, Errno> {
    let mut ts = LinuxTimespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let vdso = VDSO_CLOCK_GETTIME.load(Ordering::Acquire);
    if vdso != 0 {
        // SAFETY: `vdso` berasal dari `register_vdso_clock_gettime` dengan ABI `extern "C" fn(i32, *mut LinuxTimespec) -> i32`.
        let func: extern "C" fn(i32, *mut LinuxTimespec) -> i32 =
            unsafe { core::mem::transmute(core::ptr::with_exposed_provenance::<()>(vdso)) };
        if func(clock_id, &raw mut ts) == 0 {
            return Ok(ts);
        }
    }
    // SAFETY: `ts` dialokasikan di stack dan writable sepanjang 16 byte.
    let raw = unsafe {
        syscall2(
            SYS_CLOCK_GETTIME,
            usize::from_ne_bytes(i64::from(clock_id).to_ne_bytes()),
            core::ptr::from_mut(&mut ts).addr(),
        )
    };
    decode_result(raw)?;
    Ok(ts)
}

/// sys_arch_prctl - Mengatur parameter arsitektur thread (mis. `ARCH_SET_GS`).
///
/// # Parameters
/// - `code`: Kode operasi `arch_prctl`.
/// - `addr`: Nilai alamat basis 64-bit.
///
/// # Returns
/// `Ok(())` bila berhasil.
///
/// # Errors
/// Mengembalikan `Errno` bila kernel menolak nilai register.
///
/// # Context
/// Syscall Linux x86-64 `arch_prctl` (`SYS_ARCH_PRCTL`).
pub fn sys_arch_prctl(code: i32, addr: u64) -> Result<(), Errno> {
    let addr_usize = usize::try_from(addr).map_err(|_| Errno::EINVAL)?;
    // SAFETY: Pemanggil menjamin `addr` menunjuk TEB valid selama `GS` digunakan.
    let raw = unsafe {
        syscall2(
            SYS_ARCH_PRCTL,
            usize::from_ne_bytes(i64::from(code).to_ne_bytes()),
            addr_usize,
        )
    };
    decode_result(raw).map(|_| ())
}

/// sys_arch_prctl_get_gs - Membaca basis register segmen `GS` thread aktif.
///
/// # Returns
/// Alamat basis `GS` 64-bit (`0` bila belum terpasang).
///
/// # Errors
/// Mengembalikan `Errno` bila kernel menolak pembacaan.
///
/// # Context
/// Syscall Linux x86-64 `arch_prctl(ARCH_GET_GS, &out)`.
pub fn sys_arch_prctl_get_gs() -> Result<u64, Errno> {
    let mut addr: u64 = 0;
    // SAFETY: `addr` valid di stack sepanjang 8 byte dan writable oleh kernel.
    let raw = unsafe {
        syscall2(
            SYS_ARCH_PRCTL,
            usize::from_ne_bytes(i64::from(ARCH_GET_GS).to_ne_bytes()),
            core::ptr::from_mut(&mut addr).addr(),
        )
    };
    decode_result(raw)?;
    Ok(addr)
}

/// sys_clock_gettime_monotonic_ns - Membaca waktu monotonik kernel dalam nanodetik.
///
/// # Returns
/// Timestamp monotonik `u64` dalam nanodetik.
///
/// # Errors
/// Mengembalikan `Errno` bila syscall gagal atau timestamp negatif.
///
/// # Context
/// Syscall Linux x86-64 `clock_gettime(CLOCK_MONOTONIC, ...)`.
pub fn sys_clock_gettime_monotonic_ns() -> Result<u64, Errno> {
    let ts = read_clock_timespec(CLOCK_MONOTONIC)?;
    let secs = u64::try_from(ts.tv_sec).map_err(|_| Errno::EINVAL)?;
    let nsecs = u64::try_from(ts.tv_nsec).map_err(|_| Errno::EINVAL)?;
    secs.checked_mul(1_000_000_000)
        .and_then(|ns| ns.checked_add(nsecs))
        .ok_or(Errno::EINVAL)
}

/// sys_getpid - Mengembalikan Process ID Linux saat ini sebagai `u32`.
///
/// # Returns
/// PID proses aktif.
///
/// # Context
/// Syscall Linux x86-64 `getpid` (`SYS_GETPID`).
pub fn sys_getpid() -> u32 {
    // SAFETY: `getpid` tidak mengambil pointer dan selalu berhasil di Linux.
    let raw = unsafe { syscall1(SYS_GETPID, 0) };
    u32::try_from(raw).unwrap_or(0)
}

/// sys_getppid - Mengembalikan Parent Process ID Linux saat ini sebagai `u32`.
///
/// # Returns
/// PPID proses induk aktif.
///
/// # Context
/// Syscall Linux x86-64 `getppid` (`110`).
pub fn sys_getppid() -> u32 {
    const SYS_GETPPID: usize = 110;
    // SAFETY: `getppid` tidak mengambil pointer dan selalu berhasil di Linux.
    let raw = unsafe { syscall1(SYS_GETPPID, 0) };
    u32::try_from(raw).unwrap_or(0)
}

/// sys_gettid - Mengembalikan Thread ID Linux saat ini sebagai `u32`.
///
/// # Returns
/// TID thread aktif.
///
/// # Context
/// Syscall Linux x86-64 `gettid` (`SYS_GETTID`).
pub fn sys_gettid() -> u32 {
    // SAFETY: `gettid` tidak mengambil pointer dan selalu berhasil di Linux.
    let raw = unsafe { syscall1(SYS_GETTID, 0) };
    u32::try_from(raw).unwrap_or(0)
}

/// sys_clone_thread - Membuat thread OS baru menggunakan stack privat yang sudah dipetakan.
///
/// # Parameters
/// - `flags`: Bitmask `CLONE_*`.
/// - `stack_top`: Batas atas stack child (wajib ter-align 16 byte dan writable).
/// - `parent_tid`: Pointer penerima TID pada parent bila `CLONE_PARENT_SETTID`.
/// - `child_tid`: Pointer futex cleartid bila `CLONE_CHILD_CLEARTID`.
/// - `entry`: Titik masuk thread child yang tidak pernah kembali.
/// - `arg`: Argumen pointer mentah yang diteruskan ke `entry`.
///
/// # Returns
/// TID child pada proses pemanggil.
///
/// # Errors
/// Mengembalikan `Errno` bila alignment invalid atau `clone` ditolak kernel.
///
/// # Safety
/// Pemanggil menjamin `stack_top` valid/writable minimal 16 byte ke bawah, pointer TID valid selama
/// thread aktif, serta `entry` aman dijalankan pada thread baru dengan argumen `arg`.
pub unsafe fn sys_clone_thread(
    flags: u64,
    stack_top: *mut u8,
    parent_tid: *mut u32,
    child_tid: *mut u32,
    entry: extern "C" fn(*mut u8) -> !,
    arg: *mut u8,
) -> Result<u32, Errno> {
    if stack_top.is_null() || (stack_top.addr() & 0xF) != 0 {
        return Err(Errno::EINVAL);
    }
    let flags_usize = usize::try_from(flags).map_err(|_| Errno::EINVAL)?;
    let entry_addr = (entry as *const ()).addr();
    let arg_addr = arg.addr();
    // SAFETY: Pemanggil menjamin minimal 16 byte writable di bawah `stack_top`.
    // Menyimpan `(arg, entry)` di stack child menghindari pembacaan frame stack parent oleh child.
    let child_sp = unsafe {
        let slot_entry = stack_top.byte_sub(8).cast::<usize>();
        let slot_arg = stack_top.byte_sub(16).cast::<usize>();
        slot_entry.write(entry_addr);
        slot_arg.write(arg_addr);
        slot_arg.cast::<u8>()
    };
    let ret: isize;
    // SAFETY: ABI `SYS_CLONE` Linux x86-64: `rdi=flags`, `rsi=child_sp`, `rdx=parent_tid`,
    // `r10=child_tid`, `r8=tls(0)`. Pada branch child (`rax == 0`), `pop rdi; pop rax; call rax`
    // langsung masuk ke `entry(arg)` pada stack child ter-align 16 byte tanpa kembali.
    unsafe {
        asm!(
            "syscall",
            "test rax, rax",
            "jnz 2f",
            "pop rdi",
            "pop rax",
            "and rsp, -16",
            "call rax",
            "ud2",
            "2:",
            inlateout("rax") SYS_CLONE => ret,
            in("rdi") flags_usize,
            in("rsi") child_sp.addr(),
            in("rdx") parent_tid.addr(),
            in("r10") child_tid.addr(),
            in("r8") 0usize,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    let tid_usize = decode_result(ret)?;
    u32::try_from(tid_usize).map_err(|_| Errno::EINVAL)
}

/// sys_exit_thread - Mengakhiri hanya thread aktif saat ini (bukan seluruh proses).
///
/// # Parameters
/// - `code`: Exit code thread Linux.
///
/// # Context
/// Syscall Linux x86-64 `exit` (`SYS_EXIT`); tidak pernah kembali.
pub fn sys_exit_thread(code: i32) -> ! {
    // SAFETY: `exit` segera mengakhiri thread saat ini dan tidak pernah kembali.
    let _ = unsafe { syscall1(SYS_EXIT, usize::from_ne_bytes(i64::from(code).to_ne_bytes())) };
    loop {
        core::hint::spin_loop();
    }
}

/// sys_rt_sigaction - Memasang handler sinyal kernel Linux x86-64.
///
/// # Parameters
/// - `sig`: Nomor sinyal POSIX (mis. `11` untuk `SIGSEGV`).
/// - `act`: Pointer `SigAction` baru (boleh null bila hanya membaca).
/// - `old_act`: Pointer keluaran `SigAction` sebelumnya (boleh null).
///
/// # Returns
/// `Ok(())` bila berhasil.
///
/// # Errors
/// Mengembalikan `Errno` jika nomor sinyal atau argumen ditolak kernel.
///
/// # Safety
/// Pemanggil wajib memastikan `act`/`old_act` valid sesuai ukuran `SigAction` dan handler
/// bersifat async-signal-safe.
pub unsafe fn sys_rt_sigaction(
    sig: i32,
    act: *const SigAction,
    old_act: *mut SigAction,
) -> Result<(), Errno> {
    let sig_usize = usize::from_ne_bytes(i64::from(sig).to_ne_bytes());
    // SAFETY: ABI `SYS_rt_sigaction` Linux x86-64 memakai `sigsetsize = 8`.
    let raw = unsafe { syscall4(SYS_RT_SIGACTION, sig_usize, act.addr(), old_act.addr(), 8) };
    decode_result(raw).map(|_| ())
}

/// sys_tgkill - Mengirim sinyal POSIX ke satu thread spesifik di grup proses aktif.
///
/// # Parameters
/// - `tgid`: Process ID (`sys_getpid()`).
/// - `tid`: Linux thread ID target (`sys_gettid()`).
/// - `sig`: Nomor sinyal POSIX (mis. `12` untuk `SIGUSR2`).
///
/// # Returns
/// `Ok(())` bila kernel menerima pengiriman sinyal.
///
/// # Errors
/// Mengembalikan `Errno` jika `tid` sudah keluar atau parameter tidak valid.
pub fn sys_tgkill(tgid: u32, tid: u32, sig: i32) -> Result<(), Errno> {
    let tgid_u = usize::try_from(tgid).unwrap_or(0);
    let tid_u = usize::try_from(tid).unwrap_or(0);
    let sig_u = usize::from_ne_bytes(i64::from(sig).to_ne_bytes());
    // SAFETY: `SYS_tgkill` tidak mendereferensikan pointer pengguna.
    let raw = unsafe { syscall3(SYS_TGKILL, tgid_u, tid_u, sig_u) };
    decode_result(raw).map(|_| ())
}

/// sys_sigaltstack - Memasang stack alternatif sinyal untuk thread aktif.
///
/// # Parameters
/// - `ss`: Pointer `SigAltStack` baru.
/// - `old_ss`: Pointer keluaran `SigAltStack` sebelumnya (boleh null).
///
/// # Returns
/// `Ok(())` bila berhasil.
///
/// # Errors
/// Mengembalikan `Errno` jika buffer terlalu kecil atau stack sedang dipakai.
///
/// # Safety
/// Buffer `ss.ss_sp..ss.ss_sp + ss.ss_size` wajib valid dan tetap hidup selama handler aktif.
pub unsafe fn sys_sigaltstack(
    ss: *const SigAltStack,
    old_ss: *mut SigAltStack,
) -> Result<(), Errno> {
    // SAFETY: ABI `SYS_sigaltstack` Linux x86-64 meneruskan `(ss, old_ss)`.
    let raw = unsafe { syscall2(SYS_SIGALTSTACK, ss.addr(), old_ss.addr()) };
    decode_result(raw).map(|_| ())
}

/// sys_clock_gettime_realtime_ns - Membaca waktu `CLOCK_REALTIME` dalam nanodetik sejak Unix epoch.
///
/// # Returns
/// Nanodetik bertanda sejak 1970-01-01T00:00:00Z.
///
/// # Errors
/// Mengembalikan `Errno` bila kernel menolak pembacaan jam.
///
/// # Context
/// Dipakai oleh `GetSystemTimeAsFileTime`.
pub fn sys_clock_gettime_realtime_ns() -> Result<i128, Errno> {
    let ts = read_clock_timespec(CLOCK_REALTIME)?;
    Ok(i128::from(ts.tv_sec) * 1_000_000_000 + i128::from(ts.tv_nsec))
}

/// sys_exit_group - Mengakhiri seluruh thread proses dengan exit code `code`.
///
/// # Parameters
/// - `code`: Exit code proses Linux.
///
/// # Context
/// Syscall Linux x86-64 `exit_group` (`SYS_EXIT_GROUP`); tidak pernah kembali.
pub fn sys_exit_group(code: i32) -> ! {
    // SAFETY: `exit_group` segera mengakhiri proses dan tidak pernah kembali.
    let _ = unsafe {
        syscall1(
            SYS_EXIT_GROUP,
            usize::from_ne_bytes(i64::from(code).to_ne_bytes()),
        )
    };
    loop {
        core::hint::spin_loop();
    }
}

/// sys_fork - Membuat proses anak Linux (`0` di anak, PID anak di induk).
///
/// # Safety
/// Tidak aman dipanggil jika thread lain memegang lock atau memakai glibc TLS;
/// wajib langsung memanggil `sys_execve` atau `sys_exit_group` di proses anak.
pub unsafe fn sys_fork() -> Result<i32, Errno> {
    // SAFETY: Pemanggil menjamin invarian async-signal-safe sebelum `execve`.
    let ret = unsafe { syscall1(SYS_FORK, 0) };
    let raw = decode_result(ret)?;
    i32::try_from(raw).map_err(|_| Errno::EOVERFLOW)
}

/// sys_execve - Mengganti image proses aktif dengan executable `path_nul`.
///
/// # Safety
/// `argv` dan `envp` wajib diakhiri pointer null dan menunjuk string C valid.
pub unsafe fn sys_execve(
    path_nul: &[u8],
    argv: *const *const u8,
    envp: *const *const u8,
) -> Result<(), Errno> {
    if path_nul.last() != Some(&0) {
        return Err(Errno::EINVAL);
    }
    // SAFETY: Pemanggil menjamin `argv` dan `envp` null-terminated valid.
    let ret = unsafe {
        syscall3(
            SYS_EXECVE,
            path_nul.as_ptr().addr(),
            argv.addr(),
            envp.addr(),
        )
    };
    decode_result(ret).map(|_| ())
}

/// sys_wait4 - Menunggu status berakhirnya proses anak `pid`.
pub fn sys_wait4(pid: i32, status_out: &mut i32, options: i32) -> Result<i32, Errno> {
    // SAFETY: `status_out` writable 4 byte dan `rusage` null.
    let ret = unsafe {
        syscall4(
            SYS_WAIT4,
            usize::from_ne_bytes(i64::from(pid).to_ne_bytes()),
            core::ptr::from_mut(status_out).addr(),
            usize::from_ne_bytes(i64::from(options).to_ne_bytes()),
            0,
        )
    };
    let raw = decode_result(ret)?;
    i32::try_from(raw).map_err(|_| Errno::EOVERFLOW)
}

/// sys_kill - Mengirim sinyal POSIX (`SIGTERM`/`SIGKILL`) ke proses `pid`.
pub fn sys_kill(pid: i32, sig: i32) -> Result<(), Errno> {
    // SAFETY: Argumen skalar murni mengikuti ABI `kill(pid, sig)`.
    let ret = unsafe {
        syscall2(
            SYS_KILL,
            i32_as_syscall_arg(pid),
            i32_as_syscall_arg(sig),
        )
    };
    decode_result(ret).map(|_| ())
}

/// Konstanta `prctl(PR_SET_SYSCALL_USER_DISPATCH)` Linux x86-64.
pub const PR_SET_SYSCALL_USER_DISPATCH: u64 = 59;
/// Nonaktifkan filter Syscall User Dispatch.
pub const PR_SYS_DISPATCH_OFF: u64 = 0;
/// Aktifkan filter Syscall User Dispatch.
pub const PR_SYS_DISPATCH_ON: u64 = 1;
/// Selector mengizinkan syscall langsung dari kode guest sementara waktu.
pub const SYSCALL_DISPATCH_FILTER_ALLOW: u8 = 0;
/// Selector mencegat syscall di luar rentang pengecualian ke `SIGSYS`.
pub const SYSCALL_DISPATCH_FILTER_BLOCK: u8 = 1;

/// sys_prctl_syscall_user_dispatch - Memasang filter `PR_SET_SYSCALL_USER_DISPATCH` pada thread aktif.
///
/// # Parameters
/// - `mode`: `PR_SYS_DISPATCH_ON` atau `PR_SYS_DISPATCH_OFF`.
/// - `off`: Awal rentang alamat virtual yang dikecualikan (kode host).
/// - `len`: Panjang rentang pengecualian dalam byte.
/// - `selector`: Pointer byte selector per-thread (`0 = ALLOW`, `1 = BLOCK`).
///
/// # Errors
/// Mengembalikan `Errno` jika kernel tidak mendukung SUD (`EINVAL`/`ENOSYS`).
///
/// # Safety
/// Jika `mode == PR_SYS_DISPATCH_ON`, `selector` wajib valid selama filter aktif.
pub unsafe fn sys_prctl_syscall_user_dispatch(
    mode: u64,
    off: u64,
    len: u64,
    selector: *mut u8,
) -> Result<(), Errno> {
    let prctl_arg = usize::try_from(PR_SET_SYSCALL_USER_DISPATCH).unwrap_or(59);
    let mode_arg = usize::try_from(mode).unwrap_or(0);
    let off_arg = usize::try_from(off).unwrap_or(0);
    let len_arg = usize::try_from(len).unwrap_or(0);
    // SAFETY: ABI `prctl(PR_SET_SYSCALL_USER_DISPATCH, mode, off, len, selector)`.
    let ret = unsafe {
        syscall5(
            SYS_PRCTL,
            prctl_arg,
            mode_arg,
            off_arg,
            len_arg,
            selector.addr(),
        )
    };
    decode_result(ret).map(|_| ())
}

/// sys_seccomp_set_filter - Memasang filter BPF `SECCOMP_SET_MODE_FILTER` sebagai fallback kernel lama.
///
/// # Safety
/// `prog_ptr` wajib menunjuk `sock_fprog` valid dengan `filter` sepanjang `len`.
pub unsafe fn sys_seccomp_set_filter(prog_ptr: *const u8) -> Result<(), Errno> {
    const SECCOMP_SET_MODE_FILTER: usize = 1;
    const PR_SET_NO_NEW_PRIVS: usize = 38;
    // SAFETY: `PR_SET_NO_NEW_PRIVS` wajib diaktifkan sebelum `seccomp` tanpa CAP_SYS_ADMIN.
    let _ = unsafe { syscall5(SYS_PRCTL, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    // SAFETY: Pemanggil menjamin `prog_ptr` menunjuk `sock_fprog` valid.
    let ret = unsafe { syscall3(SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, 0, prog_ptr.addr()) };
    decode_result(ret).map(|_| ())
}

/// SysinfoLayout - Layout ABI `struct sysinfo` Linux x86-64 (112 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SysinfoLayout {
    /// Detik sejak boot sistem.
    pub uptime: i64,
    /// Beban rata-rata 1, 5, dan 15 menit.
    pub loads: [u64; 3],
    /// Total RAM fisik dalam satuan `mem_unit`.
    pub totalram: u64,
    /// RAM bebas (belum termasuk page cache) dalam satuan `mem_unit`.
    pub freeram: u64,
    /// RAM berbagi dalam satuan `mem_unit`.
    pub sharedram: u64,
    /// RAM buffer dalam satuan `mem_unit`.
    pub bufferram: u64,
    /// Total swap dalam satuan `mem_unit`.
    pub totalswap: u64,
    /// Swap bebas dalam satuan `mem_unit`.
    pub freeswap: u64,
    /// Jumlah proses aktif.
    pub procs: u16,
    /// Padding 16-bit.
    pub pad: u16,
    /// Padding penyelarasan 64-bit.
    pub pad2: u32,
    /// Total high memory.
    pub totalhigh: u64,
    /// High memory bebas.
    pub freehigh: u64,
    /// Pengali satuan byte untuk seluruh field memori (`>= 1`).
    pub mem_unit: u32,
    /// Padding ekor ABI x86-64 Linux.
    pub pad_tail: u32,
}

const _: () = assert!(core::mem::size_of::<SysinfoLayout>() == 112);
const _: () = assert!(core::mem::offset_of!(SysinfoLayout, totalram) == 32);
const _: () = assert!(core::mem::offset_of!(SysinfoLayout, freeram) == 40);
const _: () = assert!(core::mem::offset_of!(SysinfoLayout, totalswap) == 64);
const _: () = assert!(core::mem::offset_of!(SysinfoLayout, freeswap) == 72);
const _: () = assert!(core::mem::offset_of!(SysinfoLayout, mem_unit) == 104);

/// sys_sysinfo - Membaca statistik memori dan uptime global host via syscall `sysinfo(99)`.
///
/// # Returns
/// `SysinfoLayout` berisi nilai mentah kernel (`mem_unit >= 1`).
///
/// # Errors
/// Mengembalikan `Errno` jika syscall gagal.
///
/// # Context
/// Syscall Linux x86-64 `SYS_SYSINFO` (`99`).
pub fn sys_sysinfo() -> Result<SysinfoLayout, Errno> {
    let mut info = SysinfoLayout::default();
    // SAFETY: `info` dialokasikan di stack dan writable sepanjang 112 byte.
    let ret = unsafe { syscall1(SYS_SYSINFO, core::ptr::from_mut(&mut info).addr()) };
    decode_result(ret)?;
    Ok(info)
}

/// sys_sched_getaffinity_count - Menghitung jumlah CPU logis yang dapat dijadwalkan untuk proses aktif.
///
/// # Returns
/// Jumlah bit aktif (`count_ones`) dari CPU affinity mask proses saat ini (maks 1.024 bit).
///
/// # Errors
/// Mengembalikan `Errno` jika syscall gagal.
///
/// # Context
/// Syscall Linux x86-64 `SYS_SCHED_GETAFFINITY` (`204`) dengan `pid = 0` (thread/proses aktif).
pub fn sys_sched_getaffinity_count() -> Result<u32, Errno> {
    let mut mask = [0u64; 16];
    let byte_len = core::mem::size_of_val(&mask);
    // SAFETY: `mask` adalah buffer stack 128 byte yang writable oleh kernel.
    let ret = unsafe {
        syscall3(
            SYS_SCHED_GETAFFINITY,
            0,
            byte_len,
            mask.as_mut_ptr().addr(),
        )
    };
    let written = decode_result(ret)?;
    let words = (written / 8).min(mask.len());
    let mut count = 0u32;
    for word in &mask[..words] {
        count = count.saturating_add(word.count_ones());
    }
    Ok(count)
}

