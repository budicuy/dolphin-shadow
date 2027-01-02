// Copyright (c) budicuy by dolphin developer 2026
//! Formatter async-signal-safe untuk laporan crash, `/proc/self/maps`, dan diagnostik `ExitProcess`.

use core::fmt::Write as _;
use smallvec::SmallVec;

use crate::platform::syscall::{
    FileDescriptor, O_CLOEXEC, O_RDONLY, sys_close, sys_getpid, sys_gettid, sys_openat, sys_read,
};
use super::crash::{
    MAX_MOD_NAME_LEN, REG_R8, REG_R9, REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15,
    REG_RAX, REG_RBP, REG_RBX, REG_RCX, REG_RDI, REG_RDX, REG_RSI, REG_RSP, SIGBUS, SIGFPE,
    SIGILL, SIGSEGV, SIGTRAP, find_module_for_rip, read_greg,
};

pub(super) fn push_bytes(out: &mut [u8], pos: &mut usize, src: &[u8]) {
    let avail = out.len().saturating_sub(*pos);
    let count = avail.min(src.len());
    if count > 0 {
        out[*pos..*pos + count].copy_from_slice(&src[..count]);
        *pos += count;
    }
}

pub(super) fn push_hex_u64(out: &mut [u8], pos: &mut usize, mut value: u64) {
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

pub(super) fn push_dec_u32(out: &mut [u8], pos: &mut usize, mut value: u32) {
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
    if let Some((local_name, name_len, rva)) = find_module_for_rip(rip) {
        let clamped = name_len.min(MAX_MOD_NAME_LEN);
        push_bytes(out, &mut pos, &local_name[..clamped]);
        push_bytes(out, &mut pos, b"+0x");
        push_hex_u64(out, &mut pos, rva);
        return pos;
    }
    push_bytes(out, &mut pos, b"unknown+0x");
    push_hex_u64(out, &mut pos, rip);
    pos
}

pub(super) fn format_crash_header(
    pid: u32,
    sig_name: &[u8],
    rip: u64,
    si_addr: u64,
    out: &mut [u8],
) -> usize {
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

pub(super) fn parse_maps_line_file_offset(line: &[u8], rip: u64) -> Option<u64> {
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

pub(super) fn dump_host_map_for_rip(rip: u64, si_addr: u64) {
    let Ok(fd) = sys_openat(
        FileDescriptor::AT_FDCWD,
        b"/proc/self/maps\0",
        O_RDONLY | O_CLOEXEC,
        0,
    ) else {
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
                // Hitung offset file eksak dari kolom offset baris pemetaan itu sendiri.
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
                crate::debug::emit_fatal_bytes(&out[..opos]);
            }
            start = chunk_end + 1;
        }
    }
    let _ = sys_close(fd);
}

pub(super) fn dump_drv_fault_if_debug(sig: i32, rip: u64, si_addr: u64) {
    if !crate::debug::is_enabled() {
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
    crate::debug::emit_bytes(&fb[..flen]);
}

pub(super) fn dump_gp_fault_if_debug(
    rip: u64,
    x64_ctx: &windows_runtime::core::unwind::X64Context,
) {
    if !crate::debug::is_enabled() {
        return;
    }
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
            // SAFETY: `rip` berada pada kode guest executable yang baru dieksekusi.
            let b = unsafe { p.add(i).read() };
            push_hex_u64(&mut gb, &mut glen, u64::from(b));
            push_bytes(&mut gb, &mut glen, b" ");
        }
    }
    push_bytes(&mut gb, &mut glen, b"\n[GP-STK]");
    if let Ok(saddr) = usize::try_from(x64_ctx.rsp) {
        let sp = core::ptr::with_exposed_provenance::<u64>(saddr);
        for i in 0..16usize {
            // SAFETY: `saddr` adalah `rsp` aktif guest pada saat `#GP` terjadi.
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
    crate::debug::emit_bytes(&gb[..glen]);
}

pub(super) fn dump_fatal_crash_report(
    sig: i32,
    si_code: i32,
    rip: u64,
    si_addr: u64,
    ucontext: *const u8,
) {
    let mut buf = [0u8; 512];
    let sig_name: &[u8] = match sig {
        SIGILL => b"SIGILL",
        SIGTRAP => b"SIGTRAP",
        SIGBUS => b"SIGBUS",
        SIGFPE => b"SIGFPE",
        SIGSEGV => b"SIGSEGV",
        _ => b"SIGNAL",
    };
    let pid = sys_getpid();
    let tid = sys_gettid();
    let mut pos = format_crash_header(pid, sig_name, rip, si_addr, &mut buf);
    if si_code != 0 {
        let (fs_base, gs_base) = crate::runtime::thread::read_fs_gs_bases_cached();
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

    crate::debug::emit_fatal_bytes(&buf[..pos]);
    dump_host_map_for_rip(rip, si_addr);
    // SAFETY: `current_thread_context` dan `dump_call_ring_to_stderr` 100% async-signal-safe (tanpa lock/heap).
    if let Some(ctx_ptr) = unsafe { crate::runtime::thread::ThreadContext::current_thread_context() }
    {
        // SAFETY: `ctx_ptr` menunjuk `ThreadContext` milik thread yang sedang mengalami crash.
        let (stack_limit, stack_base) = unsafe { (*ctx_ptr).stack_bounds() };
        let sp = read_greg(ucontext, REG_RSP);
        let near_guard = si_addr != 0 && sp.abs_diff(si_addr) <= 4096;
        if near_guard {
            crate::debug::emit_fatal_bytes(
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
                        push_bytes(
                            &mut bt_buf,
                            &mut bt_pos,
                            if frames == 0 { b" " } else { b" <- " },
                        );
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
                crate::debug::emit_fatal_bytes(&bt_buf[..bt_pos]);
            }
        }
        // SAFETY: `ctx_ptr` menunjuk `ThreadContext` milik thread yang sedang mengalami crash.
        unsafe { (*ctx_ptr).dump_call_ring_to_stderr() };
    }
}

/// exit_stack_slot_in_bounds - Memeriksa apakah alamat 8-byte `addr` berada di dalam rentang stack `[stack_limit, stack_base]`.
#[inline]
pub(crate) fn exit_stack_slot_in_bounds(addr: u64, stack_limit: u64, stack_base: u64) -> bool {
    stack_base > stack_limit
        && addr >= stack_limit
        && addr.checked_add(8).is_some_and(|end| end <= stack_base)
}

struct ExitBuf<'a>(&'a mut SmallVec<[u8; 96]>);

impl core::fmt::Write for ExitBuf<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

/// dump_exit_process_diagnostics - Mencetak ringkasan caller stack `ExitProcess` dan `CallRing` bila `DEBUG_INFO=1` aktif.
///
/// # Parameters
/// - `exit_code`: Kode keluar 32-bit yang diteruskan ke `ExitProcess`.
/// - `sp`: Nilai register `rsp` pada saat `ExitProcess` dipanggil.
/// - `stack_limit`: Batas bawah stack thread dari `TEB.StackLimit`.
/// - `stack_base`: Batas atas stack thread dari `TEB.StackBase`.
///
/// # Context
/// Jalur dingin; langsung kembali tanpa menyentuh stack apabila `DEBUG_INFO=1` tidak aktif.
#[cold]
#[inline(never)]
pub fn dump_exit_process_diagnostics(
    exit_code: u32,
    sp: u64,
    stack_limit: u64,
    stack_base: u64,
) {
    if !crate::debug::is_enabled() {
        return;
    }
    let mut msg = SmallVec::<[u8; 96]>::new();
    let pid = sys_getpid();
    let _ = write!(
        ExitBuf(&mut msg),
        "[EXIT pid={pid}] ExitProcess(0x{exit_code:x})"
    );
    let mut loc_buf = [0u8; 96];
    let mut found = 0usize;
    for slot in 0..64usize {
        let Some(addr) = sp.checked_add(u64::try_from(slot * 8).unwrap_or(0)) else {
            break;
        };
        if !exit_stack_slot_in_bounds(addr, stack_limit, stack_base) {
            break;
        }
        let Ok(ptr_usize) = usize::try_from(addr) else {
            break;
        };
        let ptr = core::ptr::with_exposed_provenance::<u64>(ptr_usize);
        // SAFETY: `addr..addr+8` terverifikasi berada dalam `[stack_limit, stack_base]` thread aktif.
        let candidate = unsafe { ptr.read_unaligned() };
        let n = format_fault_location(candidate, &mut loc_buf);
        if n > 0
            && !loc_buf[..n].starts_with(b"unknown")
            && let Ok(loc) = core::str::from_utf8(&loc_buf[..n])
        {
            let _ = write!(ExitBuf(&mut msg), " <- {loc}");
            found += 1;
            if found >= 4 {
                break;
            }
        } else if exit_code == 0xdead_c0de && slot < 24 && candidate > 0x10000 {
            let _ = write!(ExitBuf(&mut msg), " [{slot}]=0x{candidate:x}");
        }
    }
    msg.push(b'\n');
    crate::debug::emit_bytes(&msg);
    let _ = crate::runtime::state::with_current_thread(|ctx| ctx.dump_call_ring_to_stderr());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::debug::crash::{
        clear_module_snapshots, publish_module_snapshot, remove_module_snapshot,
    };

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
}
