// Copyright (c) budicuy by dolphin developer 2026
//! Ring buffer 32-entri panggilan API Win32 per-thread yang 100% async-signal-safe untuk diagnostik crash.

use core::sync::atomic::{AtomicUsize, Ordering};

/// Kapasitas slot ring buffer panggilan API Win32 per-thread.
pub const CALL_RING_CAPACITY: usize = 32;
const CALL_RING_LIB_MAX: usize = 24;
const CALL_RING_NAME_MAX: usize = 40;

#[derive(Clone, Copy)]
struct ApiCallRecord {
    lib: [u8; CALL_RING_LIB_MAX],
    lib_len: u8,
    name: [u8; CALL_RING_NAME_MAX],
    name_len: u8,
    result: u64,
}

impl ApiCallRecord {
    const fn empty() -> Self {
        Self {
            lib: [0; CALL_RING_LIB_MAX],
            lib_len: 0,
            name: [0; CALL_RING_NAME_MAX],
            name_len: 0,
            result: 0,
        }
    }
}

/// CallRing - Riwayat melingkar 32 panggilan API Win32 terakhir pada satu thread.
///
/// # Context
/// Bebas alokasi heap dan bebas lock; aman dibaca dari signal handler `[CRASH]` pada thread yang sama.
pub struct CallRing {
    slots: [ApiCallRecord; CALL_RING_CAPACITY],
    seq: AtomicUsize,
}

impl CallRing {
    /// new - Membuat ring buffer panggilan kosong tanpa entri.
    ///
    /// # Returns
    /// Instance `CallRing` baru dengan `seq = 0`.
    pub const fn new() -> Self {
        Self {
            slots: [ApiCallRecord::empty(); CALL_RING_CAPACITY],
            seq: AtomicUsize::new(0),
        }
    }

    /// record - Mencatat satu panggilan API Win32 non-panas ke ring buffer.
    ///
    /// # Parameters
    /// - `library`: Nama DLL (dipotong maks 24 byte).
    /// - `name`: Nama simbol (dipotong maks 40 byte).
    /// - `result`: Nilai kembalian mentah 64-bit.
    ///
    /// # Context
    /// Pembaruan `seq` memakai `Ordering::Release` setelah slot terisi penuh agar pembacaan
    /// dari signal handler pada thread yang sama selalu konsisten.
    pub fn record(&mut self, library: &str, name: &str, result: u64) {
        if matches!(
            name,
            "HeapAlloc"
                | "HeapFree"
                | "HeapReAlloc"
                | "HeapSize"
                | "RtlAllocateHeap"
                | "RtlFreeHeap"
                | "FlsGetValue"
                | "FlsSetValue"
                | "TlsGetValue"
                | "TlsSetValue"
                | "GetLastError"
                | "SetLastError"
                | "EnterCriticalSection"
                | "LeaveCriticalSection"
                | "AcquireSRWLockExclusive"
                | "ReleaseSRWLockExclusive"
                | "AcquireSRWLockShared"
                | "ReleaseSRWLockShared"
        ) {
            return;
        }
        let seq = self.seq.load(Ordering::Relaxed);
        let slot_idx = seq % CALL_RING_CAPACITY;
        let lib_bytes = library.as_bytes();
        let lib_len = lib_bytes.len().min(CALL_RING_LIB_MAX);
        let name_bytes = name.as_bytes();
        let name_len = name_bytes.len().min(CALL_RING_NAME_MAX);
        let rec = &mut self.slots[slot_idx];
        rec.lib[..lib_len].copy_from_slice(&lib_bytes[..lib_len]);
        rec.lib_len = u8::try_from(lib_len).unwrap_or(0);
        rec.name[..name_len].copy_from_slice(&name_bytes[..name_len]);
        rec.name_len = u8::try_from(name_len).unwrap_or(0);
        rec.result = result;
        self.seq.store(seq.wrapping_add(1), Ordering::Release);
    }

    /// format_into - Memformat riwayat panggilan terakhir ke buffer stack tanpa alokasi.
    ///
    /// # Parameters
    /// - `out`: Buffer tujuan UTF-8/ASCII.
    ///
    /// # Returns
    /// Jumlah byte valid yang ditulis ke `out` (`0` bila ring masih kosong).
    ///
    /// # Context
    /// 100% async-signal-safe: melewati slot tertua ketika sudah wrap agar tidak bertabrakan
    /// dengan slot `total % 32` yang mungkin sedang ditimpa tepat saat sinyal crash datang.
    pub fn format_into(&self, out: &mut [u8]) -> usize {
        let total = self.seq.load(Ordering::Acquire);
        if total == 0 || out.is_empty() {
            return 0;
        }
        let count = total.min(CALL_RING_CAPACITY - 1);
        let start = total.wrapping_sub(count);
        let mut pos = 0usize;
        ring_push_bytes(out, &mut pos, b"[RING] recent Win32 calls:\n");
        for offset in 0..count {
            let idx = start.wrapping_add(offset) % CALL_RING_CAPACITY;
            let rec = &self.slots[idx];
            let lib_len = usize::from(rec.lib_len).min(CALL_RING_LIB_MAX);
            let name_len = usize::from(rec.name_len).min(CALL_RING_NAME_MAX);
            ring_push_bytes(out, &mut pos, b"  ");
            ring_push_bytes(out, &mut pos, &rec.lib[..lib_len]);
            ring_push_bytes(out, &mut pos, b"!");
            ring_push_bytes(out, &mut pos, &rec.name[..name_len]);
            ring_push_bytes(out, &mut pos, b" -> 0x");
            ring_push_hex_u64(out, &mut pos, rec.result);
            ring_push_bytes(out, &mut pos, b"\n");
        }
        pos
    }

    /// dump_to_stderr - Mencetak ring buffer 32 panggilan terakhir ke `stderr` secara async-signal-safe.
    ///
    /// # Context
    /// Hanya memakai buffer stack 2048 byte dan `emit_fatal_bytes`; aman dipanggil dari signal handler `[CRASH]`
    /// dan menghasilkan 0 byte apabila ring kosong.
    pub fn dump_to_stderr(&self) {
        let mut buf = [0u8; 2048];
        let written = self.format_into(&mut buf);
        if written > 0 {
            crate::debug::emit_fatal_bytes(&buf[..written]);
        }
    }
}

impl Default for CallRing {
    fn default() -> Self {
        Self::new()
    }
}

fn ring_push_bytes(out: &mut [u8], pos: &mut usize, src: &[u8]) {
    let avail = out.len().saturating_sub(*pos);
    let count = avail.min(src.len());
    if count > 0 {
        out[*pos..*pos + count].copy_from_slice(&src[..count]);
        *pos += count;
    }
}

fn ring_push_hex_u64(out: &mut [u8], pos: &mut usize, mut value: u64) {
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
        ring_push_bytes(out, pos, &digits[len..len + 1]);
    }
}
