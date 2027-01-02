// Copyright (c) budicuy by dolphin developer 2026
//! Parser `UNWIND_INFO` x64 dan evaluator stack unwind murni `no_std` (ramah Miri).

mod parser;
mod step;
#[cfg(test)]
mod tests;

pub use parser::{parse_unwind_handler, parse_unwind_header};
pub use step::{unwind_frame, unwind_frame_at_offset};

use portable_executable::RelativeVirtualAddress;

pub const UNW_FLAG_EHANDLER: u8 = 0x01;

/// Flag `UNWIND_INFO`: terdapat termination/unwind handler (`UNW_FLAG_UHANDLER`).
pub const UNW_FLAG_UHANDLER: u8 = 0x02;

/// Flag `UNWIND_INFO`: terdapat `RUNTIME_FUNCTION` berantai di akhir array `UNWIND_CODE`.
pub const UNW_FLAG_CHAININFO: u8 = 0x04;

/// UnwindHandlerKind - Jenis language handler yang tercatat di akhir `UNWIND_INFO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnwindHandlerKind {
    /// Hanya menangani dispatch exception (`UNW_FLAG_EHANDLER`).
    ExceptionOnly,
    /// Hanya menangani unwind/termination (`UNW_FLAG_UHANDLER`).
    UnwindOnly,
    /// Menangani keduanya (`UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER`).
    Both,
}

/// UnwindHandlerInfo - Metadata language handler yang diekstrak dari `UNWIND_INFO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnwindHandlerInfo {
    /// Jenis flag handler.
    pub kind: UnwindHandlerKind,
    /// RVA language handler relatif terhadap `image_base`.
    pub handler_rva: RelativeVirtualAddress,
    /// Offset byte dari awal `UNWIND_INFO` menuju `ExceptionData` / `HandlerData`.
    pub handler_data_offset: usize,
}

/// DispatcherContext - Layout ABI `DISPATCHER_CONTEXT` Windows x64 (`80` byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DispatcherContext {
    /// Alamat instruksi kontrol saat ini (`+0x00`).
    pub control_pc: u64,
    /// Alamat basis image modul (`+0x08`).
    pub image_base: u64,
    /// Pointer ke entri `RUNTIME_FUNCTION` (`+0x10`).
    pub function_entry: u64,
    /// Frame establisher fungsi pemilik handler (`+0x18`).
    pub establisher_frame: u64,
    /// IP target saat unwind (`+0x20`).
    pub target_ip: u64,
    /// Pointer ke `X64Context` (`+0x28`).
    pub context_record: u64,
    /// Pointer ke language handler (`+0x30`).
    pub language_handler: u64,
    /// Pointer ke data khusus bahasa (`+0x38`).
    pub handler_data: u64,
    /// Pointer ke `UNWIND_HISTORY_TABLE` opsional (`+0x40`).
    pub history_table: u64,
    /// Indeks scope saat ini (`+0x48`).
    pub scope_index: u32,
    /// Padding penyelarasan 4-byte (`+0x4C`).
    pub fill0: u32,
}

const _: () = assert!(core::mem::size_of::<DispatcherContext>() == 80);
const _: () = assert!(core::mem::offset_of!(DispatcherContext, control_pc) == 0x00);
const _: () = assert!(core::mem::offset_of!(DispatcherContext, image_base) == 0x08);
const _: () = assert!(core::mem::offset_of!(DispatcherContext, function_entry) == 0x10);
const _: () = assert!(core::mem::offset_of!(DispatcherContext, establisher_frame) == 0x18);
const _: () = assert!(core::mem::offset_of!(DispatcherContext, target_ip) == 0x20);
const _: () = assert!(core::mem::offset_of!(DispatcherContext, context_record) == 0x28);
const _: () = assert!(core::mem::offset_of!(DispatcherContext, language_handler) == 0x30);
const _: () = assert!(core::mem::offset_of!(DispatcherContext, handler_data) == 0x38);
const _: () = assert!(core::mem::offset_of!(DispatcherContext, history_table) == 0x40);
const _: () = assert!(core::mem::offset_of!(DispatcherContext, scope_index) == 0x48);

pub const MAX_UNWIND_CHAIN_DEPTH: usize = 16;

/// UnwindInfoHeader - Header tetap `UNWIND_INFO` PE32+ x64 (4 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnwindInfoHeader {
    /// Bit 0..=2 versi (1 atau 2); bit 3..=7 flag (`UNW_FLAG_*`).
    pub version_and_flags: u8,
    /// Ukuran prolog dalam byte.
    pub size_of_prolog: u8,
    /// Jumlah entri 16-bit `UNWIND_CODE` yang mengikuti header.
    pub count_of_codes: u8,
    /// Bit 0..=3 register frame (`0` bila tidak ada); bit 4..=7 offset dikali 16.
    pub frame_register_and_offset: u8,
}

const _: () = assert!(core::mem::size_of::<UnwindInfoHeader>() == 4);

impl UnwindInfoHeader {
    /// version - Mengembalikan versi struktur `UNWIND_INFO` (bit 0..=2).
    ///
    /// # Returns
    /// Nomor versi 3-bit (`0..=7`).
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn version(self) -> u8 {
        self.version_and_flags & 0x07
    }

    /// flags - Mengembalikan flag `UNWIND_INFO` (bit 3..=7).
    ///
    /// # Returns
    /// Bitmask flag 5-bit (mis. `UNW_FLAG_CHAININFO`).
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn flags(self) -> u8 {
        self.version_and_flags >> 3
    }

    /// frame_register - Mengembalikan indeks register frame (`0` bila tidak digunakan).
    ///
    /// # Returns
    /// Indeks register x64 4-bit (`0..=15`).
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn frame_register(self) -> u8 {
        self.frame_register_and_offset & 0x0F
    }

    /// frame_offset - Mengembalikan offset register frame dalam byte (nilai 4-bit × 16).
    ///
    /// # Returns
    /// Offset byte (`0..=240`, kelipatan 16).
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn frame_offset(self) -> u64 {
        ((self.frame_register_and_offset >> 4) as u64) * 16
    }
}

/// UnwindCode - Satu slot 2-byte `UNWIND_CODE` pada PE32+ x64.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnwindCode {
    /// Offset byte dari awal prolog saat operasi ini selesai.
    pub code_offset: u8,
    /// Bit 0..=3 kode operasi (`UWOP_*`); bit 4..=7 info tambahan opcode.
    pub unwind_op_and_info: u8,
}

const _: () = assert!(core::mem::size_of::<UnwindCode>() == 2);

impl UnwindCode {
    /// op - Mengembalikan enum `UnwindOp` dari nibble bawah.
    ///
    /// # Returns
    /// Varian `UnwindOp` hasil dekode bit 0..=3.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn op(self) -> UnwindOp {
        match self.unwind_op_and_info & 0x0F {
            0 => UnwindOp::PushNonVol,
            1 => UnwindOp::AllocLarge,
            2 => UnwindOp::AllocSmall,
            3 => UnwindOp::SetFrameReg,
            4 => UnwindOp::SaveNonVol,
            5 => UnwindOp::SaveNonVolFar,
            6 => UnwindOp::Epilog,
            8 => UnwindOp::SaveXmm128,
            9 => UnwindOp::SaveXmm128Far,
            10 => UnwindOp::PushMachFrame,
            other => UnwindOp::Unknown(other),
        }
    }

    /// op_info - Mengembalikan nibble atas `op_info` (`0..=15`).
    ///
    /// # Returns
    /// Nilai info 4-bit.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn op_info(self) -> u8 {
        self.unwind_op_and_info >> 4
    }
}

/// UnwindOp - Kode operasi prolog x64 (`UWOP_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnwindOp {
    /// `UWOP_PUSH_NONVOL` (0): push register non-volatil ke stack.
    PushNonVol,
    /// `UWOP_ALLOC_LARGE` (1): alokasi ruang stack besar.
    AllocLarge,
    /// `UWOP_ALLOC_SMALL` (2): alokasi ruang stack kecil (`op_info * 8 + 8`).
    AllocSmall,
    /// `UWOP_SET_FPREG` (3): set register frame (`rbp` dsb.).
    SetFrameReg,
    /// `UWOP_SAVE_NONVOL` (4): simpan register non-volatil ke offset ter-skala.
    SaveNonVol,
    /// `UWOP_SAVE_NONVOL_FAR` (5): simpan register non-volatil ke offset 32-bit.
    SaveNonVolFar,
    /// `UWOP_EPILOG` (6): deskriptor epilog `UNWIND_INFO` versi 2 (diabaikan saat unwind prolog).
    Epilog,
    /// `UWOP_SAVE_XMM128` (8): simpan register XMM128 (dilewati oleh subset GPR).
    SaveXmm128,
    /// `UWOP_SAVE_XMM128_FAR` (9): simpan register XMM128 offset jauh (dilewati).
    SaveXmm128Far,
    /// `UWOP_PUSH_MACHFRAME` (10): frame interrupt/exception mesin x64.
    PushMachFrame,
    /// Opcode yang tidak dikenali pada subset unwind x64.
    Unknown(u8),
}

/// Flag `ContextFlags`: seluruh register integer, kontrol, dan floating-point XMM (`CONTEXT_FULL`).
pub const CONTEXT_FULL: u32 = 0x0010_000B;

/// X64Context - Layout penuh Windows x64 `CONTEXT` (1232 byte, alignment 16 byte).
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct X64Context {
    /// Home parameter `P1Home..P6Home` (`0x000..0x030`).
    pub p_home: [u64; 6],
    /// Bitmask validitas register (`0x030`).
    pub context_flags: u32,
    /// Register kontrol SSE `MxCsr` (`0x034`).
    pub mx_csr: u32,
    /// Segmen `CS` (`0x038`).
    pub seg_cs: u16,
    /// Segmen `DS` (`0x03A`).
    pub seg_ds: u16,
    /// Segmen `ES` (`0x03C`).
    pub seg_es: u16,
    /// Segmen `FS` (`0x03E`).
    pub seg_fs: u16,
    /// Segmen `GS` (`0x040`).
    pub seg_gs: u16,
    /// Segmen `SS` (`0x042`).
    pub seg_ss: u16,
    /// Register flag `EFlags` (`0x044`).
    pub eflags: u32,
    /// Register debug `Dr0..Dr3`, `Dr6`, `Dr7` (`0x048..0x078`).
    pub dr: [u64; 6],
    /// Register `rax` (`0x078`, indeks 0).
    pub rax: u64,
    /// Register `rcx` (`0x080`, indeks 1).
    pub rcx: u64,
    /// Register `rdx` (`0x088`, indeks 2).
    pub rdx: u64,
    /// Register `rbx` (`0x090`, indeks 3).
    pub rbx: u64,
    /// Register `rsp` (`0x098`, indeks 4).
    pub rsp: u64,
    /// Register `rbp` (`0x0A0`, indeks 5).
    pub rbp: u64,
    /// Register `rsi` (`0x0A8`, indeks 6).
    pub rsi: u64,
    /// Register `rdi` (`0x0B0`, indeks 7).
    pub rdi: u64,
    /// Register `r8` (`0x0B8`, indeks 8).
    pub r8: u64,
    /// Register `r9` (`0x0C0`, indeks 9).
    pub r9: u64,
    /// Register `r10` (`0x0C8`, indeks 10).
    pub r10: u64,
    /// Register `r11` (`0x0D0`, indeks 11).
    pub r11: u64,
    /// Register `r12` (`0x0D8`, indeks 12).
    pub r12: u64,
    /// Register `r13` (`0x0E0`, indeks 13).
    pub r13: u64,
    /// Register `r14` (`0x0E8`, indeks 14).
    pub r14: u64,
    /// Register `r15` (`0x0F0`, indeks 15).
    pub r15: u64,
    /// Instruction pointer `rip` (`0x0F8`).
    pub rip: u64,
    /// Header area FXSAVE sebelum XMM (`0x100..0x1A0`).
    pub flt_save_header: [u8; 160],
    /// Register `xmm0` (`0x1A0`).
    pub xmm0: [u8; 16],
    /// Register `xmm1` (`0x1B0`).
    pub xmm1: [u8; 16],
    /// Register `xmm2` (`0x1C0`).
    pub xmm2: [u8; 16],
    /// Register `xmm3` (`0x1D0`).
    pub xmm3: [u8; 16],
    /// Register `xmm4` (`0x1E0`).
    pub xmm4: [u8; 16],
    /// Register `xmm5` (`0x1F0`).
    pub xmm5: [u8; 16],
    /// Register `xmm6` (`0x200`).
    pub xmm6: [u8; 16],
    /// Register `xmm7` (`0x210`).
    pub xmm7: [u8; 16],
    /// Register `xmm8` (`0x220`).
    pub xmm8: [u8; 16],
    /// Register `xmm9` (`0x230`).
    pub xmm9: [u8; 16],
    /// Register `xmm10` (`0x240`).
    pub xmm10: [u8; 16],
    /// Register `xmm11` (`0x250`).
    pub xmm11: [u8; 16],
    /// Register `xmm12` (`0x260`).
    pub xmm12: [u8; 16],
    /// Register `xmm13` (`0x270`).
    pub xmm13: [u8; 16],
    /// Register `xmm14` (`0x280`).
    pub xmm14: [u8; 16],
    /// Register `xmm15` (`0x290`).
    pub xmm15: [u8; 16],
    /// Sisa area FXSAVE (`0x2A0..0x300`).
    pub flt_save_tail: [u8; 96],
    /// Register vektor tambahan (`0x300..0x4A0`).
    pub vector_register: [[u8; 16]; 26],
    /// Kontrol vektor (`0x4A0`).
    pub vector_control: u64,
    /// Kontrol debug (`0x4A8`).
    pub debug_control: u64,
    /// Last branch to RIP (`0x4B0`).
    pub last_branch_to_rip: u64,
    /// Last branch from RIP (`0x4B8`).
    pub last_branch_from_rip: u64,
    /// Last exception to RIP (`0x4C0`).
    pub last_exception_to_rip: u64,
    /// Last exception from RIP (`0x4C8`).
    pub last_exception_from_rip: u64,
}

impl Default for X64Context {
    fn default() -> Self {
        Self {
            p_home: [0; 6],
            context_flags: 0,
            mx_csr: 0,
            seg_cs: 0,
            seg_ds: 0,
            seg_es: 0,
            seg_fs: 0,
            seg_gs: 0,
            seg_ss: 0,
            eflags: 0,
            dr: [0; 6],
            rax: 0,
            rcx: 0,
            rdx: 0,
            rbx: 0,
            rsp: 0,
            rbp: 0,
            rsi: 0,
            rdi: 0,
            r8: 0,
            r9: 0,
            r10: 0,
            r11: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rip: 0,
            flt_save_header: [0; 160],
            xmm0: [0; 16],
            xmm1: [0; 16],
            xmm2: [0; 16],
            xmm3: [0; 16],
            xmm4: [0; 16],
            xmm5: [0; 16],
            xmm6: [0; 16],
            xmm7: [0; 16],
            xmm8: [0; 16],
            xmm9: [0; 16],
            xmm10: [0; 16],
            xmm11: [0; 16],
            xmm12: [0; 16],
            xmm13: [0; 16],
            xmm14: [0; 16],
            xmm15: [0; 16],
            flt_save_tail: [0; 96],
            vector_register: [[0; 16]; 26],
            vector_control: 0,
            debug_control: 0,
            last_branch_to_rip: 0,
            last_branch_from_rip: 0,
            last_exception_to_rip: 0,
            last_exception_from_rip: 0,
        }
    }
}

const _: () = assert!(core::mem::size_of::<X64Context>() == 1232);
const _: () = assert!(core::mem::align_of::<X64Context>() == 16);
const _: () = assert!(core::mem::offset_of!(X64Context, context_flags) == 0x30);
const _: () = assert!(core::mem::offset_of!(X64Context, eflags) == 0x44);
const _: () = assert!(core::mem::offset_of!(X64Context, rax) == 0x78);
const _: () = assert!(core::mem::offset_of!(X64Context, rcx) == 0x80);
const _: () = assert!(core::mem::offset_of!(X64Context, rdx) == 0x88);
const _: () = assert!(core::mem::offset_of!(X64Context, rbx) == 0x90);
const _: () = assert!(core::mem::offset_of!(X64Context, rsp) == 0x98);
const _: () = assert!(core::mem::offset_of!(X64Context, rbp) == 0xA0);
const _: () = assert!(core::mem::offset_of!(X64Context, rsi) == 0xA8);
const _: () = assert!(core::mem::offset_of!(X64Context, rdi) == 0xB0);
const _: () = assert!(core::mem::offset_of!(X64Context, r8) == 0xB8);
const _: () = assert!(core::mem::offset_of!(X64Context, r15) == 0xF0);
const _: () = assert!(core::mem::offset_of!(X64Context, rip) == 0xF8);
const _: () = assert!(core::mem::offset_of!(X64Context, xmm0) == 0x1A0);
const _: () = assert!(core::mem::offset_of!(X64Context, xmm15) == 0x290);

/// UnwindError - Kesalahan saat mem-parse atau mengeksekusi `UNWIND_INFO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnwindError {
    /// Buffer `UNWIND_INFO`, array `UNWIND_CODE`, atau blok chaininfo terpotong.
    TruncatedInfo,
    /// Nomor versi `UNWIND_INFO` bukan `1` atau `2`.
    UnsupportedVersion(u8),
    /// Opcode `UNWIND_CODE` tidak didukung atau info tidak valid.
    UnsupportedOpcode(u8),
    /// Pembacaan memori stack lewat `stack_reader` gagal.
    StackReadFailed,
    /// Kedalaman rantai `UNW_FLAG_CHAININFO` melampaui `MAX_UNWIND_CHAIN_DEPTH`.
    ChainLimitExceeded,
}

