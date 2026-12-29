// Copyright (c) budicuy by dolphin developer 2026
//! Parser `UNWIND_INFO` x64 dan evaluator stack unwind murni `no_std` (ramah Miri).

use portable_executable::{RelativeVirtualAddress, RuntimeFunction, VirtualAddress};

/// Flag `UNWIND_INFO`: terdapat exception handler untuk dispatch exception (`UNW_FLAG_EHANDLER`).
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

/// parse_unwind_handler - Mengekstrak RVA language handler dan offset data bahasa dari `UNWIND_INFO`.
///
/// Mengembalikan `Ok(None)` apabila `UNW_FLAG_CHAININFO` aktif atau tidak ada flag handler.
///
/// # Parameters
/// - `unwind_bytes`: Slice byte `UNWIND_INFO` dalam section readable modul.
///
/// # Returns
/// `Ok(Some(UnwindHandlerInfo))` jika handler valid ditemukan, atau `Ok(None)` jika tidak ada.
///
/// # Errors
/// Mengembalikan `UnwindError` jika header/versi tidak valid atau RVA handler terpotong.
pub fn parse_unwind_handler(
    unwind_bytes: &[u8],
) -> Result<Option<UnwindHandlerInfo>, UnwindError> {
    let header = parse_unwind_header(unwind_bytes)?;
    let flags = header.flags();
    if (flags & UNW_FLAG_CHAININFO) != 0 {
        return Ok(None);
    }
    let has_e = (flags & UNW_FLAG_EHANDLER) != 0;
    let has_u = (flags & UNW_FLAG_UHANDLER) != 0;
    let kind = match (has_e, has_u) {
        (true, true) => UnwindHandlerKind::Both,
        (true, false) => UnwindHandlerKind::ExceptionOnly,
        (false, true) => UnwindHandlerKind::UnwindOnly,
        (false, false) => return Ok(None),
    };
    let aligned_codes = usize::from(header.count_of_codes)
        .checked_add(1)
        .ok_or(UnwindError::TruncatedInfo)?
        & !1usize;
    let rva_offset = 4usize
        .checked_add(
            aligned_codes
                .checked_mul(2)
                .ok_or(UnwindError::TruncatedInfo)?,
        )
        .ok_or(UnwindError::TruncatedInfo)?;
    let rva = RelativeVirtualAddress::new(read_u32_le_at(unwind_bytes, rva_offset)?);
    let handler_data_offset = rva_offset
        .checked_add(4)
        .ok_or(UnwindError::TruncatedInfo)?;
    Ok(Some(UnwindHandlerInfo {
        kind,
        handler_rva: rva,
        handler_data_offset,
    }))
}

/// Batas maksimum kedalaman rantai `UNW_FLAG_CHAININFO` untuk mencegah siklus tak hingga.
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
    /// Opcode yang tidak dikenali pada subset Wave 1C.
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

fn read_u16_slot(codes_bytes: &[u8], slot_index: usize) -> Result<u16, UnwindError> {
    let offset = slot_index
        .checked_mul(2)
        .ok_or(UnwindError::TruncatedInfo)?;
    let end = offset.checked_add(2).ok_or(UnwindError::TruncatedInfo)?;
    let raw = codes_bytes
        .get(offset..end)
        .ok_or(UnwindError::TruncatedInfo)?;
    let arr: [u8; 2] = raw.try_into().map_err(|_| UnwindError::TruncatedInfo)?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le_at(bytes: &[u8], offset: usize) -> Result<u32, UnwindError> {
    let end = offset.checked_add(4).ok_or(UnwindError::TruncatedInfo)?;
    let raw = bytes.get(offset..end).ok_or(UnwindError::TruncatedInfo)?;
    let arr: [u8; 4] = raw.try_into().map_err(|_| UnwindError::TruncatedInfo)?;
    Ok(u32::from_le_bytes(arr))
}

fn read_register(context: &X64Context, reg_index: u8) -> Result<u64, UnwindError> {
    match reg_index {
        0 => Ok(context.rax),
        1 => Ok(context.rcx),
        2 => Ok(context.rdx),
        3 => Ok(context.rbx),
        4 => Ok(context.rsp),
        5 => Ok(context.rbp),
        6 => Ok(context.rsi),
        7 => Ok(context.rdi),
        8 => Ok(context.r8),
        9 => Ok(context.r9),
        10 => Ok(context.r10),
        11 => Ok(context.r11),
        12 => Ok(context.r12),
        13 => Ok(context.r13),
        14 => Ok(context.r14),
        15 => Ok(context.r15),
        other => Err(UnwindError::UnsupportedOpcode(other)),
    }
}

fn write_register(
    context: &mut X64Context,
    reg_index: u8,
    value: u64,
) -> Result<(), UnwindError> {
    match reg_index {
        0 => context.rax = value,
        1 => context.rcx = value,
        2 => context.rdx = value,
        3 => context.rbx = value,
        4 => context.rsp = value,
        5 => context.rbp = value,
        6 => context.rsi = value,
        7 => context.rdi = value,
        8 => context.r8 = value,
        9 => context.r9 = value,
        10 => context.r10 = value,
        11 => context.r11 = value,
        12 => context.r12 = value,
        13 => context.r13 = value,
        14 => context.r14 = value,
        15 => context.r15 = value,
        other => return Err(UnwindError::UnsupportedOpcode(other)),
    }
    Ok(())
}

/// parse_unwind_header - Membaca 4-byte header `UNWIND_INFO` dan memvalidasi versinya.
///
/// # Parameters
/// - `bytes`: Slice mulai dari awal struktur `UNWIND_INFO`.
///
/// # Returns
/// `UnwindInfoHeader` tervalidasi.
///
/// # Errors
/// Mengembalikan `TruncatedInfo` jika panjang < 4 byte, atau `UnsupportedVersion`
/// bila versi bukan `1` atau `2`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap.
pub fn parse_unwind_header(bytes: &[u8]) -> Result<UnwindInfoHeader, UnwindError> {
    if bytes.len() < 4 {
        return Err(UnwindError::TruncatedInfo);
    }
    let header = UnwindInfoHeader {
        version_and_flags: bytes[0],
        size_of_prolog: bytes[1],
        count_of_codes: bytes[2],
        frame_register_and_offset: bytes[3],
    };
    let version = header.version();
    if version != 1 && version != 2 {
        return Err(UnwindError::UnsupportedVersion(version));
    }
    Ok(header)
}

/// unwind_frame - Menerapkan satu blok `UNWIND_INFO` terhadap `X64ContextSubset`.
///
/// # Parameters
/// - `unwind_bytes`: Slice yang dimulai di awal `UNWIND_INFO` (minimal sampai akhir `chaininfo`).
/// - `stack_reader`: Closure pembaca `u64` dari alamat stack guest; `None` bila gagal.
/// - `context`: Snapshot register yang akan dimodifikasi mundur satu frame.
///
/// # Returns
/// Pasangan `(establisher_frame, chained_function)`. Jika `UNW_FLAG_CHAININFO` aktif,
/// return address **belum** di-pop dan `chained_function` berisi `Some(RuntimeFunction)`
/// agar pemanggil melanjutkan evaluasi pada rantai berikutnya (maksimal `MAX_UNWIND_CHAIN_DEPTH`).
///
/// # Errors
/// Mengembalikan `UnwindError` jika data terpotong, versi/opcode tidak didukung,
/// kalkulasi alamat overflow, atau `stack_reader` gagal.
///
/// # Context
/// Fungsi `no_std` murni dan aman dijalankan penuh di bawah Miri.
pub fn unwind_frame(
    unwind_bytes: &[u8],
    stack_reader: impl Fn(u64) -> Option<u64>,
    context: &mut X64Context,
) -> Result<(VirtualAddress, Option<RuntimeFunction>), UnwindError> {
    unwind_frame_at_offset(unwind_bytes, None, stack_reader, context)
}

fn find_set_fpreg_offset(codes_bytes: &[u8], code_count: usize) -> Result<Option<u8>, UnwindError> {
    let mut index = 0usize;
    while index < code_count {
        let slot_off = index.checked_mul(2).ok_or(UnwindError::TruncatedInfo)?;
        let raw_code = codes_bytes
            .get(slot_off..slot_off.checked_add(2).ok_or(UnwindError::TruncatedInfo)?)
            .ok_or(UnwindError::TruncatedInfo)?;
        let code = UnwindCode {
            code_offset: raw_code[0],
            unwind_op_and_info: raw_code[1],
        };
        let step = match code.op() {
            UnwindOp::SetFrameReg => return Ok(Some(code.code_offset)),
            UnwindOp::PushNonVol | UnwindOp::AllocSmall | UnwindOp::Epilog | UnwindOp::PushMachFrame => 1usize,
            UnwindOp::SaveNonVol | UnwindOp::SaveXmm128 => 2usize,
            UnwindOp::SaveNonVolFar | UnwindOp::SaveXmm128Far => 3usize,
            UnwindOp::AllocLarge => {
                if code.op_info() == 0 {
                    2usize
                } else if code.op_info() == 1 {
                    3usize
                } else {
                    return Err(UnwindError::UnsupportedOpcode(1));
                }
            }
            UnwindOp::Unknown(other) => return Err(UnwindError::UnsupportedOpcode(other)),
        };
        index = index.checked_add(step).ok_or(UnwindError::TruncatedInfo)?;
    }
    Ok(None)
}

/// unwind_frame_at_offset - Menerapkan `UNWIND_INFO` dengan penyaringan offset prolog opsional.
///
/// # Parameters
/// - `unwind_bytes`: Slice mulai dari awal `UNWIND_INFO`.
/// - `prolog_offset`: `Some(offset)` bila `control_pc` berada di dalam prolog (`< size_of_prolog`);
///   kode unwind dengan `code_offset > offset` dilewati. `None` menjalankan seluruh kode.
/// - `stack_reader`: Closure pembaca `u64` dari stack guest.
/// - `context`: Snapshot register yang dimodifikasi mundur satu frame.
///
/// # Returns
/// Pasangan `(establisher_frame, chained_function)`.
///
/// # Errors
/// Mengembalikan `UnwindError` jika data terpotong, versi/opcode tidak didukung, atau stack gagal dibaca.
///
/// # Context
/// Fungsi `no_std` murni dan aman dijalankan penuh di bawah Miri.
pub fn unwind_frame_at_offset(
    unwind_bytes: &[u8],
    prolog_offset: Option<u8>,
    stack_reader: impl Fn(u64) -> Option<u64>,
    context: &mut X64Context,
) -> Result<(VirtualAddress, Option<RuntimeFunction>), UnwindError> {
    let header = parse_unwind_header(unwind_bytes)?;
    let code_count = usize::from(header.count_of_codes);
    let codes_byte_len = code_count
        .checked_mul(2)
        .ok_or(UnwindError::TruncatedInfo)?;
    let codes_end = 4usize
        .checked_add(codes_byte_len)
        .ok_or(UnwindError::TruncatedInfo)?;
    let codes_bytes = unwind_bytes
        .get(4..codes_end)
        .ok_or(UnwindError::TruncatedInfo)?;

    let set_fpreg_off = find_set_fpreg_offset(codes_bytes, code_count)?;
    let frame_reg_active = header.frame_register() != 0
        && match prolog_offset {
            None => true,
            Some(pc_off) => set_fpreg_off.is_some_and(|fp_off| fp_off <= pc_off),
        };
    let frame_base = if frame_reg_active {
        let reg_val = read_register(context, header.frame_register())?;
        reg_val
            .checked_sub(header.frame_offset())
            .ok_or(UnwindError::StackReadFailed)?
    } else {
        context.rsp
    };

    let mut index = 0usize;
    let mut mach_frame_seen = false;
    while index < code_count {
        let slot_off = index.checked_mul(2).ok_or(UnwindError::TruncatedInfo)?;
        let raw_code = codes_bytes
            .get(slot_off..slot_off.checked_add(2).ok_or(UnwindError::TruncatedInfo)?)
            .ok_or(UnwindError::TruncatedInfo)?;
        let code = UnwindCode {
            code_offset: raw_code[0],
            unwind_op_and_info: raw_code[1],
        };
        let info = code.op_info();
        let should_apply = match prolog_offset {
            None => true,
            Some(pc_off) => code.code_offset <= pc_off,
        };
        match code.op() {
            UnwindOp::PushNonVol => {
                if should_apply {
                    let value = stack_reader(context.rsp).ok_or(UnwindError::StackReadFailed)?;
                    write_register(context, info, value)?;
                    context.rsp = context
                        .rsp
                        .checked_add(8)
                        .ok_or(UnwindError::StackReadFailed)?;
                }
                index = index.checked_add(1).ok_or(UnwindError::TruncatedInfo)?;
            }
            UnwindOp::AllocLarge => {
                if info == 0 {
                    let scaled = u64::from(read_u16_slot(
                        codes_bytes,
                        index.checked_add(1).ok_or(UnwindError::TruncatedInfo)?,
                    )?);
                    if should_apply {
                        let delta = scaled.checked_mul(8).ok_or(UnwindError::StackReadFailed)?;
                        context.rsp = context
                            .rsp
                            .checked_add(delta)
                            .ok_or(UnwindError::StackReadFailed)?;
                    }
                    index = index.checked_add(2).ok_or(UnwindError::TruncatedInfo)?;
                } else if info == 1 {
                    let low = u64::from(read_u16_slot(
                        codes_bytes,
                        index.checked_add(1).ok_or(UnwindError::TruncatedInfo)?,
                    )?);
                    let high = u64::from(read_u16_slot(
                        codes_bytes,
                        index.checked_add(2).ok_or(UnwindError::TruncatedInfo)?,
                    )?);
                    if should_apply {
                        let delta = low | (high << 16);
                        context.rsp = context
                            .rsp
                            .checked_add(delta)
                            .ok_or(UnwindError::StackReadFailed)?;
                    }
                    index = index.checked_add(3).ok_or(UnwindError::TruncatedInfo)?;
                } else {
                    return Err(UnwindError::UnsupportedOpcode(1));
                }
            }
            UnwindOp::AllocSmall => {
                if should_apply {
                    let delta = u64::from(info)
                        .checked_mul(8)
                        .and_then(|v| v.checked_add(8))
                        .ok_or(UnwindError::StackReadFailed)?;
                    context.rsp = context
                        .rsp
                        .checked_add(delta)
                        .ok_or(UnwindError::StackReadFailed)?;
                }
                index = index.checked_add(1).ok_or(UnwindError::TruncatedInfo)?;
            }
            UnwindOp::SetFrameReg => {
                if should_apply && header.frame_register() != 0 {
                    let reg_val = read_register(context, header.frame_register())?;
                    context.rsp = reg_val
                        .checked_sub(header.frame_offset())
                        .ok_or(UnwindError::StackReadFailed)?;
                }
                index = index.checked_add(1).ok_or(UnwindError::TruncatedInfo)?;
            }
            UnwindOp::SaveNonVol => {
                let scaled = u64::from(read_u16_slot(
                    codes_bytes,
                    index.checked_add(1).ok_or(UnwindError::TruncatedInfo)?,
                )?);
                if should_apply {
                    let addr = scaled
                        .checked_mul(8)
                        .and_then(|off| frame_base.checked_add(off))
                        .ok_or(UnwindError::StackReadFailed)?;
                    let value = stack_reader(addr).ok_or(UnwindError::StackReadFailed)?;
                    write_register(context, info, value)?;
                }
                index = index.checked_add(2).ok_or(UnwindError::TruncatedInfo)?;
            }
            UnwindOp::SaveNonVolFar => {
                let low = u64::from(read_u16_slot(
                    codes_bytes,
                    index.checked_add(1).ok_or(UnwindError::TruncatedInfo)?,
                )?);
                let high = u64::from(read_u16_slot(
                    codes_bytes,
                    index.checked_add(2).ok_or(UnwindError::TruncatedInfo)?,
                )?);
                if should_apply {
                    let addr = frame_base
                        .checked_add(low | (high << 16))
                        .ok_or(UnwindError::StackReadFailed)?;
                    let value = stack_reader(addr).ok_or(UnwindError::StackReadFailed)?;
                    write_register(context, info, value)?;
                }
                index = index.checked_add(3).ok_or(UnwindError::TruncatedInfo)?;
            }
            UnwindOp::Epilog => {
                // `UWOP_EPILOG` versi 2 memakai 1 slot metadata epilog tanpa efek pada frame prolog.
                index = index.checked_add(1).ok_or(UnwindError::TruncatedInfo)?;
            }
            UnwindOp::SaveXmm128 => {
                let _ = read_u16_slot(
                    codes_bytes,
                    index.checked_add(1).ok_or(UnwindError::TruncatedInfo)?,
                )?;
                index = index.checked_add(2).ok_or(UnwindError::TruncatedInfo)?;
            }
            UnwindOp::SaveXmm128Far => {
                let _ = read_u16_slot(
                    codes_bytes,
                    index.checked_add(1).ok_or(UnwindError::TruncatedInfo)?,
                )?;
                let _ = read_u16_slot(
                    codes_bytes,
                    index.checked_add(2).ok_or(UnwindError::TruncatedInfo)?,
                )?;
                index = index.checked_add(3).ok_or(UnwindError::TruncatedInfo)?;
            }
            UnwindOp::PushMachFrame => {
                if should_apply {
                    let base = if info == 1 {
                        context
                            .rsp
                            .checked_add(8)
                            .ok_or(UnwindError::StackReadFailed)?
                    } else {
                        context.rsp
                    };
                    let saved_rip = stack_reader(base).ok_or(UnwindError::StackReadFailed)?;
                    let saved_rsp = stack_reader(
                        base.checked_add(24).ok_or(UnwindError::StackReadFailed)?,
                    )
                    .ok_or(UnwindError::StackReadFailed)?;
                    context.rip = saved_rip;
                    context.rsp = saved_rsp;
                    mach_frame_seen = true;
                }
                index = index.checked_add(1).ok_or(UnwindError::TruncatedInfo)?;
            }
            UnwindOp::Unknown(other) => {
                return Err(UnwindError::UnsupportedOpcode(other));
            }
        }
    }

    if (header.flags() & UNW_FLAG_CHAININFO) != 0 {
        let aligned_codes = code_count
            .checked_add(1)
            .ok_or(UnwindError::TruncatedInfo)?
            & !1usize;
        let chain_offset = 4usize
            .checked_add(
                aligned_codes
                    .checked_mul(2)
                    .ok_or(UnwindError::TruncatedInfo)?,
            )
            .ok_or(UnwindError::TruncatedInfo)?;
        let begin = RelativeVirtualAddress::new(read_u32_le_at(unwind_bytes, chain_offset)?);
        let end = RelativeVirtualAddress::new(read_u32_le_at(
            unwind_bytes,
            chain_offset
                .checked_add(4)
                .ok_or(UnwindError::TruncatedInfo)?,
        )?);
        let unwind = RelativeVirtualAddress::new(read_u32_le_at(
            unwind_bytes,
            chain_offset
                .checked_add(8)
                .ok_or(UnwindError::TruncatedInfo)?,
        )?);
        return Ok((
            VirtualAddress::new(frame_base),
            Some(RuntimeFunction {
                begin_address: begin,
                end_address: end,
                unwind_data: unwind,
            }),
        ));
    }

    if !mach_frame_seen {
        let return_address = stack_reader(context.rsp).ok_or(UnwindError::StackReadFailed)?;
        context.rsp = context
            .rsp
            .checked_add(8)
            .ok_or(UnwindError::StackReadFailed)?;
        context.rip = return_address;
    }

    Ok((VirtualAddress::new(frame_base), None))
}

#[cfg(test)]
mod tests {
    use portable_executable::RelativeVirtualAddress;

    use super::*;

    fn read_from_stack(base: u64, slots: &[u64], addr: u64) -> Option<u64> {
        let delta = addr.checked_sub(base)?;
        if !delta.is_multiple_of(8) {
            return None;
        }
        let idx = usize::try_from(delta / 8).ok()?;
        slots.get(idx).copied()
    }

    #[test]
    fn unwind_frame_handles_push_nonvol_alloc_small_and_pops_return_address() {
        // Prolog: push rbp; push rbx; sub rsp, 0x20
        // Reverse order codes:
        //   ALLOC_SMALL info=3 => (3*8)+8 = 0x20
        //   PUSH_NONVOL rbx (3)
        //   PUSH_NONVOL rbp (5)
        let unwind_bytes: [u8; 10] = [
            0x01, 0x09, 0x03, 0x00, // header: v1, flags=0, prolog=9, codes=3, frame=0
            0x09, 0x32, // ALLOC_SMALL (op=2, info=3 => 0x20)
            0x05, 0x30, // PUSH_NONVOL rbx (op=0, info=3)
            0x04, 0x50, // PUSH_NONVOL rbp (op=0, info=5)
        ];

        let base = 0x1000u64;
        // Stack slots (8 bytes each): [0..3]=locals(0x20), [4]=saved rbx, [5]=saved rbp, [6]=ret_addr
        let stack: [u64; 7] = [0, 0, 0, 0, 0xBBBB_1111, 0xCCCC_2222, 0x1_4000_2050];
        let mut ctx = X64Context {
            rsp: base,
            rip: 0x1_4000_1020,
            ..X64Context::default()
        };

        let result = unwind_frame(
            &unwind_bytes,
            |addr| read_from_stack(base, &stack, addr),
            &mut ctx,
        );
        let (establisher, chained) = match result {
            Ok(pair) => pair,
            Err(err) => panic!("expected unwind_frame success, got {err:?}"),
        };

        assert_eq!(chained, None);
        assert_eq!(establisher, VirtualAddress::new(base));
        assert_eq!(ctx.rbx, 0xBBBB_1111);
        assert_eq!(ctx.rbp, 0xCCCC_2222);
        assert_eq!(ctx.rsp, base + 0x38);
        assert_eq!(ctx.rip, 0x1_4000_2050);
    }

    #[test]
    fn unwind_frame_handles_alloc_large_info_zero_and_one_plus_save_nonvol_and_xmm() {
        // Case A: ALLOC_LARGE info=0 (slot * 8 = 0x20 * 8 = 0x100), SAVE_NONVOL rsi (6) at slot 1 (0x08),
        // SAVE_XMM128 (skip 2 slots).
        let bytes_a: [u8; 18] = [
            0x01, 0x14, 0x06, 0x00, // v1, codes=6
            0x14, 0x08, 0x02, 0x00, // SAVE_XMM128 (2 slots)
            0x10, 0x64, 0x01, 0x00, // SAVE_NONVOL rsi (op=4, info=6), offset=1*8=0x08 (2 slots)
            0x08, 0x01, 0x20, 0x00, // ALLOC_LARGE info=0, 0x20*8 = 0x100 (2 slots)
            0x00, 0x00, // trailing padding
        ];
        let base_a = 0x2000u64;
        let mut stack_a = [0u64; 34];
        stack_a[1] = 0x5566_7788; // saved rsi at base_a + 8
        stack_a[32] = 0x1_4000_9999; // ret_addr at base_a + 0x100
        let mut ctx_a = X64Context {
            rsp: base_a,
            ..X64Context::default()
        };
        let (_, chained_a) = match unwind_frame(
            &bytes_a,
            |addr| read_from_stack(base_a, &stack_a, addr),
            &mut ctx_a,
        ) {
            Ok(pair) => pair,
            Err(err) => panic!("expected case A unwind success: {err:?}"),
        };
        assert_eq!(chained_a, None);
        assert_eq!(ctx_a.rsi, 0x5566_7788);
        assert_eq!(ctx_a.rsp, base_a + 0x108);
        assert_eq!(ctx_a.rip, 0x1_4000_9999);

        // Case B: ALLOC_LARGE info=1 (32-bit unscaled size = 0x120) + SET_FPREG (rbp, frame_offset=1 => 16).
        let bytes_b: [u8; 12] = [
            0x01, 0x0C, 0x04, 0x15, // v1, codes=4, frame_reg=5 (rbp), frame_offset=1 (16)
            0x0C, 0x03, // SET_FPREG (1 slot)
            0x08, 0x11, 0x20, 0x01, 0x00, 0x00, // ALLOC_LARGE info=1, size=0x0000_0120 (3 slots)
        ];
        let base_b = 0x3000u64;
        let mut stack_b = [0u64; 37];
        stack_b[36] = 0x1_4000_AAAA; // ret_addr at base_b + 0x120
        let mut ctx_b = X64Context {
            rsp: 0x2800, // simulasikan dynamic alloca
            rbp: base_b + 16,
            ..X64Context::default()
        };
        let (_, chained_b) = match unwind_frame(
            &bytes_b,
            |addr| read_from_stack(base_b, &stack_b, addr),
            &mut ctx_b,
        ) {
            Ok(pair) => pair,
            Err(err) => panic!("expected case B unwind success: {err:?}"),
        };
        assert_eq!(chained_b, None);
        assert_eq!(ctx_b.rsp, base_b + 0x128);
        assert_eq!(ctx_b.rip, 0x1_4000_AAAA);
    }

    #[test]
    fn unwind_frame_returns_chained_runtime_function_when_chaininfo_set() {
        // flags = UNW_FLAG_CHAININFO (0x04) => version_and_flags = 1 | (0x04 << 3) = 0x21
        // count_of_codes = 1 => padded to 2 slots (4 bytes) before 12-byte RuntimeFunction.
        let mut bytes = [0u8; 20];
        bytes[0] = 0x21;
        bytes[1] = 0x04;
        bytes[2] = 0x01;
        bytes[3] = 0x00;
        bytes[4] = 0x04; // ALLOC_SMALL info=1 => 0x10
        bytes[5] = 0x12;
        bytes[6] = 0x00; // padding slot
        bytes[7] = 0x00;
        bytes[8..12].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&0x1080u32.to_le_bytes());
        bytes[16..20].copy_from_slice(&0x2040u32.to_le_bytes());

        let mut ctx = X64Context {
            rsp: 0x4000,
            rip: 0x1_4000_1050,
            ..X64Context::default()
        };
        let (establisher, chained) = match unwind_frame(&bytes, |_| None, &mut ctx) {
            Ok(pair) => pair,
            Err(err) => panic!("expected chained unwind success: {err:?}"),
        };
        assert_eq!(establisher, VirtualAddress::new(0x4000));
        assert_eq!(ctx.rsp, 0x4010);
        // Return address belum di-pop sampai chain selesai.
        assert_eq!(ctx.rip, 0x1_4000_1050);
        assert_eq!(
            chained,
            Some(RuntimeFunction {
                begin_address: RelativeVirtualAddress::new(0x1000),
                end_address: RelativeVirtualAddress::new(0x1080),
                unwind_data: RelativeVirtualAddress::new(0x2040),
            })
        );
    }

    #[test]
    fn unwind_frame_rejects_truncated_info_bad_version_and_failed_stack_read() {
        let mut ctx = X64Context {
            rsp: 0x5000,
            ..X64Context::default()
        };
        assert_eq!(parse_unwind_header(&[0x01, 0x00]), Err(UnwindError::TruncatedInfo));
        assert_eq!(
            parse_unwind_header(&[0x03, 0x00, 0x00, 0x00]),
            Err(UnwindError::UnsupportedVersion(3))
        );
        // Header menyatakan 2 kode tetapi slice hanya 4 byte.
        assert_eq!(
            unwind_frame(&[0x01, 0x00, 0x02, 0x00], |_| None, &mut ctx),
            Err(UnwindError::TruncatedInfo)
        );
        // Header valid dengan 0 kode, tetapi stack_reader gagal membaca return address.
        assert_eq!(
            unwind_frame(&[0x01, 0x00, 0x00, 0x00], |_| None, &mut ctx),
            Err(UnwindError::StackReadFailed)
        );
        // Opcode tidak dikenal (0x07).
        assert_eq!(
            unwind_frame(&[0x01, 0x02, 0x01, 0x00, 0x02, 0x07], |_| None, &mut ctx),
            Err(UnwindError::UnsupportedOpcode(7))
        );
    }

    #[test]
    fn unwind_frame_at_offset_skips_codes_beyond_prolog_offset() {
        // Prolog: push rbp (end@1); push rbx (end@2); sub rsp, 0x20 (end@6)
        let unwind_bytes: [u8; 10] = [
            0x01, 0x06, 0x03, 0x00,
            0x06, 0x32, // ALLOC_SMALL 0x20 at code_offset=6
            0x02, 0x30, // PUSH_NONVOL rbx at code_offset=2
            0x01, 0x50, // PUSH_NONVOL rbp at code_offset=1
        ];
        let base = 0x6000u64;
        // Berhenti di offset 2: `sub rsp, 0x20` belum berjalan, jadi stack hanya punya rbx, rbp, ret_addr.
        let stack: [u64; 3] = [0x1111_AAAA, 0x2222_BBBB, 0x1_4000_7777];
        let mut ctx = X64Context {
            rsp: base,
            rip: 0x1_4000_1002,
            ..X64Context::default()
        };
        let (_, chained) = match unwind_frame_at_offset(
            &unwind_bytes,
            Some(2),
            |addr| read_from_stack(base, &stack, addr),
            &mut ctx,
        ) {
            Ok(pair) => pair,
            Err(err) => panic!("expected partial prolog unwind success: {err:?}"),
        };
        assert_eq!(chained, None);
        assert_eq!(ctx.rbx, 0x1111_AAAA);
        assert_eq!(ctx.rbp, 0x2222_BBBB);
        assert_eq!(ctx.rsp, base + 24);
        assert_eq!(ctx.rip, 0x1_4000_7777);
    }

    #[test]
    fn parse_unwind_handler_extracts_ehandler_uhandler_and_skips_chaininfo() {
        // count_of_codes = 1 (ganjil) => padding 2 byte sebelum RVA handler di offset 8.
        let mut bytes = [0u8; 16];
        bytes[0] = 0x01 | (UNW_FLAG_EHANDLER << 3);
        bytes[1] = 0x04;
        bytes[2] = 0x01;
        bytes[3] = 0x00;
        bytes[4] = 0x04;
        bytes[5] = 0x12;
        bytes[8..12].copy_from_slice(&0x0000_4560u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());

        let parsed = parse_unwind_handler(&bytes);
        assert_eq!(
            parsed,
            Ok(Some(UnwindHandlerInfo {
                kind: UnwindHandlerKind::ExceptionOnly,
                handler_rva: RelativeVirtualAddress::new(0x0000_4560),
                handler_data_offset: 12,
            }))
        );

        bytes[0] = 0x01 | (UNW_FLAG_UHANDLER << 3);
        assert_eq!(
            parse_unwind_handler(&bytes),
            Ok(Some(UnwindHandlerInfo {
                kind: UnwindHandlerKind::UnwindOnly,
                handler_rva: RelativeVirtualAddress::new(0x0000_4560),
                handler_data_offset: 12,
            }))
        );

        bytes[0] = 0x01 | ((UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER) << 3);
        assert_eq!(
            parse_unwind_handler(&bytes),
            Ok(Some(UnwindHandlerInfo {
                kind: UnwindHandlerKind::Both,
                handler_rva: RelativeVirtualAddress::new(0x0000_4560),
                handler_data_offset: 12,
            }))
        );

        bytes[0] = 0x01;
        assert_eq!(parse_unwind_handler(&bytes), Ok(None));

        bytes[0] = 0x01 | (UNW_FLAG_CHAININFO << 3);
        assert_eq!(parse_unwind_handler(&bytes), Ok(None));

        bytes[0] = 0x01 | (UNW_FLAG_EHANDLER << 3);
        assert_eq!(
            parse_unwind_handler(&bytes[..10]),
            Err(UnwindError::TruncatedInfo)
        );
    }

    #[test]
    fn unwind_epilog_opcode_version_two_skips_slots_and_unwinds_caller() {
        // UNWIND_INFO versi 2 dengan 2 slot UWOP_EPILOG (kode 6) + 1 UWOP_ALLOC_SMALL (32 byte).
        let unwind_info: [u8; 10] = [
            0x02, // version=2, flags=0
            0x08, // size_of_prolog=8
            0x03, // count_of_codes=3
            0x00, // frame_register=0
            0x04, 0x06, // UWOP_EPILOG (size=4, flags=0)
            0x10, 0x06, // UWOP_EPILOG (offset=0x10)
            0x04, 0x32, // UWOP_ALLOC_SMALL (info=3 => (3+1)*8 = 32 byte)
        ];
        let mut ctx = X64Context {
            rip: 0x1_4000_1020,
            rsp: 0x7000_1000,
            ..X64Context::default()
        };
        let expected_ret = 0x1_4000_9999u64;
        let res = unwind_frame_at_offset(
            &unwind_info,
            None,
            |addr| {
                if addr == 0x7000_1020 {
                    Some(expected_ret)
                } else {
                    None
                }
            },
            &mut ctx,
        );
        assert_eq!(res, Ok((VirtualAddress::new(0x7000_1000), None)));
        assert_eq!(ctx.rip, expected_ret);
        assert_eq!(ctx.rsp, 0x7000_1028);
    }
}
