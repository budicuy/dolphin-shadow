// Copyright (c) budicuy by dolphin developer 2026
//! Handler tambahan UCRT/CRT untuk DXVK 3.2.1 & vkd3d-proton 3.2 (`setjmp`/`longjmp`, `powf`, `rand_s`, dll.).

use portable_executable::VirtualAddress;
use windows_runtime::net_crypto::crt_helpers::{
    WCTYPE_ALPHA, WCTYPE_BLANK, WCTYPE_CONTROL, WCTYPE_DIGIT, WCTYPE_HEX, WCTYPE_LOWER,
    WCTYPE_PUNCT, WCTYPE_SPACE, WCTYPE_UPPER,
};

use crate::platform::syscall::sys_getrandom;
use crate::win32::kernel32::{trace_named_call, win64_exit_process, win64_exit_thread};
use super::ucrt::trunc_f64;
use super::*;

pub(crate) extern "win64" fn crt_exit_now(code: i32) -> ! {
    trace_named_call("msvcrt.dll", "_exit", u64::from_ne_bytes(i64::from(code).to_ne_bytes()));
    win64_exit_process(u32::from_ne_bytes(code.to_ne_bytes()))
}

pub(crate) extern "win64" fn crt_endthreadex(retval: u32) -> ! {
    trace_named_call("msvcrt.dll", "_endthreadex", u64::from(retval));
    win64_exit_thread(retval)
}

pub(crate) extern "win64" fn crt_setmode(_fd: i32, _mode: i32) -> i32 {
    0x8000 // _O_BINARY
}

pub(crate) extern "win64" fn crt_wctype(name: *const u8) -> u16 {
    let Some(bytes) = c_str_bytes(name) else {
        return 0;
    };
    match bytes {
        b"alnum" => WCTYPE_ALPHA | WCTYPE_DIGIT,
        b"alpha" => WCTYPE_ALPHA,
        b"blank" => WCTYPE_BLANK,
        b"cntrl" => WCTYPE_CONTROL,
        b"digit" => WCTYPE_DIGIT,
        b"graph" => WCTYPE_PUNCT | WCTYPE_ALPHA | WCTYPE_DIGIT,
        b"lower" => WCTYPE_LOWER,
        b"print" => WCTYPE_BLANK | WCTYPE_PUNCT | WCTYPE_ALPHA | WCTYPE_DIGIT,
        b"punct" => WCTYPE_PUNCT,
        b"space" => WCTYPE_SPACE,
        b"upper" => WCTYPE_UPPER,
        b"xdigit" => WCTYPE_HEX,
        _ => 0,
    }
}

pub(crate) extern "win64" fn crt_rand_s(out: *mut u32) -> i32 {
    if out.is_null() {
        set_crt_errno(CRT_EINVAL);
        return CRT_EINVAL;
    }
    let mut bytes = [0u8; 4];
    match sys_getrandom(&mut bytes, 0) {
        Ok(4) => {
            // SAFETY: `out` non-null dan writable 4 byte.
            unsafe { out.write_unaligned(u32::from_ne_bytes(bytes)) };
            0
        }
        _ => {
            set_crt_errno(CRT_EINVAL);
            CRT_EINVAL
        }
    }
}

pub(crate) extern "win64" fn crt_fmaxf(a: f32, b: f32) -> f32 {
    if a.is_nan() {
        b
    } else if b.is_nan() || a > b {
        a
    } else {
        b
    }
}

pub(crate) extern "win64" fn crt_fminf(a: f32, b: f32) -> f32 {
    if a.is_nan() {
        b
    } else if b.is_nan() || a < b {
        a
    } else {
        b
    }
}

pub(crate) extern "win64" fn crt_roundf(x: f32) -> f32 {
    if !x.is_finite() || x == 0.0 {
        return x;
    }
    let xd = f64::from(x);
    let base = trunc_f64(xd);
    if xd >= 0.0 {
        if xd - base >= 0.5 { (base + 1.0) as f32 } else { base as f32 }
    } else if base - xd >= 0.5 {
        (base - 1.0) as f32
    } else {
        base as f32
    }
}

fn ln_f64(x: f64) -> f64 {
    if x < 0.0 || x.is_nan() {
        return f64::NAN;
    }
    if x == 0.0 {
        return f64::NEG_INFINITY;
    }
    if x.is_infinite() {
        return f64::INFINITY;
    }
    let bits = x.to_bits();
    let exp = i32::try_from((bits >> 52) & 0x7FF).unwrap_or(0) - 1023;
    let mant = f64::from_bits((bits & ((1u64 << 52) - 1)) | (1023u64 << 52));
    // Reduksi m ke [sqrt(1/2), sqrt(2)] agar deret atanh konvergen cepat.
    let (m, e) = if mant > core::f64::consts::SQRT_2 {
        (mant * 0.5, exp + 1)
    } else {
        (mant, exp)
    };
    let t = (m - 1.0) / (m + 1.0);
    let t2 = t * t;
    let mut term = t;
    let mut sum = t;
    let mut k = 3u32;
    while k <= 19 {
        term *= t2;
        sum += term / f64::from(k);
        k += 2;
    }
    2.0 * sum + f64::from(e) * core::f64::consts::LN_2
}

fn exp_f64(x: f64) -> f64 {
    if x.is_nan() {
        return f64::NAN;
    }
    if x > 709.0 {
        return f64::INFINITY;
    }
    if x < -745.0 {
        return 0.0;
    }
    let k_float = trunc_f64(x * core::f64::consts::LOG2_E + if x >= 0.0 { 0.5 } else { -0.5 });
    let k = k_float as i32;
    let r = x - k_float * core::f64::consts::LN_2;
    let mut term = 1.0f64;
    let mut sum = 1.0f64;
    for n in 1..=16u32 {
        term *= r / f64::from(n);
        sum += term;
    }
    windows_runtime::net_crypto::crt_helpers::ldexp_f64(sum, k)
}

pub(crate) extern "win64" fn crt_powf(base: f32, exp: f32) -> f32 {
    if exp == 0.0 || base == 1.0 {
        return 1.0;
    }
    if base.is_nan() || exp.is_nan() {
        return f32::NAN;
    }
    if base == 0.0 {
        return if exp > 0.0 { 0.0 } else { f32::INFINITY };
    }
    let bd = f64::from(base);
    let ed = f64::from(exp);
    if bd < 0.0 {
        let trunc_e = trunc_f64(ed);
        if trunc_e != ed {
            return f32::NAN;
        }
        let mag = exp_f64(ed * ln_f64(-bd)) as f32;
        if (trunc_e as i64 & 1) != 0 { -mag } else { mag }
    } else {
        exp_f64(ed * ln_f64(bd)) as f32
    }
}

#[unsafe(naked)]
pub(crate) extern "win64" fn crt_intrinsic_setjmp(_buf: *mut u8, _frame: u64) -> i32 {
    // Menyimpan layout `_JUMP_BUFFER` Microsoft x64 (Frame, Rbx, Rsp, Rbp, Rsi, Rdi, R12..15, Rip, MxCsr, Xmm6..15).
    core::arch::naked_asm!(
        "mov [rcx + 0x00], rdx",
        "mov [rcx + 0x08], rbx",
        "lea rax, [rsp + 8]",
        "mov [rcx + 0x10], rax",
        "mov [rcx + 0x18], rbp",
        "mov [rcx + 0x20], rsi",
        "mov [rcx + 0x28], rdi",
        "mov [rcx + 0x30], r12",
        "mov [rcx + 0x38], r13",
        "mov [rcx + 0x40], r14",
        "mov [rcx + 0x48], r15",
        "mov rax, [rsp]",
        "mov [rcx + 0x50], rax",
        "stmxcsr [rcx + 0x58]",
        "movdqu [rcx + 0x60], xmm6",
        "movdqu [rcx + 0x70], xmm7",
        "movdqu [rcx + 0x80], xmm8",
        "movdqu [rcx + 0x90], xmm9",
        "movdqu [rcx + 0xA0], xmm10",
        "movdqu [rcx + 0xB0], xmm11",
        "movdqu [rcx + 0xC0], xmm12",
        "movdqu [rcx + 0xD0], xmm13",
        "movdqu [rcx + 0xE0], xmm14",
        "movdqu [rcx + 0xF0], xmm15",
        "xor eax, eax",
        "ret",
    );
}

#[unsafe(naked)]
pub(crate) extern "win64" fn crt_longjmp(_buf: *const u8, _val: i32) -> ! {
    // Memulihkan `_JUMP_BUFFER` Microsoft x64 dan mengembalikan `val == 0 ? 1 : val` di `eax`.
    core::arch::naked_asm!(
        "mov eax, edx",
        "test eax, eax",
        "jnz 2f",
        "mov eax, 1",
        "2:",
        "mov rbx, [rcx + 0x08]",
        "mov rsp, [rcx + 0x10]",
        "mov rbp, [rcx + 0x18]",
        "mov rsi, [rcx + 0x20]",
        "mov rdi, [rcx + 0x28]",
        "mov r12, [rcx + 0x30]",
        "mov r13, [rcx + 0x38]",
        "mov r14, [rcx + 0x40]",
        "mov r15, [rcx + 0x48]",
        "ldmxcsr [rcx + 0x58]",
        "movdqu xmm6,  [rcx + 0x60]",
        "movdqu xmm7,  [rcx + 0x70]",
        "movdqu xmm8,  [rcx + 0x80]",
        "movdqu xmm9,  [rcx + 0x90]",
        "movdqu xmm10, [rcx + 0xA0]",
        "movdqu xmm11, [rcx + 0xB0]",
        "movdqu xmm12, [rcx + 0xC0]",
        "movdqu xmm13, [rcx + 0xD0]",
        "movdqu xmm14, [rcx + 0xE0]",
        "movdqu xmm15, [rcx + 0xF0]",
        "jmp qword ptr [rcx + 0x50]",
    );
}

/// resolve_setjmp_math_ext_symbol - Resolver 11 simbol tambahan DXVK/vkd3d-proton untuk `msvcrt.dll`.
pub(super) fn resolve_setjmp_math_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "_exit" => (crt_exit_now as *const ()).addr(),
        "_setmode" => (crt_setmode as *const ()).addr(),
        "_endthreadex" => (crt_endthreadex as *const ()).addr(),
        "longjmp" => (crt_longjmp as *const ()).addr(),
        "__intrinsic_setjmp" => (crt_intrinsic_setjmp as *const ()).addr(),
        "wctype" => (crt_wctype as *const ()).addr(),
        "rand_s" => (crt_rand_s as *const ()).addr(),
        "fmaxf" => (crt_fmaxf as *const ()).addr(),
        "fminf" => (crt_fminf as *const ()).addr(),
        "powf" => (crt_powf as *const ()).addr(),
        "roundf" => (crt_roundf as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}
