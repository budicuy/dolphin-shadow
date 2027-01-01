// Copyright (c) budicuy by dolphin developer 2026
//! Subsistem Uniscribe (`ScriptItemize`, `ScriptShape`, `ScriptPlace`, `ScriptLayout`, `ScriptTextOut`, dll.) di atas `gdi32/canvas`.

use super::canvas;

const S_OK: u32 = 0;
const E_INVALIDARG: u32 = 0x8007_0057;
const E_OUTOFMEMORY: u32 = 0x8007_000E;
const E_PENDING: u32 = 0x8000_000A;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct ScriptAnalysisLayout {
    pub(super) flags: u16,
    pub(super) state: u16,
}
const _: () = assert!(core::mem::size_of::<ScriptAnalysisLayout>() == 4);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct ScriptItemLayout {
    pub(super) i_char_pos: i32,
    pub(super) a: ScriptAnalysisLayout,
}
const _: () = assert!(core::mem::size_of::<ScriptItemLayout>() == 8);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct ScriptFontPropertiesLayout {
    pub(super) c_bytes: i32,
    pub(super) wg_blank: u16,
    pub(super) wg_default: u16,
    pub(super) wg_invalid: u16,
    pub(super) wg_kashida: u16,
    pub(super) i_kashida_width: i32,
}
const _: () = assert!(core::mem::size_of::<ScriptFontPropertiesLayout>() == 16);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct GOffsetLayout {
    pub(super) du: i32,
    pub(super) dv: i32,
}
const _: () = assert!(core::mem::size_of::<GOffsetLayout>() == 8);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct AbcLayout {
    pub(super) abc_a: i32,
    pub(super) abc_b: u32,
    pub(super) abc_c: i32,
}
const _: () = assert!(core::mem::size_of::<AbcLayout>() == 12);

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct ScriptPropertiesLayout {
    w0: u32,
    w1: u32,
}
const _: () = assert!(core::mem::size_of::<ScriptPropertiesLayout>() == 8);

// `SCRIPT_PROPERTIES` default (Latin/Neutral: langid=0x0409, bCharSet=ANSI_CHARSET(0)).
static SCRIPT_PROP_DEFAULT: ScriptPropertiesLayout = ScriptPropertiesLayout {
    w0: 0x0409,
    w1: 0,
};
static SCRIPT_PROP_TABLE: [&ScriptPropertiesLayout; 1] = [&SCRIPT_PROP_DEFAULT];

// Bit `fNoGlyphIndex` (bit 15) di `SCRIPT_ANALYSIS.flags`.
const ANALYSIS_NO_GLYPH_INDEX: u16 = 0x8000;
// Bit `fClusterStart` (bit 4) di `SCRIPT_VISATTR`.
const VISATTR_CLUSTER_START: u16 = 0x0010;

pub(super) extern "win64" fn gdi_script_itemize(
    pwc_in_chars: *const u16,
    c_in_chars: i32,
    c_max_items: i32,
    _ps_control: *const u8,
    _ps_state: *const u8,
    p_items: *mut ScriptItemLayout,
    pc_items: *mut i32,
) -> u32 {
    if pwc_in_chars.is_null() || p_items.is_null() || pc_items.is_null() || c_in_chars <= 0 {
        return E_INVALIDARG;
    }
    if c_max_items < 2 {
        return E_OUTOFMEMORY;
    }
    // SAFETY: `c_max_items >= 2` dan `p_items` menampung minimal 2 `SCRIPT_ITEM` (1 item + 1 sentinel).
    unsafe {
        p_items.write_unaligned(ScriptItemLayout {
            i_char_pos: 0,
            a: ScriptAnalysisLayout {
                flags: ANALYSIS_NO_GLYPH_INDEX,
                state: 0,
            },
        });
        p_items.add(1).write_unaligned(ScriptItemLayout {
            i_char_pos: c_in_chars,
            a: ScriptAnalysisLayout::default(),
        });
        pc_items.write_unaligned(1);
    }
    S_OK
}

pub(super) extern "win64" fn gdi_script_itemize_open_type(
    pwc_in_chars: *const u16,
    c_in_chars: i32,
    c_max_items: i32,
    ps_control: *const u8,
    ps_state: *const u8,
    p_items: *mut ScriptItemLayout,
    p_script_tags: *mut u32,
    pc_items: *mut i32,
) -> u32 {
    let hr = gdi_script_itemize(
        pwc_in_chars,
        c_in_chars,
        c_max_items,
        ps_control,
        ps_state,
        p_items,
        pc_items,
    );
    if hr == S_OK && !p_script_tags.is_null() {
        // SAFETY: `p_script_tags` writable 4 byte untuk 1 item (`'DFLT'`).
        unsafe { p_script_tags.write_unaligned(u32::from_le_bytes(*b"DFLT")) };
    }
    hr
}

pub(super) extern "win64" fn gdi_script_shape(
    hdc: u64,
    psc: *mut u64,
    pwc_chars: *const u16,
    c_chars: i32,
    c_max_glyphs: i32,
    psa: *mut ScriptAnalysisLayout,
    pw_out_glyphs: *mut u16,
    pw_log_clust: *mut u16,
    psva: *mut u16,
    pc_glyphs: *mut i32,
) -> u32 {
    if psc.is_null() || pwc_chars.is_null() || psa.is_null() || pc_glyphs.is_null() || c_chars < 0 {
        return E_INVALIDARG;
    }
    if hdc == 0 {
        // SAFETY: `psc` non-null readable 8 byte.
        if unsafe { psc.read_unaligned() } == 0 {
            return E_PENDING;
        }
    } else {
        // SAFETY: `psc` non-null writable 8 byte; simpan tag cache non-nol.
        unsafe {
            if psc.read_unaligned() == 0 {
                psc.write_unaligned(0x5553_5031);
            }
        }
    }
    if c_max_glyphs < c_chars {
        return E_OUTOFMEMORY;
    }
    let count = usize::try_from(c_chars).unwrap_or(0);
    // SAFETY: Caller menjamin output buffer berukuran minimal `c_max_glyphs >= count` elemen.
    unsafe {
        let mut a = psa.read_unaligned();
        a.flags |= ANALYSIS_NO_GLYPH_INDEX;
        psa.write_unaligned(a);
        for i in 0..count {
            let ch = pwc_chars.add(i).read_unaligned();
            if !pw_out_glyphs.is_null() {
                pw_out_glyphs.add(i).write_unaligned(ch);
            }
            if !pw_log_clust.is_null() {
                pw_log_clust
                    .add(i)
                    .write_unaligned(u16::try_from(i).unwrap_or(u16::MAX));
            }
            if !psva.is_null() {
                psva.add(i).write_unaligned(VISATTR_CLUSTER_START);
            }
        }
        pc_glyphs.write_unaligned(c_chars);
    }
    S_OK
}

pub(super) extern "win64" fn gdi_script_shape_open_type(
    hdc: u64,
    psc: *mut u64,
    psa: *mut ScriptAnalysisLayout,
    _tag_script: u32,
    _tag_lang: u32,
    _rc_range_chars: *const i32,
    _rp_range_props: *const u64,
    _c_ranges: i32,
    pwc_chars: *const u16,
    c_chars: i32,
    c_max_glyphs: i32,
    pw_log_clust: *mut u16,
    _p_char_props: *mut u16,
    pw_out_glyphs: *mut u16,
    _p_glyph_props: *mut u16,
    pc_glyphs: *mut i32,
) -> u32 {
    gdi_script_shape(
        hdc,
        psc,
        pwc_chars,
        c_chars,
        c_max_glyphs,
        psa,
        pw_out_glyphs,
        pw_log_clust,
        core::ptr::null_mut(),
        pc_glyphs,
    )
}

pub(super) extern "win64" fn gdi_script_place(
    hdc: u64,
    psc: *mut u64,
    pw_glyphs: *const u16,
    c_glyphs: i32,
    _psva: *const u16,
    _psa: *mut ScriptAnalysisLayout,
    pi_advance: *mut i32,
    p_goffset: *mut GOffsetLayout,
    p_abc: *mut AbcLayout,
) -> u32 {
    if psc.is_null() || c_glyphs < 0 {
        return E_INVALIDARG;
    }
    if hdc == 0 {
        // SAFETY: `psc` non-null readable 8 byte.
        if unsafe { psc.read_unaligned() } == 0 {
            return E_PENDING;
        }
    } else {
        // SAFETY: `psc` non-null writable 8 byte.
        unsafe {
            if psc.read_unaligned() == 0 {
                psc.write_unaligned(0x5553_5031);
            }
        }
    }
    let (_, _, _, _, font_spec) = (0, 0, 0, 0, canvas::dc_snapshot(hdc).3);
    let count = usize::try_from(c_glyphs).unwrap_or(0);
    let mut total_w: i32 = 0;
    let mut utf8_buf = [0u8; 4];
    for i in 0..count {
        let code = if pw_glyphs.is_null() {
            0x0020u16
        } else {
            // SAFETY: `pw_glyphs` valid sepanjang `count` unit `u16`.
            unsafe { pw_glyphs.add(i).read_unaligned() }
        };
        let adv = if code < 0x20 {
            0
        } else {
            let ch = char::from_u32(u32::from(code)).unwrap_or(' ');
            let s = ch.encode_utf8(&mut utf8_buf);
            canvas::measure_text_px(s, &font_spec).0.max(1)
        };
        total_w = total_w.saturating_add(adv);
        if !pi_advance.is_null() {
            // SAFETY: `pi_advance` writable sepanjang `count` elemen `i32`.
            unsafe { pi_advance.add(i).write_unaligned(adv) };
        }
        if !p_goffset.is_null() {
            // SAFETY: `p_goffset` writable sepanjang `count` elemen `GOFFSET`.
            unsafe { p_goffset.add(i).write_unaligned(GOffsetLayout { du: 0, dv: 0 }) };
        }
    }
    if !p_abc.is_null() {
        // SAFETY: `p_abc` writable 12 byte (`ABC`).
        unsafe {
            p_abc.write_unaligned(AbcLayout {
                abc_a: 0,
                abc_b: u32::try_from(total_w.max(0)).unwrap_or(0),
                abc_c: 0,
            });
        }
    }
    S_OK
}

pub(super) extern "win64" fn gdi_script_place_open_type(
    hdc: u64,
    psc: *mut u64,
    psa: *mut ScriptAnalysisLayout,
    _tag_script: u32,
    _tag_lang: u32,
    _rc_range_chars: *const i32,
    _rp_range_props: *const u64,
    _c_ranges: i32,
    _pwc_chars: *const u16,
    _pw_log_clust: *const u16,
    _p_char_props: *const u16,
    _c_chars: i32,
    pw_glyphs: *const u16,
    _p_glyph_props: *const u16,
    c_glyphs: i32,
    pi_advance: *mut i32,
    p_goffset: *mut GOffsetLayout,
    p_abc: *mut AbcLayout,
) -> u32 {
    gdi_script_place(
        hdc,
        psc,
        pw_glyphs,
        c_glyphs,
        core::ptr::null(),
        psa,
        pi_advance,
        p_goffset,
        p_abc,
    )
}

pub(super) extern "win64" fn gdi_script_layout(
    c_runs: i32,
    _pb_level: *const u8,
    pi_visual_to_logical: *mut i32,
    pi_logical_to_visual: *mut i32,
) -> u32 {
    if c_runs < 0 {
        return E_INVALIDARG;
    }
    let count = usize::try_from(c_runs).unwrap_or(0);
    for i in 0..count {
        let v = i32::try_from(i).unwrap_or(0);
        if !pi_visual_to_logical.is_null() {
            // SAFETY: `pi_visual_to_logical` writable `count` elemen.
            unsafe { pi_visual_to_logical.add(i).write_unaligned(v) };
        }
        if !pi_logical_to_visual.is_null() {
            // SAFETY: `pi_logical_to_visual` writable `count` elemen.
            unsafe { pi_logical_to_visual.add(i).write_unaligned(v) };
        }
    }
    S_OK
}

pub(super) extern "win64" fn gdi_script_text_out(
    hdc: u64,
    _psc: *mut u64,
    x: i32,
    y: i32,
    fu_options: u32,
    lprc: *const u8,
    _psa: *const ScriptAnalysisLayout,
    _pwc_reserved: *const u16,
    _i_reserved: i32,
    pw_glyphs: *const u16,
    c_glyphs: i32,
    _pi_advance: *const i32,
    _pi_justify: *const i32,
    _p_goffset: *const GOffsetLayout,
) -> u32 {
    if hdc == 0 || c_glyphs < 0 {
        return E_INVALIDARG;
    }
    let count = usize::try_from(c_glyphs).unwrap_or(0);
    let mut wide = Vec::with_capacity(count);
    if !pw_glyphs.is_null() {
        for i in 0..count {
            // SAFETY: `pw_glyphs` valid sepanjang `count` unit `u16`.
            wide.push(unsafe { pw_glyphs.add(i).read_unaligned() });
        }
    }
    let text = String::from_utf16_lossy(&wide);
    let rect_opt = if !lprc.is_null() {
        // SAFETY: `lprc` non-null menunjuk `RECT` 16 byte.
        unsafe {
            let p = lprc.cast::<i32>();
            Some((
                p.read_unaligned(),
                p.add(1).read_unaligned(),
                p.add(2).read_unaligned(),
                p.add(3).read_unaligned(),
            ))
        }
    } else {
        None
    };
    let _ = canvas::gdi_ext_text_out_w_impl(hdc, x, y, fu_options, rect_opt, &text);
    S_OK
}

pub(super) extern "win64" fn gdi_script_free_cache(psc: *mut u64) -> u32 {
    if !psc.is_null() {
        // SAFETY: `psc` non-null writable 8 byte.
        unsafe { psc.write_unaligned(0) };
    }
    S_OK
}

pub(super) extern "win64" fn gdi_script_get_font_properties(
    hdc: u64,
    psc: *mut u64,
    sfp: *mut ScriptFontPropertiesLayout,
) -> u32 {
    if psc.is_null() || sfp.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: Caller guarantees `psc` is non-null and readable.
    if hdc == 0 && unsafe { psc.read_unaligned() } == 0 {
        return E_PENDING;
    }
    // SAFETY: `sfp` non-null writable 16 byte (`SCRIPT_FONTPROPERTIES`).
    unsafe {
        sfp.write_unaligned(ScriptFontPropertiesLayout {
            c_bytes: 16,
            wg_blank: 0x0020,
            wg_default: 0x003F,
            wg_invalid: 0x003F,
            wg_kashida: 0xFFFF,
            i_kashida_width: 0,
        });
    }
    S_OK
}

pub(super) extern "win64" fn gdi_script_get_properties(
    pp_sp: *mut *const *const ScriptPropertiesLayout,
    pi_num_scripts: *mut i32,
) -> u32 {
    if pp_sp.is_null() && pi_num_scripts.is_null() {
        return E_INVALIDARG;
    }
    if !pp_sp.is_null() {
        // SAFETY: `SCRIPT_PROP_TABLE` memiliki lifetime `'static`.
        unsafe {
            pp_sp.write_unaligned(
                SCRIPT_PROP_TABLE
                    .as_ptr()
                    .cast::<*const ScriptPropertiesLayout>(),
            );
        }
    }
    if !pi_num_scripts.is_null() {
        // SAFETY: `pi_num_scripts` writable 4 byte.
        unsafe { pi_num_scripts.write_unaligned(1) };
    }
    S_OK
}

pub(super) extern "win64" fn gdi_script_break(
    pwc_chars: *const u16,
    c_chars: i32,
    _psa: *const ScriptAnalysisLayout,
    psla: *mut u8,
) -> u32 {
    if pwc_chars.is_null() || psla.is_null() || c_chars <= 0 {
        return E_INVALIDARG;
    }
    let count = usize::try_from(c_chars).unwrap_or(0);
    let mut prev_ws = true;
    for i in 0..count {
        // SAFETY: `pwc_chars` dan `psla` valid sepanjang `count` elemen.
        let ch = unsafe { pwc_chars.add(i).read_unaligned() };
        let is_ws = ch == 0x20 || ch == 0x09 || ch == 0x0A || ch == 0x0D;
        let mut attr: u8 = 0x04; // fCharStop
        if is_ws {
            attr |= 0x02; // fWhiteSpace
        }
        if prev_ws && !is_ws {
            attr |= 0x01 | 0x08; // fSoftBreak | fWordStop
        }
        // SAFETY: `psla` writable sepanjang `count` byte.
        unsafe { psla.add(i).write(attr) };
        prev_ws = is_ws;
    }
    S_OK
}

pub(super) extern "win64" fn gdi_script_get_logical_widths(
    _psa: *const ScriptAnalysisLayout,
    c_chars: i32,
    c_glyphs: i32,
    pi_glyph_width: *const i32,
    _pw_log_clust: *const u16,
    _psva: *const u16,
    pi_dx: *mut i32,
) -> u32 {
    if pi_glyph_width.is_null() || pi_dx.is_null() || c_chars < 0 || c_glyphs < 0 {
        return E_INVALIDARG;
    }
    let chars = usize::try_from(c_chars).unwrap_or(0);
    let glyphs = usize::try_from(c_glyphs).unwrap_or(0);
    for i in 0..chars {
        let w = if i < glyphs {
            // SAFETY: `i < glyphs`.
            unsafe { pi_glyph_width.add(i).read_unaligned() }
        } else {
            0
        };
        // SAFETY: `i < chars`.
        unsafe { pi_dx.add(i).write_unaligned(w) };
    }
    S_OK
}

pub(super) extern "win64" fn gdi_script_cp_to_x(
    i_cp: i32,
    f_trailing: i32,
    _c_chars: i32,
    c_glyphs: i32,
    _pw_log_clust: *const u16,
    _psva: *const u16,
    pi_advance: *const i32,
    _psa: *const ScriptAnalysisLayout,
    pi_x: *mut i32,
) -> u32 {
    if pi_x.is_null() || c_glyphs < 0 {
        return E_INVALIDARG;
    }
    let end = usize::try_from((i_cp + i32::from(f_trailing != 0)).clamp(0, c_glyphs)).unwrap_or(0);
    let mut x = 0i32;
    if !pi_advance.is_null() {
        for i in 0..end {
            // SAFETY: `i < end <= c_glyphs`.
            x = x.saturating_add(unsafe { pi_advance.add(i).read_unaligned() });
        }
    }
    // SAFETY: `pi_x` writable 4 byte.
    unsafe { pi_x.write_unaligned(x) };
    S_OK
}

pub(super) extern "win64" fn gdi_script_x_to_cp(
    i_x: i32,
    c_chars: i32,
    c_glyphs: i32,
    _pw_log_clust: *const u16,
    _psva: *const u16,
    pi_advance: *const i32,
    _psa: *const ScriptAnalysisLayout,
    pi_cp: *mut i32,
    pi_trailing: *mut i32,
) -> u32 {
    if pi_cp.is_null() || pi_trailing.is_null() || c_chars < 0 || c_glyphs < 0 {
        return E_INVALIDARG;
    }
    if i_x < 0 {
        // SAFETY: `pi_cp` dan `pi_trailing` non-null writable 4 byte.
        unsafe {
            pi_cp.write_unaligned(-1);
            pi_trailing.write_unaligned(1);
        }
        return S_OK;
    }
    let count = usize::try_from(c_glyphs.min(c_chars)).unwrap_or(0);
    let mut acc = 0i32;
    for i in 0..count {
        let adv = if pi_advance.is_null() {
            0
        } else {
            // SAFETY: `i < count <= c_glyphs`.
            unsafe { pi_advance.add(i).read_unaligned() }
        };
        if i_x < acc.saturating_add(adv) {
            let trailing = i32::from(i_x >= acc.saturating_add(adv / 2));
            // SAFETY: `pi_cp` dan `pi_trailing` non-null writable 4 byte.
            unsafe {
                pi_cp.write_unaligned(i32::try_from(i).unwrap_or(0));
                pi_trailing.write_unaligned(trailing);
            }
            return S_OK;
        }
        acc = acc.saturating_add(adv);
    }
    // SAFETY: `pi_cp` dan `pi_trailing` non-null writable 4 byte.
    unsafe {
        pi_cp.write_unaligned(c_chars);
        pi_trailing.write_unaligned(0);
    }
    S_OK
}

pub(super) fn resolve_uniscribe_symbol(name: &str) -> Option<usize> {
    let raw = match name {
        "ScriptItemize" => (gdi_script_itemize as *const ()).addr(),
        "ScriptItemizeOpenType" => (gdi_script_itemize_open_type as *const ()).addr(),
        "ScriptShape" => (gdi_script_shape as *const ()).addr(),
        "ScriptShapeOpenType" => (gdi_script_shape_open_type as *const ()).addr(),
        "ScriptPlace" => (gdi_script_place as *const ()).addr(),
        "ScriptPlaceOpenType" => (gdi_script_place_open_type as *const ()).addr(),
        "ScriptLayout" => (gdi_script_layout as *const ()).addr(),
        "ScriptTextOut" => (gdi_script_text_out as *const ()).addr(),
        "ScriptFreeCache" => (gdi_script_free_cache as *const ()).addr(),
        "ScriptGetFontProperties" => (gdi_script_get_font_properties as *const ()).addr(),
        "ScriptGetProperties" => (gdi_script_get_properties as *const ()).addr(),
        "ScriptBreak" => (gdi_script_break as *const ()).addr(),
        "ScriptGetLogicalWidths" => (gdi_script_get_logical_widths as *const ()).addr(),
        "ScriptCPtoX" => (gdi_script_cp_to_x as *const ()).addr(),
        "ScriptXtoCP" => (gdi_script_x_to_cp as *const ()).addr(),
        _ => return None,
    };
    Some(raw)
}
