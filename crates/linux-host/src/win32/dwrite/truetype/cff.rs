// Copyright (c) budicuy by dolphin developer 2026
//! Decoder CFF1 + Type 2 Charstring (`#![no_std]`) untuk font OpenType (`OTTO` / tabel `CFF `).

extern crate alloc;

use alloc::vec::Vec;

use smallvec::SmallVec;

use super::{ContourSegments, OutlineSegment};

const MAX_SUBR_DEPTH: usize = 10;
const MAX_CHARSTRING_OPS: usize = 4096;
const MAX_STACK: usize = 64;
const CUBIC_STEPS: usize = 8;

struct CffIndex<'a> {
    data: &'a [u8],
    count: usize,
    off_size: usize,
    offsets_start: usize,
    data_start: usize,
}

impl<'a> CffIndex<'a> {
    fn parse(data: &'a [u8], start: usize) -> Option<(Self, usize)> {
        let count_bytes = data.get(start..start.checked_add(2)?)?;
        let count = usize::from(u16::from_be_bytes([count_bytes[0], count_bytes[1]]));
        if count == 0 {
            let empty = Self {
                data,
                count: 0,
                off_size: 1,
                offsets_start: start + 2,
                data_start: start + 2,
            };
            return Some((empty, start + 2));
        }
        let off_size = usize::from(*data.get(start.checked_add(2)?)?);
        if !(1..=4).contains(&off_size) {
            return None;
        }
        let offsets_start = start.checked_add(3)?;
        let n_offsets = count.checked_add(1)?;
        let offsets_len = n_offsets.checked_mul(off_size)?;
        let offsets_end = offsets_start.checked_add(offsets_len)?;
        if offsets_end > data.len() {
            return None;
        }
        let data_start = offsets_end.checked_sub(1)?;
        let last_off = read_offset(data, offsets_start, off_size, count)?;
        let end = data_start.checked_add(last_off)?;
        if end > data.len() {
            return None;
        }
        Some((
            Self {
                data,
                count,
                off_size,
                offsets_start,
                data_start,
            },
            end,
        ))
    }

    fn get(&self, index: usize) -> Option<&'a [u8]> {
        if index >= self.count {
            return None;
        }
        let s = read_offset(self.data, self.offsets_start, self.off_size, index)?;
        let e = read_offset(self.data, self.offsets_start, self.off_size, index + 1)?;
        if s > e {
            return None;
        }
        let abs_s = self.data_start.checked_add(s)?;
        let abs_e = self.data_start.checked_add(e)?;
        self.data.get(abs_s..abs_e)
    }

    fn bias(&self) -> i32 {
        if self.count < 1240 {
            107
        } else if self.count < 33900 {
            1131
        } else {
            32768
        }
    }
}

fn read_offset(data: &[u8], base: usize, off_size: usize, idx: usize) -> Option<usize> {
    let p = base.checked_add(idx.checked_mul(off_size)?)?;
    let bytes = data.get(p..p.checked_add(off_size)?)?;
    let mut val = 0usize;
    for &b in bytes {
        val = (val << 8) | usize::from(b);
    }
    Some(val)
}

#[derive(Default)]
struct TopDictInfo {
    charstrings_off: Option<usize>,
    private_size: usize,
    private_off: usize,
}

fn parse_top_dict(buf: &[u8]) -> TopDictInfo {
    let mut info = TopDictInfo::default();
    let mut stack: SmallVec<[i32; 64]> = SmallVec::new();
    let mut i = 0usize;
    while i < buf.len() {
        let b = buf[i];
        if b <= 21 {
            if b == 12 {
                i = i.saturating_add(2);
            } else {
                match b {
                    17 => {
                        if let Some(&v) = stack.last() {
                            info.charstrings_off = usize::try_from(v).ok();
                        }
                    }
                    18 if stack.len() >= 2 => {
                        info.private_size = usize::try_from(stack[0]).unwrap_or(0);
                        info.private_off = usize::try_from(stack[1]).unwrap_or(0);
                    }
                    _ => {}
                }
                i = i.saturating_add(1);
            }
            stack.clear();
        } else if b == 28 && i + 2 < buf.len() {
            let v = i16::from_be_bytes([buf[i + 1], buf[i + 2]]);
            stack.push(i32::from(v));
            i += 3;
        } else if b == 29 && i + 4 < buf.len() {
            let v = i32::from_be_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]]);
            stack.push(v);
            i += 5;
        } else if b == 30 {
            i += 1;
            while i < buf.len() {
                let nb = buf[i];
                i += 1;
                if (nb & 0xF0) == 0xF0 || (nb & 0x0F) == 0x0F {
                    break;
                }
            }
            stack.push(0);
        } else if (32..=246).contains(&b) {
            stack.push(i32::from(b) - 139);
            i += 1;
        } else if (247..=250).contains(&b) && i + 1 < buf.len() {
            stack.push((i32::from(b) - 247) * 256 + i32::from(buf[i + 1]) + 108);
            i += 2;
        } else if (251..=254).contains(&b) && i + 1 < buf.len() {
            stack.push(-(i32::from(b) - 251) * 256 - i32::from(buf[i + 1]) - 108);
            i += 2;
        } else {
            i += 1;
        }
    }
    info
}

fn parse_private_subrs_off(buf: &[u8]) -> Option<usize> {
    let mut stack: SmallVec<[i32; 64]> = SmallVec::new();
    let mut i = 0usize;
    let mut subrs_off = None;
    while i < buf.len() {
        let b = buf[i];
        if b <= 21 {
            if b == 12 {
                i = i.saturating_add(2);
            } else {
                if b == 19
                    && let Some(&v) = stack.last()
                {
                    subrs_off = usize::try_from(v).ok();
                }
                i = i.saturating_add(1);
            }
            stack.clear();
        } else if b == 28 && i + 2 < buf.len() {
            stack.push(i32::from(i16::from_be_bytes([buf[i + 1], buf[i + 2]])));
            i += 3;
        } else if b == 29 && i + 4 < buf.len() {
            stack.push(i32::from_be_bytes([
                buf[i + 1],
                buf[i + 2],
                buf[i + 3],
                buf[i + 4],
            ]));
            i += 5;
        } else if b == 30 {
            i += 1;
            while i < buf.len() {
                let nb = buf[i];
                i += 1;
                if (nb & 0xF0) == 0xF0 || (nb & 0x0F) == 0x0F {
                    break;
                }
            }
            stack.push(0);
        } else if (32..=246).contains(&b) {
            stack.push(i32::from(b) - 139);
            i += 1;
        } else if (247..=250).contains(&b) && i + 1 < buf.len() {
            stack.push((i32::from(b) - 247) * 256 + i32::from(buf[i + 1]) + 108);
            i += 2;
        } else if (251..=254).contains(&b) && i + 1 < buf.len() {
            stack.push(-(i32::from(b) - 251) * 256 - i32::from(buf[i + 1]) - 108);
            i += 2;
        } else {
            i += 1;
        }
    }
    subrs_off
}

struct Type2State<'a> {
    gsubrs: &'a CffIndex<'a>,
    lsubrs: Option<&'a CffIndex<'a>>,
    stack: SmallVec<[f32; 64]>,
    cur_x: f32,
    cur_y: f32,
    start_x: f32,
    start_y: f32,
    in_contour: bool,
    seen_width: bool,
    num_stems: usize,
    ops_remaining: usize,
    current_contour: ContourSegments,
    contours: Vec<ContourSegments>,
}

impl<'a> Type2State<'a> {
    fn consume_width_if_needed(&mut self, is_odd_expected: bool) {
        if !self.seen_width {
            let has_width = if is_odd_expected {
                self.stack.len() % 2 == 1
            } else {
                self.stack.len().is_multiple_of(2) && !self.stack.is_empty()
            };
            if has_width {
                let _ = self.stack.remove(0);
            }
            self.seen_width = true;
        }
    }

    fn close_contour(&mut self) {
        if !self.in_contour {
            return;
        }
        let dx = self.start_x - self.cur_x;
        let dy = self.start_y - self.cur_y;
        if dx * dx + dy * dy > 1e-4 {
            self.current_contour.push(OutlineSegment::Line {
                x0: self.cur_x,
                y0: self.cur_y,
                x1: self.start_x,
                y1: self.start_y,
            });
        }
        if !self.current_contour.is_empty() {
            let segs = core::mem::take(&mut self.current_contour);
            self.contours.push(segs);
        }
        self.in_contour = false;
    }

    fn move_to(&mut self, dx: f32, dy: f32) {
        self.close_contour();
        self.cur_x += dx;
        self.cur_y += dy;
        self.start_x = self.cur_x;
        self.start_y = self.cur_y;
        self.in_contour = true;
    }

    fn line_to(&mut self, dx: f32, dy: f32) {
        let nx = self.cur_x + dx;
        let ny = self.cur_y + dy;
        self.current_contour.push(OutlineSegment::Line {
            x0: self.cur_x,
            y0: self.cur_y,
            x1: nx,
            y1: ny,
        });
        self.cur_x = nx;
        self.cur_y = ny;
    }

    fn cubic_to(&mut self, dx1: f32, dy1: f32, dx2: f32, dy2: f32, dx3: f32, dy3: f32) {
        let p0x = self.cur_x;
        let p0y = self.cur_y;
        let p1x = p0x + dx1;
        let p1y = p0y + dy1;
        let p2x = p1x + dx2;
        let p2y = p1y + dy2;
        let p3x = p2x + dx3;
        let p3y = p2y + dy3;

        let mut prev_x = p0x;
        let mut prev_y = p0y;
        for step in 1..=CUBIC_STEPS {
            let t = (step as f32) / (CUBIC_STEPS as f32);
            let mt = 1.0 - t;
            let nx = mt * mt * mt * p0x
                + 3.0 * mt * mt * t * p1x
                + 3.0 * mt * t * t * p2x
                + t * t * t * p3x;
            let ny = mt * mt * mt * p0y
                + 3.0 * mt * mt * t * p1y
                + 3.0 * mt * t * t * p2y
                + t * t * t * p3y;
            self.current_contour.push(OutlineSegment::Line {
                x0: prev_x,
                y0: prev_y,
                x1: nx,
                y1: ny,
            });
            prev_x = nx;
            prev_y = ny;
        }
        self.cur_x = p3x;
        self.cur_y = p3y;
    }

    fn run(&mut self, program: &[u8], depth: usize) -> bool {
        if depth > MAX_SUBR_DEPTH {
            return false;
        }
        let mut i = 0usize;
        while i < program.len() {
            if self.ops_remaining == 0 {
                return false;
            }
            self.ops_remaining -= 1;
            let b = program[i];
            if (32..=246).contains(&b) {
                if self.stack.len() < MAX_STACK {
                    self.stack.push((i32::from(b) - 139) as f32);
                }
                i += 1;
            } else if (247..=250).contains(&b) {
                let Some(&b1) = program.get(i + 1) else {
                    break;
                };
                if self.stack.len() < MAX_STACK {
                    self.stack
                        .push(((i32::from(b) - 247) * 256 + i32::from(b1) + 108) as f32);
                }
                i += 2;
            } else if (251..=254).contains(&b) {
                let Some(&b1) = program.get(i + 1) else {
                    break;
                };
                if self.stack.len() < MAX_STACK {
                    self.stack
                        .push((-(i32::from(b) - 251) * 256 - i32::from(b1) - 108) as f32);
                }
                i += 2;
            } else if b == 28 {
                let Some(bs) = program.get(i + 1..i + 3) else {
                    break;
                };
                if self.stack.len() < MAX_STACK {
                    self.stack
                        .push(f32::from(i16::from_be_bytes([bs[0], bs[1]])));
                }
                i += 3;
            } else if b == 255 {
                let Some(bs) = program.get(i + 1..i + 5) else {
                    break;
                };
                if self.stack.len() < MAX_STACK {
                    let fixed = i32::from_be_bytes([bs[0], bs[1], bs[2], bs[3]]);
                    self.stack.push((fixed as f32) / 65536.0);
                }
                i += 5;
            } else if b == 12 {
                let Some(&op2) = program.get(i + 1) else {
                    break;
                };
                i += 2;
                match op2 {
                    34 if self.stack.len() >= 7 => {
                        let a = &self.stack;
                        let (dx1, dx2, dy2, dx3, dx4, dx5, dx6) =
                            (a[0], a[1], a[2], a[3], a[4], a[5], a[6]);
                        self.cubic_to(dx1, 0.0, dx2, dy2, dx3, 0.0);
                        self.cubic_to(dx4, 0.0, dx5, -dy2, dx6, 0.0);
                    }
                    35 if self.stack.len() >= 13 => {
                        let s = self.stack.clone();
                        self.cubic_to(s[0], s[1], s[2], s[3], s[4], s[5]);
                        self.cubic_to(s[6], s[7], s[8], s[9], s[10], s[11]);
                    }
                    36 if self.stack.len() >= 9 => {
                        let s = self.stack.clone();
                        let dy1 = s[1];
                        let dy2 = s[3];
                        let dy5 = s[7];
                        self.cubic_to(s[0], dy1, s[2], dy2, s[4], 0.0);
                        self.cubic_to(s[5], 0.0, s[6], dy5, s[8], -(dy1 + dy2 + dy5));
                    }
                    37 if self.stack.len() >= 11 => {
                        let s = self.stack.clone();
                        let dx = s[0] + s[2] + s[4] + s[6] + s[8];
                        let dy = s[1] + s[3] + s[5] + s[7] + s[9];
                        self.cubic_to(s[0], s[1], s[2], s[3], s[4], s[5]);
                        let (dx6, dy6) = if dx.abs() > dy.abs() {
                            (s[10], -dy)
                        } else {
                            (-dx, s[10])
                        };
                        self.cubic_to(s[6], s[7], s[8], s[9], dx6, dy6);
                    }
                    _ => {}
                }
                self.stack.clear();
            } else {
                i += 1;
                match b {
                    1 | 3 | 18 | 23 => {
                        self.consume_width_if_needed(true);
                        self.num_stems = self.num_stems.saturating_add(self.stack.len() / 2);
                        self.stack.clear();
                    }
                    19 | 20 => {
                        self.consume_width_if_needed(true);
                        self.num_stems = self.num_stems.saturating_add(self.stack.len() / 2);
                        self.stack.clear();
                        let mask_bytes = self.num_stems.div_ceil(8);
                        i = i.saturating_add(mask_bytes);
                    }
                    21 => {
                        self.consume_width_if_needed(true);
                        if self.stack.len() >= 2 {
                            let dx = self.stack[0];
                            let dy = self.stack[1];
                            self.move_to(dx, dy);
                        }
                        self.stack.clear();
                    }
                    22 => {
                        self.consume_width_if_needed(false);
                        if let Some(&dx) = self.stack.first() {
                            self.move_to(dx, 0.0);
                        }
                        self.stack.clear();
                    }
                    4 => {
                        self.consume_width_if_needed(false);
                        if let Some(&dy) = self.stack.first() {
                            self.move_to(0.0, dy);
                        }
                        self.stack.clear();
                    }
                    5 => {
                        let mut k = 0;
                        while k + 1 < self.stack.len() {
                            self.line_to(self.stack[k], self.stack[k + 1]);
                            k += 2;
                        }
                        self.stack.clear();
                    }
                    6 | 7 => {
                        let mut horiz = b == 6;
                        for &d in &self.stack.clone() {
                            if horiz {
                                self.line_to(d, 0.0);
                            } else {
                                self.line_to(0.0, d);
                            }
                            horiz = !horiz;
                        }
                        self.stack.clear();
                    }
                    8 => {
                        let mut k = 0;
                        while k + 5 < self.stack.len() {
                            let (a, b1, c, d, e, f) = (
                                self.stack[k],
                                self.stack[k + 1],
                                self.stack[k + 2],
                                self.stack[k + 3],
                                self.stack[k + 4],
                                self.stack[k + 5],
                            );
                            self.cubic_to(a, b1, c, d, e, f);
                            k += 6;
                        }
                        self.stack.clear();
                    }
                    24 => {
                        let mut k = 0;
                        while k + 7 < self.stack.len() {
                            let (a, b1, c, d, e, f) = (
                                self.stack[k],
                                self.stack[k + 1],
                                self.stack[k + 2],
                                self.stack[k + 3],
                                self.stack[k + 4],
                                self.stack[k + 5],
                            );
                            self.cubic_to(a, b1, c, d, e, f);
                            k += 6;
                        }
                        if k + 1 < self.stack.len() {
                            self.line_to(self.stack[k], self.stack[k + 1]);
                        }
                        self.stack.clear();
                    }
                    25 => {
                        let mut k = 0;
                        while k + 7 < self.stack.len() {
                            self.line_to(self.stack[k], self.stack[k + 1]);
                            k += 2;
                        }
                        if k + 5 < self.stack.len() {
                            let (a, b1, c, d, e, f) = (
                                self.stack[k],
                                self.stack[k + 1],
                                self.stack[k + 2],
                                self.stack[k + 3],
                                self.stack[k + 4],
                                self.stack[k + 5],
                            );
                            self.cubic_to(a, b1, c, d, e, f);
                        }
                        self.stack.clear();
                    }
                    26 => {
                        let mut k = 0;
                        let mut dx1 = if self.stack.len() % 4 == 1 {
                            k = 1;
                            self.stack[0]
                        } else {
                            0.0
                        };
                        while k + 3 < self.stack.len() {
                            let (dy1, dx2, dy2, dy3) = (
                                self.stack[k],
                                self.stack[k + 1],
                                self.stack[k + 2],
                                self.stack[k + 3],
                            );
                            self.cubic_to(dx1, dy1, dx2, dy2, 0.0, dy3);
                            dx1 = 0.0;
                            k += 4;
                        }
                        self.stack.clear();
                    }
                    27 => {
                        let mut k = 0;
                        let mut dy1 = if self.stack.len() % 4 == 1 {
                            k = 1;
                            self.stack[0]
                        } else {
                            0.0
                        };
                        while k + 3 < self.stack.len() {
                            let (dx1, dx2, dy2, dx3) = (
                                self.stack[k],
                                self.stack[k + 1],
                                self.stack[k + 2],
                                self.stack[k + 3],
                            );
                            self.cubic_to(dx1, dy1, dx2, dy2, dx3, 0.0);
                            dy1 = 0.0;
                            k += 4;
                        }
                        self.stack.clear();
                    }
                    30 | 31 => {
                        let mut horiz = b == 31;
                        let mut k = 0;
                        while k + 3 < self.stack.len() {
                            let rem = self.stack.len() - k;
                            let extra = if rem == 5 { self.stack[k + 4] } else { 0.0 };
                            if horiz {
                                let (dx1, dx2, dy2, dy3) = (
                                    self.stack[k],
                                    self.stack[k + 1],
                                    self.stack[k + 2],
                                    self.stack[k + 3],
                                );
                                self.cubic_to(dx1, 0.0, dx2, dy2, extra, dy3);
                            } else {
                                let (dy1, dx2, dy2, dx3) = (
                                    self.stack[k],
                                    self.stack[k + 1],
                                    self.stack[k + 2],
                                    self.stack[k + 3],
                                );
                                self.cubic_to(0.0, dy1, dx2, dy2, dx3, extra);
                            }
                            horiz = !horiz;
                            k += if rem == 5 { 5 } else { 4 };
                        }
                        self.stack.clear();
                    }
                    10 => {
                        if let Some(subr_num_f) = self.stack.pop()
                            && let Some(lsubrs) = self.lsubrs
                        {
                            let idx = subr_num_f as i32 + lsubrs.bias();
                            if let Ok(u) = usize::try_from(idx)
                                && let Some(subr) = lsubrs.get(u)
                                && !self.run(subr, depth + 1)
                            {
                                return false;
                            }
                        }
                    }
                    29 => {
                        if let Some(subr_num_f) = self.stack.pop() {
                            let idx = subr_num_f as i32 + self.gsubrs.bias();
                            if let Ok(u) = usize::try_from(idx)
                                && let Some(subr) = self.gsubrs.get(u)
                                && !self.run(subr, depth + 1)
                            {
                                return false;
                            }
                        }
                    }
                    11 => return true,
                    14 => {
                        self.close_contour();
                        return false;
                    }
                    _ => self.stack.clear(),
                }
            }
        }
        true
    }
}

/// decode_cff_glyph_contours - Mendekode kontur glyph dari tabel OpenType `CFF ` (Type 2 charstring).
pub(super) fn decode_cff_glyph_contours(cff: &[u8], glyph_id: u16) -> Vec<ContourSegments> {
    if cff.len() < 4 || cff[0] != 1 {
        return Vec::new();
    }
    let hdr_size = usize::from(cff[2]);
    let Some((_, after_name)) = CffIndex::parse(cff, hdr_size) else {
        return Vec::new();
    };
    let Some((top_idx, after_top)) = CffIndex::parse(cff, after_name) else {
        return Vec::new();
    };
    let Some(top_bytes) = top_idx.get(0) else {
        return Vec::new();
    };
    let Some((_, after_str)) = CffIndex::parse(cff, after_top) else {
        return Vec::new();
    };
    let Some((gsubrs, _)) = CffIndex::parse(cff, after_str) else {
        return Vec::new();
    };
    let td = parse_top_dict(top_bytes);
    let Some(cs_off) = td.charstrings_off else {
        return Vec::new();
    };
    let Some((charstrings, _)) = CffIndex::parse(cff, cs_off) else {
        return Vec::new();
    };
    let Some(program) = charstrings.get(usize::from(glyph_id)) else {
        return Vec::new();
    };
    let lsubrs_opt = if td.private_size > 0
        && let Some(priv_bytes) = cff.get(td.private_off..td.private_off.saturating_add(td.private_size))
        && let Some(subr_rel) = parse_private_subrs_off(priv_bytes)
        && let Some((ls, _)) = CffIndex::parse(cff, td.private_off.saturating_add(subr_rel))
    {
        Some(ls)
    } else {
        None
    };

    let mut state = Type2State {
        gsubrs: &gsubrs,
        lsubrs: lsubrs_opt.as_ref(),
        stack: SmallVec::new(),
        cur_x: 0.0,
        cur_y: 0.0,
        start_x: 0.0,
        start_y: 0.0,
        in_contour: false,
        seen_width: false,
        num_stems: 0,
        ops_remaining: MAX_CHARSTRING_OPS,
        current_contour: ContourSegments::new(),
        contours: Vec::new(),
    };
    let _ = state.run(program, 0);
    state.close_contour();
    state.contours
}
