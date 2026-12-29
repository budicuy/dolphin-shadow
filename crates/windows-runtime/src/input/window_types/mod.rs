// Copyright (c) budicuy by dolphin developer 2026
//! Tipe windowing Miri-pure (`RectLayout`, `WindowHandle`, dan `WindowRegistry`) untuk `USER32.dll`.

mod queue;
mod registry;
#[cfg(test)]
mod tests;

pub use queue::{KeyStateTable, MessageQueue, RawMouseEvent, RawMouseQueue};
pub use registry::{WindowClassRecord, WindowRecord, WindowRegistry};

/// Style window dasar `WS_POPUP`.
pub const WS_POPUP: u32 = 0x8000_0000;
/// Style window dengan title bar `WS_CAPTION`.
pub const WS_CAPTION: u32 = 0x00C0_0000;
/// Style window dengan bingkai resize `WS_THICKFRAME`.
pub const WS_THICKFRAME: u32 = 0x0004_0000;
/// Style window dengan border tipis `WS_BORDER`.
pub const WS_BORDER: u32 = 0x0080_0000;
/// Style window dialog frame `WS_DLGFRAME`.
pub const WS_DLGFRAME: u32 = 0x0040_0000;

/// Indeks `GetWindowLongW`/`SetWindowLongW` untuk `style`.
pub const GWL_STYLE: i32 = -16;
/// Indeks `GetWindowLongW`/`SetWindowLongW` untuk `ex_style`.
pub const GWL_EXSTYLE: i32 = -20;
/// Indeks `GetWindowLongPtr*` untuk `window_proc`.
pub const GWLP_WNDPROC: i32 = -4;
/// Indeks `GetWindowLongPtr*` untuk `instance`.
pub const GWLP_HINSTANCE: i32 = -6;
/// Indeks `GetWindowLongPtr*` untuk `control_id`.
pub const GWLP_ID: i32 = -12;
/// Indeks `GetWindowLongPtr*` untuk `user_data`.
pub const GWLP_USERDATA: i32 = -21;

/// Flag `PeekMessage*`: biarkan pesan di antrean (`PM_NOREMOVE`).
pub const PM_NOREMOVE: u32 = 0x0000;
/// Flag `PeekMessage*`: keluarkan pesan dari antrean (`PM_REMOVE`).
pub const PM_REMOVE: u32 = 0x0001;
/// Pesan kosong (`WM_NULL`).
pub const WM_NULL: u32 = 0x0000;
/// Pesan penghancuran jendela (`WM_DESTROY`).
pub const WM_DESTROY: u32 = 0x0002;
/// Pesan permintaan tutup jendela (`WM_CLOSE`).
pub const WM_CLOSE: u32 = 0x0010;
/// Pesan keluar loop pesan (`WM_QUIT`).
pub const WM_QUIT: u32 = 0x0012;
/// Pesan penekanan tombol (`WM_KEYDOWN`).
pub const WM_KEYDOWN: u32 = 0x0100;
/// Pesan pelepasan tombol (`WM_KEYUP`).
pub const WM_KEYUP: u32 = 0x0101;
/// Pesan karakter teks (`WM_CHAR`).
pub const WM_CHAR: u32 = 0x0102;
/// Pesan gerakan mouse (`WM_MOUSEMOVE`).
pub const WM_MOUSEMOVE: u32 = 0x0200;
/// Pesan klik kiri tekan (`WM_LBUTTONDOWN`).
pub const WM_LBUTTONDOWN: u32 = 0x0201;
/// Pesan klik kiri lepas (`WM_LBUTTONUP`).
pub const WM_LBUTTONUP: u32 = 0x0202;
/// Pesan klik kanan tekan (`WM_RBUTTONDOWN`).
pub const WM_RBUTTONDOWN: u32 = 0x0204;
/// Pesan klik kanan lepas (`WM_RBUTTONUP`).
pub const WM_RBUTTONUP: u32 = 0x0205;
/// Pesan gulir roda mouse vertikal (`WM_MOUSEWHEEL`).
pub const WM_MOUSEWHEEL: u32 = 0x020A;
/// Pesan gulir roda mouse horizontal (`WM_MOUSEHWHEEL`).
pub const WM_MOUSEHWHEEL: u32 = 0x020E;
/// Pesan input mentah (`WM_INPUT`).
pub const WM_INPUT: u32 = 0x00FF;
/// Tipe perangkat raw input mouse (`RIM_TYPEMOUSE`).
pub const RIM_TYPEMOUSE: u32 = 0;
/// Tipe perangkat raw input keyboard (`RIM_TYPEKEYBOARD`).
pub const RIM_TYPEKEYBOARD: u32 = 1;
/// Tipe perangkat raw input HID (`RIM_TYPEHID`).
pub const RIM_TYPEHID: u32 = 2;
/// Flag perpindahan mouse relatif pada `RAWMOUSE.usFlags` (`MOUSE_MOVE_RELATIVE`).
pub const MOUSE_MOVE_RELATIVE: u16 = 0x0000;


/// PointLayout - Representasi ABI `POINT` Windows (8 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PointLayout {
    /// Koordinat horizontal.
    pub x: i32,
    /// Koordinat vertikal.
    pub y: i32,
}

const _: () = assert!(core::mem::size_of::<PointLayout>() == 8);

/// MsgLayout - Representasi ABI `MSG` Windows x64 (48 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MsgLayout {
    /// Handle jendela tujuan (`HWND`).
    pub hwnd: u64,
    /// Kode pesan Win32 (`WM_*`).
    pub message: u32,
    /// Padding penyelarasan 64-bit.
    pub padding0: u32,
    /// Parameter pertama (`WPARAM`).
    pub w_param: u64,
    /// Parameter kedua (`LPARAM`).
    pub l_param: i64,
    /// Timestamp event (ms).
    pub time: u32,
    /// Koordinat kursor saat pesan dihasilkan.
    pub pt: PointLayout,
    /// Padding akhir ABI Windows x64 (48 byte).
    pub padding1: u32,
}

const _: () = assert!(core::mem::size_of::<MsgLayout>() == 48);
const _: () = assert!(core::mem::offset_of!(MsgLayout, message) == 8);
const _: () = assert!(core::mem::offset_of!(MsgLayout, w_param) == 16);
const _: () = assert!(core::mem::offset_of!(MsgLayout, l_param) == 24);
const _: () = assert!(core::mem::offset_of!(MsgLayout, time) == 32);
const _: () = assert!(core::mem::offset_of!(MsgLayout, pt) == 36);


/// WindowHandle - Newtype domain untuk `HWND` Windows 64-bit.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WindowHandle(pub u64);

const _: () = assert!(core::mem::size_of::<WindowHandle>() == 8);

/// RectLayout - Representasi ABI `RECT` Windows (16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RectLayout {
    /// Koordinat sisi kiri.
    pub left: i32,
    /// Koordinat sisi atas.
    pub top: i32,
    /// Koordinat sisi kanan (eksklusif).
    pub right: i32,
    /// Koordinat sisi bawah (eksklusif).
    pub bottom: i32,
}

const _: () = assert!(core::mem::size_of::<RectLayout>() == 16);
const _: () = assert!(core::mem::offset_of!(RectLayout, left) == 0);
const _: () = assert!(core::mem::offset_of!(RectLayout, top) == 4);
const _: () = assert!(core::mem::offset_of!(RectLayout, right) == 8);
const _: () = assert!(core::mem::offset_of!(RectLayout, bottom) == 12);

impl RectLayout {
    /// set_rect - Mengisi keempat tepi persegi panjang.
    ///
    /// # Parameters
    /// - `left`, `top`, `right`, `bottom`: Koordinat logis bertanda 32-bit.
    ///
    /// # Context
    /// Operasi `no_std` tanpa alokasi heap.
    pub fn set_rect(&mut self, left: i32, top: i32, right: i32, bottom: i32) {
        self.left = left;
        self.top = top;
        self.right = right;
        self.bottom = bottom;
    }

    /// offset_rect - Menggeser persegi panjang dengan aritmetika saturasi `i32`.
    ///
    /// # Parameters
    /// - `dx`: Pergeseran horizontal.
    /// - `dy`: Pergeseran vertikal.
    ///
    /// # Context
    /// Mencegah overflow/underflow ketika input berada di dekat batas `i32::MAX`/`i32::MIN`.
    pub fn offset_rect(&mut self, dx: i32, dy: i32) {
        self.left = self.left.saturating_add(dx);
        self.right = self.right.saturating_add(dx);
        self.top = self.top.saturating_add(dy);
        self.bottom = self.bottom.saturating_add(dy);
    }

    /// adjust_for_style - Memperluas client rect menjadi window rect sesuai style bingkai Win32.
    ///
    /// # Parameters
    /// - `style`: Bitmask `WS_*`.
    /// - `_ex_style`: Bitmask `WS_EX_*`.
    /// - `has_menu`: `true` jika jendela memiliki menu bar.
    ///
    /// # Context
    /// Memakai saturasi `i32` agar tidak terjadi panic pada koordinat ekstrem.
    pub fn adjust_for_style(&mut self, style: u32, _ex_style: u32, has_menu: bool) {
        let mut border_x = 0i32;
        let mut border_y = 0i32;
        let mut title_h = 0i32;
        if (style & WS_CAPTION) == WS_CAPTION {
            title_h = 31;
            border_x = 3;
            border_y = 3;
        } else if (style & WS_BORDER) != 0 || (style & WS_DLGFRAME) != 0 {
            border_x = 1;
            border_y = 1;
        }
        if (style & WS_THICKFRAME) != 0 {
            border_x = border_x.saturating_add(5);
            border_y = border_y.saturating_add(5);
        }
        if has_menu {
            title_h = title_h.saturating_add(20);
        }
        self.left = self.left.saturating_sub(border_x);
        self.right = self.right.saturating_add(border_x);
        self.top = self.top.saturating_sub(border_y.saturating_add(title_h));
        self.bottom = self.bottom.saturating_add(border_y);
    }
}

