// Copyright (c) budicuy by dolphin developer 2026
//! Tipe windowing Miri-pure (`RectLayout`, `WindowHandle`, dan `WindowRegistry`) untuk `USER32.dll`.

use smallvec::SmallVec;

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

/// RawMouseEvent - Satu event delta perpindahan mouse relatif dari Wayland.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawMouseEvent {
    /// Delta horizontal relatif (unit logis pixel).
    pub dx: i32,
    /// Delta vertikal relatif (unit logis pixel).
    pub dy: i32,
    /// Timestamp event compositor (ms).
    pub time_ms: u32,
}

/// RawMouseQueue - Antrean FIFO inline-first untuk event `WM_INPUT` mouse relatif.
#[derive(Clone, Debug, Default)]
pub struct RawMouseQueue {
    items: SmallVec<[RawMouseEvent; 64]>,
}

impl RawMouseQueue {
    /// new - Membuat antrean raw mouse kosong tanpa alokasi heap hingga 64 event.
    pub fn new() -> Self {
        Self {
            items: SmallVec::new(),
        }
    }

    /// push - Menambahkan satu delta relatif ke ekor antrean.
    pub fn push(&mut self, event: RawMouseEvent) {
        self.items.push(event);
    }

    /// pop_front - Mengambil satu event delta terlama jika ada.
    pub fn pop_front(&mut self) -> Option<RawMouseEvent> {
        if self.items.is_empty() {
            None
        } else {
            Some(self.items.remove(0))
        }
    }

    /// is_empty - `true` jika tidak ada delta menunggu.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// drain_accumulated - Mengosongkan antrean dan menjumlahkan seluruh `(dx, dy)` dengan saturasi `i32`.
    pub fn drain_accumulated(&mut self) -> Option<(i32, i32)> {
        if self.items.is_empty() {
            return None;
        }
        let mut total_dx = 0i32;
        let mut total_dy = 0i32;
        for ev in self.items.drain(..) {
            total_dx = total_dx.saturating_add(ev.dx);
            total_dy = total_dy.saturating_add(ev.dy);
        }
        Some((total_dx, total_dy))
    }
}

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

/// MessageQueue - Antrean pesan FIFO inline-first per thread (`SmallVec<[MsgLayout; 64]>`).
#[derive(Clone, Debug, Default)]
pub struct MessageQueue {
    items: SmallVec<[MsgLayout; 64]>,
}

impl MessageQueue {
    /// new - Membuat antrean pesan kosong (tanpa alokasi heap hingga 64 pesan).
    pub fn new() -> Self {
        Self {
            items: SmallVec::new(),
        }
    }

    /// push - Menambahkan satu pesan ke ekor antrean.
    pub fn push(&mut self, msg: MsgLayout) {
        self.items.push(msg);
    }

    /// push_or_coalesce_mousemove - Menggabungkan `WM_MOUSEMOVE` di ekor bila `(hwnd, w_param)` identik
    /// sambil melompati hanya `WM_INPUT` yang terselip, tanpa pernah melompati batas pesan
    /// tombol, roda, atau keyboard.
    pub fn push_or_coalesce_mousemove(&mut self, msg: MsgLayout) {
        if msg.message == WM_MOUSEMOVE {
            for item in self.items.iter_mut().rev() {
                if item.message == WM_INPUT {
                    continue;
                }
                if item.message == WM_MOUSEMOVE
                    && item.hwnd == msg.hwnd
                    && item.w_param == msg.w_param
                {
                    item.l_param = msg.l_param;
                    item.time = msg.time;
                    item.pt = msg.pt;
                    return;
                }
                break;
            }
        }
        self.items.push(msg);
    }

    /// len - Jumlah pesan yang sedang menunggu di antrean.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// is_empty - `true` jika tidak ada pesan menunggu.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// peek - Mencari pesan pertama yang cocok dengan filter `(hwnd, msg_min, msg_max)`.
    pub fn peek(
        &mut self,
        hwnd_filter: u64,
        msg_min: u32,
        msg_max: u32,
        remove_flags: u32,
    ) -> Option<MsgLayout> {
        let pos = self.items.iter().position(|msg| {
            let hwnd_ok = hwnd_filter == 0 || msg.hwnd == hwnd_filter;
            let range_ok = (msg_min == 0 && msg_max == 0)
                || (msg.message >= msg_min && msg.message <= msg_max);
            hwnd_ok && range_ok
        })?;
        if (remove_flags & PM_REMOVE) != 0 {
            Some(self.items.remove(pos))
        } else {
            self.items.get(pos).copied()
        }
    }
}

/// KeyStateTable - Pelacak status tekan dan toggle 256 tombol virtual-key Win32.
#[derive(Clone, Debug)]
pub struct KeyStateTable {
    down: [bool; 256],
    toggled: [bool; 256],
}

impl Default for KeyStateTable {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyStateTable {
    /// new - Membuat tabel status tombol dengan seluruh tombol dilepas.
    pub const fn new() -> Self {
        Self {
            down: [false; 256],
            toggled: [false; 256],
        }
    }

    /// set_key - Memperbarui status tekan untuk virtual-key `vk` (`0..256`).
    pub fn set_key(&mut self, vk: u8, pressed: bool) {
        let idx = usize::from(vk);
        if pressed && !self.down[idx] {
            self.toggled[idx] = !self.toggled[idx];
        }
        self.down[idx] = pressed;
    }

    /// async_key_state - Nilai kembalian `GetAsyncKeyState(vk)`.
    pub fn async_key_state(&self, vk: u8) -> i16 {
        let idx = usize::from(vk);
        if self.down[idx] {
            // Bit 15 = sedang ditekan, bit 0 = ditekan sejak query terakhir.
            i16::from_ne_bytes(0x8001u16.to_ne_bytes())
        } else {
            0
        }
    }

    /// key_state - Nilai kembalian `GetKeyState(vk)`.
    pub fn key_state(&self, vk: u8) -> i16 {
        let idx = usize::from(vk);
        let mut bits = 0u16;
        if self.down[idx] {
            bits |= 0x8000;
        }
        if self.toggled[idx] {
            bits |= 0x0001;
        }
        i16::from_ne_bytes(bits.to_ne_bytes())
    }
}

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

/// WindowClassRecord - Catatan kelas jendela hasil `RegisterClassExW`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowClassRecord {
    /// Nama kelas UTF-16LE (tanpa null terminator).
    pub class_name: SmallVec<[u16; 64]>,
    /// Alamat callback `WNDPROC` guest.
    pub window_proc: u64,
    /// Handle modul `HINSTANCE` pemilik kelas.
    pub instance: u64,
    /// Bitmask style kelas (`CS_*`).
    pub style: u32,
    /// Ukuran extra byte per kelas.
    pub cls_extra: i32,
    /// Ukuran extra byte per jendela.
    pub wnd_extra: i32,
}

/// WindowRecord - Catatan satu jendela Win32 beserta tautan objek native compositor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowRecord {
    /// Handle `HWND` unik.
    pub hwnd: WindowHandle,
    /// Nama kelas UTF-16LE.
    pub class_name: SmallVec<[u16; 64]>,
    /// Judul jendela UTF-16LE.
    pub title: SmallVec<[u16; 64]>,
    /// Bitmask `WS_*`.
    pub style: u32,
    /// Bitmask `WS_EX_*`.
    pub ex_style: u32,
    /// Persegi panjang jendela penuh.
    pub window_rect: RectLayout,
    /// Persegi panjang area klien.
    pub client_rect: RectLayout,
    /// Alamat callback `WNDPROC`.
    pub window_proc: u64,
    /// Slot `GWLP_USERDATA`.
    pub user_data: u64,
    /// Handle modul `HINSTANCE`.
    pub instance: u64,
    /// ID/pointer opaque objek native (Wayland window).
    pub native_handle: u64,
    /// Penanda jendela masih aktif dan belum dihancurkan.
    pub alive: bool,
}

/// WindowRegistry - Tabel inline-first penyimpanan kelas dan jendela aktif `USER32.dll`.
#[derive(Clone, Debug, Default)]
pub struct WindowRegistry {
    next_hwnd: u64,
    classes: SmallVec<[WindowClassRecord; 16]>,
    windows: SmallVec<[WindowRecord; 16]>,
    foreground: Option<WindowHandle>,
}

impl WindowRegistry {
    /// new - Membuat `WindowRegistry` kosong dengan generator `HWND` awal `0x10010`.
    ///
    /// # Returns
    /// Instance `WindowRegistry` siap pakai.
    ///
    /// # Context
    /// Operasi `no_std` tanpa alokasi heap untuk hingga 16 kelas dan 16 jendela.
    pub fn new() -> Self {
        Self {
            next_hwnd: 0x0001_0010,
            classes: SmallVec::new(),
            windows: SmallVec::new(),
            foreground: None,
        }
    }

    fn eq_utf16_ascii_ci(a: &[u16], b: &[u16]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        a.iter().zip(b.iter()).all(|(&lhs, &rhs)| {
            let l = if (b'A' as u16..=b'Z' as u16).contains(&lhs) {
                lhs + 32
            } else {
                lhs
            };
            let r = if (b'A' as u16..=b'Z' as u16).contains(&rhs) {
                rhs + 32
            } else {
                rhs
            };
            l == r
        })
    }

    /// register_class - Mendaftarkan atau memperbarui kelas jendela baru.
    ///
    /// # Parameters
    /// - `record`: Metadata kelas jendela.
    ///
    /// # Returns
    /// Atom 16-bit non-nol sebagai penanda kelas terdaftar.
    ///
    /// # Context
    /// Perbandingan nama kelas tidak sensitif huruf besar/kecil ASCII.
    pub fn register_class(&mut self, record: WindowClassRecord) -> u16 {
        if let Some((idx, existing)) = self
            .classes
            .iter_mut()
            .enumerate()
            .find(|(_, entry)| Self::eq_utf16_ascii_ci(&entry.class_name, &record.class_name))
        {
            *existing = record;
            return u16::try_from(idx.saturating_add(1)).unwrap_or(1);
        }
        self.classes.push(record);
        u16::try_from(self.classes.len()).unwrap_or(u16::MAX)
    }

    /// find_class - Mencari kelas jendela berdasarkan nama UTF-16LE.
    ///
    /// # Parameters
    /// - `name`: Nama kelas tanpa null terminator.
    ///
    /// # Returns
    /// `Some(&WindowClassRecord)` jika terdaftar.
    pub fn find_class(&self, name: &[u16]) -> Option<&WindowClassRecord> {
        self.classes
            .iter()
            .find(|entry| Self::eq_utf16_ascii_ci(&entry.class_name, name))
    }

    /// find_class_by_atom - Mencari kelas jendela berdasarkan atom 16-bit hasil `RegisterClassExW`.
    ///
    /// # Parameters
    /// - `atom`: Nilai atom 1-based (`1..=classes.len()`).
    ///
    /// # Returns
    /// `Some(&WindowClassRecord)` jika atom valid dan terdaftar.
    pub fn find_class_by_atom(&self, atom: u16) -> Option<&WindowClassRecord> {
        if atom == 0 {
            return None;
        }
        let idx = usize::from(atom).checked_sub(1)?;
        self.classes.get(idx)
    }

    /// create_window - Membuat entri jendela baru bila kelasnya sudah terdaftar.
    ///
    /// # Parameters
    /// - `class_name`: Nama kelas yang telah didaftarkan.
    /// - `title`: Judul jendela UTF-16LE.
    /// - `style`, `ex_style`: Bitmask style Win32.
    /// - `window_rect`, `client_rect`: Geometri awal.
    /// - `instance`: Handle modul pemilik.
    /// - `native_handle`: Pointer/ID native compositor.
    ///
    /// # Returns
    /// `Some(WindowHandle)` bila sukses, atau `None` jika kelas belum terdaftar.
    pub fn create_window(
        &mut self,
        class_name: &[u16],
        title: &[u16],
        style: u32,
        ex_style: u32,
        window_rect: RectLayout,
        client_rect: RectLayout,
        instance: u64,
        native_handle: u64,
    ) -> Option<WindowHandle> {
        let class = self.find_class(class_name)?;
        let wnd_proc = class.window_proc;
        let hwnd = WindowHandle(self.next_hwnd);
        self.next_hwnd = self.next_hwnd.saturating_add(0x10);
        let record = WindowRecord {
            hwnd,
            class_name: SmallVec::from_slice(class_name),
            title: SmallVec::from_slice(title),
            style,
            ex_style,
            window_rect,
            client_rect,
            window_proc: wnd_proc,
            user_data: 0,
            instance,
            native_handle,
            alive: true,
        };
        self.windows.push(record);
        self.foreground = Some(hwnd);
        Some(hwnd)
    }

    /// destroy_window - Menandai jendela mati dan mengembalikan `native_handle` sekali saja.
    ///
    /// # Parameters
    /// - `hwnd`: Handle jendela target.
    ///
    /// # Returns
    /// `Some(native_handle)` bila jendela sebelumnya hidup, selain itu `None`.
    pub fn destroy_window(&mut self, hwnd: WindowHandle) -> Option<u64> {
        if hwnd.0 == 0 {
            return None;
        }
        let rec = self
            .windows
            .iter_mut()
            .find(|entry| entry.hwnd == hwnd && entry.alive)?;
        rec.alive = false;
        let native = rec.native_handle;
        rec.native_handle = 0;
        if self.foreground == Some(hwnd) {
            self.foreground = self
                .windows
                .iter()
                .rev()
                .find(|entry| entry.alive)
                .map(|entry| entry.hwnd);
        }
        Some(native)
    }

    /// get - Mengambil referensi immutable jendela yang masih hidup.
    ///
    /// # Parameters
    /// - `hwnd`: Handle jendela target.
    ///
    /// # Returns
    /// `Some(&WindowRecord)` bila ditemukan dan masih hidup.
    pub fn get(&self, hwnd: WindowHandle) -> Option<&WindowRecord> {
        if hwnd.0 == 0 {
            return None;
        }
        self.windows
            .iter()
            .find(|entry| entry.hwnd == hwnd && entry.alive)
    }

    /// get_mut - Mengambil referensi mutable jendela yang masih hidup.
    ///
    /// # Parameters
    /// - `hwnd`: Handle jendela target.
    ///
    /// # Returns
    /// `Some(&mut WindowRecord)` bila ditemukan dan masih hidup.
    pub fn get_mut(&mut self, hwnd: WindowHandle) -> Option<&mut WindowRecord> {
        if hwnd.0 == 0 {
            return None;
        }
        self.windows
            .iter_mut()
            .find(|entry| entry.hwnd == hwnd && entry.alive)
    }

    /// is_window - Memeriksa apakah `hwnd` merujuk jendela aktif yang masih hidup.
    ///
    /// # Parameters
    /// - `hwnd`: Handle jendela yang diuji.
    ///
    /// # Returns
    /// `true` hanya jika jendela terdaftar dan belum dihancurkan.
    pub fn is_window(&self, hwnd: WindowHandle) -> bool {
        self.get(hwnd).is_some()
    }

    /// foreground_window - Mengembalikan jendela aktif terdepan jika ada.
    ///
    /// # Returns
    /// `Some(WindowHandle)` milik foreground window yang masih hidup.
    pub fn foreground_window(&self) -> Option<WindowHandle> {
        self.foreground.filter(|&hwnd| self.is_window(hwnd))
    }

    /// set_window_rect - Memperbarui geometri jendela dan client rect dari ukuran baru.
    ///
    /// # Parameters
    /// - `hwnd`: Handle jendela target.
    /// - `x`, `y`: Posisi kiri-atas baru.
    /// - `width`, `height`: Lebar dan tinggi baru (di-clamp minimal `1` jika negatif).
    ///
    /// # Returns
    /// `true` bila jendela hidup dan berhasil diperbarui.
    pub fn set_window_rect(
        &mut self,
        hwnd: WindowHandle,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
    ) -> bool {
        let Some(rec) = self.get_mut(hwnd) else {
            return false;
        };
        let w = width.max(0);
        let h = height.max(0);
        rec.window_rect = RectLayout {
            left: x,
            top: y,
            right: x.saturating_add(w),
            bottom: y.saturating_add(h),
        };
        rec.client_rect = RectLayout {
            left: 0,
            top: 0,
            right: w,
            bottom: h,
        };
        true
    }

    /// get_window_long - Membaca slot properti jendela (`GWL_*` / `GWLP_*`).
    ///
    /// # Parameters
    /// - `hwnd`: Handle jendela target.
    /// - `index`: Konstanta indeks Win32 (`GWL_STYLE`, `GWL_EXSTYLE`, dll.).
    ///
    /// # Returns
    /// `Some(nilai)` bila `hwnd` hidup dan `index` dikenal.
    pub fn get_window_long(&self, hwnd: WindowHandle, index: i32) -> Option<u64> {
        let rec = self.get(hwnd)?;
        match index {
            GWL_STYLE => Some(u64::from(rec.style)),
            GWL_EXSTYLE => Some(u64::from(rec.ex_style)),
            GWLP_WNDPROC => Some(rec.window_proc),
            GWLP_HINSTANCE => Some(rec.instance),
            GWLP_USERDATA => Some(rec.user_data),
            GWLP_ID => Some(0),
            _ => None,
        }
    }

    /// set_window_long - Menulis slot properti jendela dan mengembalikan nilai lama.
    ///
    /// # Parameters
    /// - `hwnd`: Handle jendela target.
    /// - `index`: Konstanta indeks Win32 (`GWL_STYLE`, `GWL_EXSTYLE`, dll.).
    /// - `value`: Nilai baru 64-bit.
    ///
    /// # Returns
    /// `Some(nilai_lama)` bila `hwnd` hidup dan `index` didukung.
    pub fn set_window_long(&mut self, hwnd: WindowHandle, index: i32, value: u64) -> Option<u64> {
        let rec = self.get_mut(hwnd)?;
        let old = match index {
            GWL_STYLE => {
                let prev = u64::from(rec.style);
                rec.style = u32::try_from(value & 0xFFFF_FFFF).unwrap_or(0);
                prev
            }
            GWL_EXSTYLE => {
                let prev = u64::from(rec.ex_style);
                rec.ex_style = u32::try_from(value & 0xFFFF_FFFF).unwrap_or(0);
                prev
            }
            GWLP_WNDPROC => {
                let prev = rec.window_proc;
                rec.window_proc = value;
                prev
            }
            GWLP_HINSTANCE => {
                let prev = rec.instance;
                rec.instance = value;
                prev
            }
            GWLP_USERDATA => {
                let prev = rec.user_data;
                rec.user_data = value;
                prev
            }
            GWLP_ID => 0,
            _ => return None,
        };
        Some(old)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rect_layout_set_offset_and_adjust_saturate_without_overflow() {
        let mut rect = RectLayout::default();
        rect.set_rect(-10, -20, 310, 220);
        assert_eq!(rect.left, -10);
        assert_eq!(rect.top, -20);
        assert_eq!(rect.right, 310);
        assert_eq!(rect.bottom, 220);

        rect.offset_rect(i32::MAX, i32::MIN);
        assert_eq!(rect.left, i32::MAX - 10);
        assert_eq!(rect.top, i32::MIN);
        assert_eq!(rect.right, i32::MAX);
        assert_eq!(rect.bottom, i32::MIN + 220);

        let mut framed = RectLayout {
            left: 0,
            top: 0,
            right: 1280,
            bottom: 720,
        };
        framed.adjust_for_style(WS_CAPTION | WS_THICKFRAME, 0, false);
        assert!(framed.left < 0 && framed.top < 0 && framed.right > 1280 && framed.bottom > 720);

        let mut popup = RectLayout {
            left: 0,
            top: 0,
            right: 1280,
            bottom: 720,
        };
        popup.adjust_for_style(WS_POPUP, 0, false);
        assert_eq!(
            popup,
            RectLayout {
                left: 0,
                top: 0,
                right: 1280,
                bottom: 720,
            }
        );
    }

    #[test]
    fn window_registry_rejects_unregistered_class_invalid_and_destroyed_hwnd() {
        let mut registry = WindowRegistry::new();
        let class_name: [u16; 4] = [b'T' as u16, b'e' as u16, b's' as u16, b't' as u16];
        let title: [u16; 2] = [b'H' as u16, b'i' as u16];
        assert!(
            registry
                .create_window(
                    &class_name,
                    &title,
                    WS_POPUP,
                    0,
                    RectLayout {
                        left: 0,
                        top: 0,
                        right: 640,
                        bottom: 480,
                    },
                    RectLayout {
                        left: 0,
                        top: 0,
                        right: 640,
                        bottom: 480,
                    },
                    0x1000,
                    0xDEAD,
                )
                .is_none()
        );
        assert!(!registry.is_window(WindowHandle(0)));
        assert_eq!(registry.destroy_window(WindowHandle(0xDEAD)), None);

        registry.register_class(WindowClassRecord {
            class_name: SmallVec::from_slice(&class_name),
            window_proc: 0x5000,
            instance: 0x1000,
            style: 0,
            cls_extra: 0,
            wnd_extra: 0,
        });
        let hwnd = registry.create_window(
            &class_name,
            &title,
            WS_CAPTION,
            0x20,
            RectLayout {
                left: 10,
                top: 20,
                right: 650,
                bottom: 500,
            },
            RectLayout {
                left: 0,
                top: 0,
                right: 640,
                bottom: 480,
            },
            0x1000,
            0xBEEF,
        );
        let Some(hwnd) = hwnd else {
            panic!("expected valid hwnd");
        };
        assert!(registry.is_window(hwnd));
        assert_eq!(registry.foreground_window(), Some(hwnd));
        assert_eq!(
            registry.get_window_long(hwnd, GWL_STYLE),
            Some(u64::from(WS_CAPTION))
        );
        assert_eq!(registry.get_window_long(hwnd, GWL_EXSTYLE), Some(0x20));
        assert_eq!(registry.get_window_long(hwnd, GWLP_WNDPROC), Some(0x5000));
        assert_eq!(registry.get_window_long(hwnd, GWLP_HINSTANCE), Some(0x1000));
        assert_eq!(registry.get_window_long(hwnd, GWLP_USERDATA), Some(0));
        assert_eq!(
            registry.set_window_long(hwnd, GWLP_USERDATA, 0xCAFE),
            Some(0)
        );
        assert_eq!(registry.get_window_long(hwnd, GWLP_USERDATA), Some(0xCAFE));

        assert_eq!(registry.destroy_window(hwnd), Some(0xBEEF));
        assert!(!registry.is_window(hwnd));
        assert_eq!(registry.destroy_window(hwnd), None);
        assert_eq!(registry.foreground_window(), None);
    }

    #[test]
    fn window_registry_find_class_by_atom_matches_registered_class() {
        let mut registry = WindowRegistry::new();
        let class_name: [u16; 4] = [b'A' as u16, b't' as u16, b'o' as u16, b'm' as u16];
        let atom = registry.register_class(WindowClassRecord {
            class_name: SmallVec::from_slice(&class_name),
            window_proc: 0x7000,
            instance: 0x2000,
            style: 0,
            cls_extra: 0,
            wnd_extra: 0,
        });
        assert_ne!(atom, 0);
        assert_eq!(
            registry.find_class_by_atom(atom).map(|c| c.window_proc),
            Some(0x7000)
        );
        assert!(registry.find_class_by_atom(0).is_none());
        assert!(registry.find_class_by_atom(99).is_none());
    }

    #[test]
    fn message_queue_fifo_peek_remove_quit_and_key_state_round_trip() {
        assert_eq!(core::mem::size_of::<MsgLayout>(), 48);
        assert_eq!(core::mem::offset_of!(MsgLayout, message), 8);
        let mut q = MessageQueue::new();
        assert!(q.peek(0, 0, 0, PM_NOREMOVE).is_none());
        q.push(MsgLayout {
            hwnd: 10,
            message: WM_KEYDOWN,
            w_param: 0x41,
            ..MsgLayout::default()
        });
        q.push(MsgLayout {
            hwnd: 10,
            message: WM_QUIT,
            w_param: 7,
            ..MsgLayout::default()
        });
        assert_eq!(q.peek(0, 0, 0, PM_NOREMOVE).map(|m| m.message), Some(WM_KEYDOWN));
        assert_eq!(q.peek(0, 0, 0, PM_REMOVE).map(|m| m.w_param), Some(0x41));
        assert_eq!(q.peek(0, 0, 0, PM_REMOVE).map(|m| (m.message, m.w_param)), Some((WM_QUIT, 7)));
        assert!(q.peek(0, 0, 0, PM_REMOVE).is_none());

        for i in 0..80u64 {
            q.push(MsgLayout {
                hwnd: 1,
                message: WM_KEYDOWN,
                w_param: i,
                ..MsgLayout::default()
            });
        }
        assert_eq!(q.peek(0, 0, 0, PM_REMOVE).map(|m| m.w_param), Some(0));

        let mut keys = KeyStateTable::new();
        keys.set_key(0x41, true);
        assert_eq!(keys.async_key_state(0x41), -32767);
        keys.set_key(0x41, false);
        assert_eq!(keys.async_key_state(0x41), 0);
        assert_eq!(keys.key_state(0x41), 1);
    }

    #[test]
    fn raw_mouse_queue_records_relative_deltas_and_clamps_overflow() {
        let mut q = RawMouseQueue::new();
        assert!(q.pop_front().is_none());
        q.push(RawMouseEvent {
            dx: 12,
            dy: -7,
            time_ms: 100,
        });
        q.push(RawMouseEvent {
            dx: -4,
            dy: 9,
            time_ms: 101,
        });
        assert_eq!(q.drain_accumulated(), Some((8, 2)));
        assert!(q.is_empty());

        for i in 0..80i32 {
            q.push(RawMouseEvent {
                dx: i,
                dy: -i,
                time_ms: 200,
            });
        }
        assert_eq!(q.pop_front().map(|e| e.dx), Some(0));
        assert_eq!(q.pop_front().map(|e| e.dx), Some(1));

        let mut sat = RawMouseQueue::new();
        sat.push(RawMouseEvent {
            dx: i32::MAX,
            dy: i32::MIN,
            time_ms: 1,
        });
        sat.push(RawMouseEvent {
            dx: 50,
            dy: -50,
            time_ms: 2,
        });
        assert_eq!(sat.drain_accumulated(), Some((i32::MAX, i32::MIN)));
    }

    #[test]
    fn window_types_coalesce_mousemove_merges_same_wparam_only_and_respects_button_boundary() {
        let mut q = MessageQueue::new();
        let m1 = MsgLayout {
            hwnd: 1,
            message: WM_MOUSEMOVE,
            w_param: 1,
            l_param: 10,
            time: 1,
            pt: PointLayout { x: 10, y: 0 },
            padding0: 0,
            padding1: 0,
        };
        let m2 = MsgLayout {
            hwnd: 1,
            message: WM_MOUSEMOVE,
            w_param: 1,
            l_param: 20,
            time: 2,
            pt: PointLayout { x: 20, y: 0 },
            padding0: 0,
            padding1: 0,
        };
        q.push_or_coalesce_mousemove(m1);
        q.push_or_coalesce_mousemove(m2);
        assert_eq!(q.len(), 1);
        let btn_up = MsgLayout {
            hwnd: 1,
            message: WM_LBUTTONUP,
            w_param: 0,
            l_param: 20,
            time: 3,
            pt: PointLayout { x: 20, y: 0 },
            padding0: 0,
            padding1: 0,
        };
        q.push(btn_up);
        let m3 = MsgLayout {
            hwnd: 1,
            message: WM_MOUSEMOVE,
            w_param: 0,
            l_param: 30,
            time: 4,
            pt: PointLayout { x: 30, y: 0 },
            padding0: 0,
            padding1: 0,
        };
        q.push_or_coalesce_mousemove(m3);
        assert_eq!(q.len(), 3);
        assert_eq!(q.peek(0, 0, 0, PM_REMOVE).map(|m| m.pt.x), Some(20));
        assert_eq!(q.peek(0, 0, 0, PM_REMOVE).map(|m| m.message), Some(WM_LBUTTONUP));
        assert_eq!(q.peek(0, 0, 0, PM_REMOVE).map(|m| m.pt.x), Some(30));
    }

    #[test]
    fn message_queue_coalesces_mousemove_across_interleaved_wm_input_only() {
        let mut q = MessageQueue::new();
        let mk = |message: u32, w_param: u64, x: i32, time: u32| MsgLayout {
            hwnd: 7,
            message,
            w_param,
            l_param: i64::from(x),
            time,
            pt: PointLayout { x, y: 5 },
            padding0: 0,
            padding1: 0,
        };
        q.push_or_coalesce_mousemove(mk(WM_MOUSEMOVE, 1, 10, 1));
        q.push(mk(WM_INPUT, 0, 100, 2));
        q.push_or_coalesce_mousemove(mk(WM_MOUSEMOVE, 1, 20, 3));
        q.push(mk(WM_INPUT, 0, 200, 4));
        q.push_or_coalesce_mousemove(mk(WM_MOUSEMOVE, 1, 30, 5));
        q.push(mk(WM_LBUTTONUP, 0, 30, 6));
        q.push_or_coalesce_mousemove(mk(WM_MOUSEMOVE, 1, 40, 7));

        assert_eq!(q.len(), 5);
        assert_eq!(
            q.peek(0, 0, 0, PM_REMOVE).map(|m| (m.message, m.pt.x)),
            Some((WM_MOUSEMOVE, 30))
        );
        assert_eq!(
            q.peek(0, 0, 0, PM_REMOVE).map(|m| (m.message, m.pt.x)),
            Some((WM_INPUT, 100))
        );
        assert_eq!(
            q.peek(0, 0, 0, PM_REMOVE).map(|m| (m.message, m.pt.x)),
            Some((WM_INPUT, 200))
        );
        assert_eq!(
            q.peek(0, 0, 0, PM_REMOVE).map(|m| (m.message, m.pt.x)),
            Some((WM_LBUTTONUP, 30))
        );
        assert_eq!(
            q.peek(0, 0, 0, PM_REMOVE).map(|m| (m.message, m.pt.x)),
            Some((WM_MOUSEMOVE, 40))
        );
    }
}
