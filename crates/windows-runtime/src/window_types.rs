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
}
