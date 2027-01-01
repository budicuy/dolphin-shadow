// Copyright (c) budicuy by dolphin developer 2026
//! Registri kelas jendela dan catatan HWND in-memory untuk `USER32.dll`.

use smallvec::SmallVec;

use super::{
    GWL_EXSTYLE, GWL_STYLE, GWLP_HINSTANCE, GWLP_ID, GWLP_USERDATA, GWLP_WNDPROC, RectLayout,
    WindowHandle,
};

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

    /// set_next_hwnd - Mengatur basis alokasi `HWND` awal agar unik per proses dalam sesi IPC.
    pub fn set_next_hwnd(&mut self, base: u64) {
        if base != 0 {
            self.next_hwnd = base;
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

