// Copyright (c) budicuy by dolphin developer 2026
//! Overlay `wl_subsurface` lintas-proses berbasis shared memory (seqlock) dan `AF_UNIX` `SOCK_DGRAM`.

use core::num::NonZeroUsize;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU32, Ordering, fence};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use linux_host::platform::syscall::{
    FileDescriptor, MAP_SHARED, O_CLOEXEC, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, PROT_READ,
    PROT_WRITE, sys_close, sys_ftruncate, sys_mmap, sys_munmap, sys_openat,
};
use windows_runtime::input::window_types::{
    MsgLayout, PointLayout, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEHWHEEL, WM_MOUSEMOVE,
    WM_MOUSEWHEEL, WM_RBUTTONDOWN, WM_RBUTTONUP, WindowHandle,
};

use super::abi::{
    WM_ACTIVATE, WM_ACTIVATEAPP, WM_MBUTTONDOWN, WM_MBUTTONUP, WM_SETFOCUS, WM_XBUTTONDOWN,
    WM_XBUTTONUP,
};
use super::{User32State, current_mouse_wparam, lookup_native_window_id};
use super::wayland_pump::apply_wayland_event_to_state;
use crate::backend::input::xkb::{ModifierFlags, XkbKeyText};
use crate::backend::wayland::WaylandInputEvent;

pub(super) const OVERLAY_MAGIC: u32 = 0x4F56_4C59; // "OVLY"
pub(super) const OVERLAY_VERSION: u32 = 1;
pub(super) const OVERLAY_HEADER_SIZE: usize = 64;
const MAX_OVERLAY_DIM: u32 = 8192;
const DIR_SCAN_INTERVAL: Duration = Duration::from_millis(100);
const REMOTE_NEG_CACHE_TTL: Duration = Duration::from_secs(2);

pub(super) const OVL_EVT_MOTION: u8 = 1;
pub(super) const OVL_EVT_BUTTON: u8 = 2;
pub(super) const OVL_EVT_AXIS: u8 = 3;
pub(super) const OVL_EVT_KEY: u8 = 4;
pub(super) const OVL_EVT_MODIFIERS: u8 = 5;
pub(super) const OVL_EVT_FOCUS_LOST: u8 = 6;

const MOD_SHIFT: u8 = 1 << 0;
const MOD_CTRL: u8 = 1 << 1;
const MOD_ALT: u8 = 1 << 2;
const MOD_CAPS: u8 = 1 << 3;
const MOD_NUM: u8 = 1 << 4;

/// Header shared memory 64 byte di awal berkas `.shm`, diikuti piksel `ARGB8888` premultiplied.
#[repr(C)]
pub(super) struct OverlayShmHeader {
    pub(super) magic: u32,
    pub(super) version: u32,
    pub(super) seq: AtomicU32,
    pub(super) generation: AtomicU32,
    pub(super) owner_hwnd: u64,
    pub(super) child_hwnd: u64,
    pub(super) child_pid: u32,
    pub(super) visible: AtomicU32,
    pub(super) x: i32,
    pub(super) y: i32,
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) z_depth: u32,
    pub(super) _pad: u32,
}

const _: () = assert!(core::mem::size_of::<OverlayShmHeader>() == OVERLAY_HEADER_SIZE);
const _: () = assert!(core::mem::offset_of!(OverlayShmHeader, seq) == 8);
const _: () = assert!(core::mem::offset_of!(OverlayShmHeader, owner_hwnd) == 16);
const _: () = assert!(core::mem::offset_of!(OverlayShmHeader, child_hwnd) == 24);
const _: () = assert!(core::mem::offset_of!(OverlayShmHeader, visible) == 36);
const _: () = assert!(core::mem::offset_of!(OverlayShmHeader, width) == 48);

/// Paket event input lintas-proses 48 byte dikirim via non-blocking `AF_UNIX` `SOCK_DGRAM`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct OverlayInputEvent {
    pub(super) kind: u8,
    pub(super) pressed: u8,
    pub(super) mods: u8,
    pub(super) text_len: u8,
    pub(super) key_or_btn: u32,
    pub(super) x: i32,
    pub(super) y: i32,
    pub(super) v_delta_120: i16,
    pub(super) h_delta_120: i16,
    pub(super) time_ms: u32,
    pub(super) owner_hwnd: u64,
    pub(super) child_hwnd: u64,
    pub(super) text: [u8; 8],
}

const _: () = assert!(core::mem::size_of::<OverlayInputEvent>() == 48);

impl OverlayInputEvent {
    fn to_bytes(self) -> [u8; 48] {
        use windows_runtime::core::bytes::{write_u16_le, write_u32_le, write_u64_le};
        let mut buf = [0u8; 48];
        buf[0] = self.kind;
        buf[1] = self.pressed;
        buf[2] = self.mods;
        buf[3] = self.text_len;
        let _ = write_u32_le(&mut buf, 4, self.key_or_btn);
        let _ = write_u32_le(&mut buf, 8, self.x.cast_unsigned());
        let _ = write_u32_le(&mut buf, 12, self.y.cast_unsigned());
        let _ = write_u16_le(&mut buf, 16, self.v_delta_120.cast_unsigned());
        let _ = write_u16_le(&mut buf, 18, self.h_delta_120.cast_unsigned());
        let _ = write_u32_le(&mut buf, 20, self.time_ms);
        let _ = write_u64_le(&mut buf, 24, self.owner_hwnd);
        let _ = write_u64_le(&mut buf, 32, self.child_hwnd);
        buf[40..48].copy_from_slice(&self.text);
        buf
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        use windows_runtime::core::bytes::{read_u16_le, read_u32_le, read_u64_le};
        if bytes.len() != 48 {
            return None;
        }
        let mut text = [0u8; 8];
        text.copy_from_slice(&bytes[40..48]);
        Some(Self {
            kind: bytes[0],
            pressed: bytes[1],
            mods: bytes[2],
            text_len: bytes[3],
            key_or_btn: read_u32_le(bytes, 4)?,
            x: read_u32_le(bytes, 8)?.cast_signed(),
            y: read_u32_le(bytes, 12)?.cast_signed(),
            v_delta_120: read_u16_le(bytes, 16)?.cast_signed(),
            h_delta_120: read_u16_le(bytes, 18)?.cast_signed(),
            time_ms: read_u32_le(bytes, 20)?,
            owner_hwnd: read_u64_le(bytes, 24)?,
            child_hwnd: read_u64_le(bytes, 32)?,
            text,
        })
    }
}

fn encode_mods(mods: ModifierFlags) -> u8 {
    let mut out = 0u8;
    if mods.shift {
        out |= MOD_SHIFT;
    }
    if mods.ctrl {
        out |= MOD_CTRL;
    }
    if mods.alt {
        out |= MOD_ALT;
    }
    if mods.caps_lock {
        out |= MOD_CAPS;
    }
    if mods.num_lock {
        out |= MOD_NUM;
    }
    out
}

fn decode_mods(bits: u8) -> ModifierFlags {
    ModifierFlags {
        shift: (bits & MOD_SHIFT) != 0,
        ctrl: (bits & MOD_CTRL) != 0,
        alt: (bits & MOD_ALT) != 0,
        caps_lock: (bits & MOD_CAPS) != 0,
        num_lock: (bits & MOD_NUM) != 0,
    }
}

fn pack_point_lparam(x: i32, y: i32) -> i64 {
    let lx = u32::from_ne_bytes(x.to_ne_bytes()) & 0xFFFF;
    let ly = u32::from_ne_bytes(y.to_ne_bytes()) & 0xFFFF;
    i64::from(lx | (ly << 16))
}

fn overlays_dir() -> Option<PathBuf> {
    let root = linux_host::ipc::namespace::active_ipc_root();
    if root.is_empty() {
        return None;
    }
    let s = core::str::from_utf8(&root).ok()?;
    let trimmed = s.trim_end_matches('\0');
    if trimmed.is_empty() {
        return None;
    }
    Some(PathBuf::from(trimmed).join("overlays"))
}

fn ipc_root_hash32() -> u32 {
    let root = linux_host::ipc::namespace::active_ipc_root();
    let mut h: u32 = 0x811C_9DC5;
    for &b in &root {
        if b == 0 {
            break;
        }
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

fn overlay_socket_path(owner_hwnd: u64, child_hwnd: u64) -> PathBuf {
    let name = format!("ds-ovl-{:08x}-{owner_hwnd:x}-{child_hwnd:x}.s", ipc_root_hash32());
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR") {
        let cand = PathBuf::from(xdg).join(&name);
        if cand.as_os_str().len() < 100 {
            return cand;
        }
    }
    PathBuf::from("/tmp").join(name)
}

fn overlay_paths(dir: &Path, owner_hwnd: u64, child_hwnd: u64) -> (PathBuf, PathBuf) {
    let shm = dir.join(format!("{owner_hwnd:016x}_{child_hwnd:016x}.shm"));
    let evt = overlay_socket_path(owner_hwnd, child_hwnd);
    (shm, evt)
}

fn path_to_cstr_bytes(path: &Path) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    let mut bytes = path.as_os_str().as_bytes().to_vec();
    if bytes.contains(&0) {
        return None;
    }
    bytes.push(0);
    Some(bytes)
}

fn process_alive(pid: u32) -> bool {
    pid != 0 && Path::new(&format!("/proc/{pid}")).exists()
}

fn mmap_rw_file(path: &Path, byte_len: usize) -> Option<(NonNull<u8>, NonZeroUsize)> {
    let cpath = path_to_cstr_bytes(path)?;
    let len = NonZeroUsize::new(byte_len)?;
    let len_i64 = i64::try_from(byte_len).ok()?;
    let fd = sys_openat(
        FileDescriptor::AT_FDCWD,
        &cpath,
        O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC,
        0o600,
    )
    .ok()?;
    if sys_ftruncate(fd, len_i64).is_err() {
        let _ = sys_close(fd);
        return None;
    }
    let mapped = sys_mmap(None, len, PROT_READ | PROT_WRITE, MAP_SHARED, Some(fd), 0);
    let _ = sys_close(fd);
    mapped.ok().map(|ptr| (ptr, len))
}

fn mmap_ro_file(path: &Path) -> Option<(NonNull<u8>, NonZeroUsize, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    let file_len = usize::try_from(meta.len()).ok()?;
    if file_len < OVERLAY_HEADER_SIZE {
        return None;
    }
    let inode = meta.ino();
    let cpath = path_to_cstr_bytes(path)?;
    let len = NonZeroUsize::new(file_len)?;
    let fd = sys_openat(FileDescriptor::AT_FDCWD, &cpath, O_RDONLY | O_CLOEXEC, 0).ok()?;
    let mapped = sys_mmap(None, len, PROT_READ, MAP_SHARED, Some(fd), 0);
    let _ = sys_close(fd);
    mapped.ok().map(|ptr| (ptr, len, inode))
}

fn unmap_region(ptr: NonNull<u8>, len: NonZeroUsize) {
    let _ = sys_munmap(ptr, len);
}

fn pixel_byte_len(width: u32, height: u32) -> Option<usize> {
    if width == 0 || height == 0 || width > MAX_OVERLAY_DIM || height > MAX_OVERLAY_DIM {
        return None;
    }
    usize::try_from(width)
        .ok()?
        .checked_mul(usize::try_from(height).ok()?)?
        .checked_mul(4)
}

/// Entry aktif sisi publisher (proses overlay eksternal).
pub(super) struct PublisherOverlay {
    owner_hwnd: u64,
    z_depth: u32,
    shm_path: PathBuf,
    evt_path: PathBuf,
    socket: Option<UnixDatagram>,
    mapping: NonNull<u8>,
    mapped_len: NonZeroUsize,
    width: u32,
    height: u32,
    x: i32,
    y: i32,
    generation: u32,
    seq: u32,
    visible: bool,
    unlink_on_drop: bool,
}

// SAFETY: `mapping` adalah pemetaan `MAP_SHARED` milik proses ini yang hanya diakses saat memegang `state_lock()`.
unsafe impl Send for PublisherOverlay {}

impl Drop for PublisherOverlay {
    fn drop(&mut self) {
        if self.unlink_on_drop {
            // SAFETY: `mapping` berasal dari `sys_mmap` dengan panjang `mapped_len`.
            unsafe {
                let hdr = &*self.mapping.as_ptr().cast::<OverlayShmHeader>();
                hdr.visible.store(0, Ordering::Release);
                hdr.seq
                    .store(self.seq.wrapping_add(2) & !1, Ordering::Release);
            }
            let _ = std::fs::remove_file(&self.shm_path);
            let _ = std::fs::remove_file(&self.evt_path);
        }
        unmap_region(self.mapping, self.mapped_len);
    }
}

/// Entry aktif sisi consumer (mis. `Client-Win64-Shipping.exe`).
pub(super) struct ConsumerOverlay {
    pub(super) owner_hwnd: u64,
    child_hwnd: u64,
    shm_path: PathBuf,
    evt_path: PathBuf,
    mapping: NonNull<u8>,
    mapped_len: NonZeroUsize,
    inode: u64,
    last_seq: u32,
    last_gen: u32,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    z_depth: u32,
    child_pid: u32,
    visible: bool,
    pub(super) native_win: Option<Box<crate::backend::wayland::WaylandWindowHandle>>,
    parent_surface: *mut u8,
}

// SAFETY: `ConsumerOverlay` hanya diakses saat memegang `state_lock()`.
unsafe impl Send for ConsumerOverlay {}

impl Drop for ConsumerOverlay {
    fn drop(&mut self) {
        unmap_region(self.mapping, self.mapped_len);
    }
}

/// State overlay IPC yang disimpan di dalam `User32State`.
#[derive(Default)]
pub(super) struct OverlayIpcState {
    remote_owner_cache: HashMap<u64, (Option<(i32, i32)>, Instant)>,
    pub(super) published: HashMap<u64, PublisherOverlay>,
    pub(super) consumed: HashMap<(u64, u64), ConsumerOverlay>,
    last_dir_scan: Option<Instant>,
    send_sock: Option<UnixDatagram>,
    pub(super) focused_overlay: Option<(u64, u64)>,
    pub(super) captured_overlay: Option<(u64, u64)>,
    overlay_active_hwnd: u64,
    pixel_scratch: Vec<u8>,
    last_stack_sig: Vec<(u64, u64, u32)>,
}

impl OverlayIpcState {
    pub(super) fn has_active_published(&self) -> bool {
        self.published.values().any(|p| p.visible)
    }

    pub(super) fn has_visible_consumed(&self) -> bool {
        self.consumed.values().any(|c| c.visible)
    }
}

/// resolve_remote_owner_origin - Menelusuri rantai `owner` Win32 untuk menemukan jendela induk remote beserta `(ox, oy)`.
pub(super) fn resolve_remote_owner_origin(
    state: &mut User32State,
    child_hwnd: u64,
) -> Option<(u64, u32, (i32, i32))> {
    let mut cur = state.window_meta.get(&child_hwnd).map_or(0, |m| m.parent);
    let mut depth = 1u32;
    for _ in 0..8 {
        if cur == 0 || cur == child_hwnd {
            return None;
        }
        if state.registry.is_window(WindowHandle(cur)) {
            cur = state.window_meta.get(&cur).map_or(0, |m| m.parent);
            depth = depth.saturating_add(1);
            continue;
        }
        let now = Instant::now();
        let cached_origin = if let Some(&(origin, ts)) = state.overlay_ipc.remote_owner_cache.get(&cur)
        {
            if now.duration_since(ts) < REMOTE_NEG_CACHE_TTL {
                origin
            } else {
                let live = super::window_ipc::query_remote_window(cur)
                    .map(|r| (r.window_rect.left, r.window_rect.top));
                state.overlay_ipc.remote_owner_cache.insert(cur, (live, now));
                live
            }
        } else {
            let live = super::window_ipc::query_remote_window(cur)
                .map(|r| (r.window_rect.left, r.window_rect.top));
            state.overlay_ipc.remote_owner_cache.insert(cur, (live, now));
            live
        };
        return cached_origin.map(|orig| (cur, depth, orig));
    }
    None
}

/// resolve_remote_owner - Menelusuri rantai `owner` Win32 untuk menemukan jendela induk di proses lain.
pub(in crate::win32::user32) fn resolve_remote_owner(state: &mut User32State, child_hwnd: u64) -> Option<(u64, u32)> {
    resolve_remote_owner_origin(state, child_hwnd).map(|(owner, depth, _)| (owner, depth))
}

fn bind_overlay_socket(evt_path: &Path) -> Option<UnixDatagram> {
    let _ = std::fs::remove_file(evt_path);
    let sock = UnixDatagram::bind(evt_path).ok()?;
    let _ = sock.set_nonblocking(true);
    let _ = sock.as_raw_fd();
    Some(sock)
}

struct ShmFrameMeta {
    owner_hwnd: u64,
    child_hwnd: u64,
    child_pid: u32,
    generation: u32,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    z_depth: u32,
    visible: bool,
}

fn write_shm_frame(ptr: NonNull<u8>, meta: ShmFrameMeta, seq: &mut u32, pixels: &[u8]) {
    let ShmFrameMeta {
        owner_hwnd,
        child_hwnd,
        child_pid,
        generation,
        x,
        y,
        width,
        height,
        z_depth,
        visible,
    } = meta;
    let odd_seq = seq.wrapping_add(1) | 1;
    let even_seq = odd_seq.wrapping_add(1) & !1;
    // SAFETY: Pemanggil menjamin `ptr` dipetakan sebesar minimal `OVERLAY_HEADER_SIZE + pixels.len()`.
    unsafe {
        let base = ptr.as_ptr();
        let hdr = &mut *base.cast::<OverlayShmHeader>();
        hdr.magic = OVERLAY_MAGIC;
        hdr.version = OVERLAY_VERSION;
        hdr.seq.store(odd_seq, Ordering::Release);
        fence(Ordering::Release);
        hdr.generation.store(generation, Ordering::Release);
        hdr.owner_hwnd = owner_hwnd;
        hdr.child_hwnd = child_hwnd;
        hdr.child_pid = child_pid;
        hdr.visible.store(u32::from(visible), Ordering::Release);
        hdr.x = x;
        hdr.y = y;
        hdr.width = width;
        hdr.height = height;
        hdr.z_depth = z_depth;
        hdr._pad = 0;
        if !pixels.is_empty() {
            core::ptr::copy_nonoverlapping(
                pixels.as_ptr(),
                base.add(OVERLAY_HEADER_SIZE),
                pixels.len(),
            );
        }
        fence(Ordering::Release);
        hdr.seq.store(even_seq, Ordering::Release);
    }
    *seq = even_seq;
}

/// publish_overlay_frame - Menulis framebuffer software `ARGB8888` premultiplied ke `.shm` lintas-proses.
pub(super) fn publish_overlay_frame(
    state: &mut User32State,
    child_hwnd: u64,
    owner_hwnd: u64,
    z_depth: u32,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    pixels: &[u8],
    visible: bool,
) -> bool {
    let Some(pix_len) = pixel_byte_len(width, height) else {
        return false;
    };
    if pixels.len() != pix_len {
        return false;
    }
    let Some(dir) = overlays_dir() else {
        return false;
    };
    if std::fs::create_dir_all(&dir).is_err() {
        return false;
    }
    let self_pid = linux_host::platform::syscall::sys_getpid();
    let total_len = OVERLAY_HEADER_SIZE + pix_len;
    let needs_recreate = state.overlay_ipc.published.get(&child_hwnd).is_none_or(|e| {
        e.owner_hwnd != owner_hwnd || e.width != width || e.height != height
    });
    if needs_recreate {
        let (shm_path, evt_path) = overlay_paths(&dir, owner_hwnd, child_hwnd);
        let tmp_path = dir.join(format!("{owner_hwnd:016x}_{child_hwnd:016x}.shm.tmp"));
        let Some((mapping, mapped_len)) = mmap_rw_file(&tmp_path, total_len) else {
            return false;
        };
        let (next_gen, mut seq, socket) =
            if let Some(mut old) = state.overlay_ipc.published.remove(&child_hwnd) {
                let ng = old.generation.wrapping_add(1);
                let s = old.seq;
                let same_evt = old.evt_path == evt_path;
                let sock = if same_evt {
                    old.unlink_on_drop = false;
                    old.socket.take()
                } else {
                    bind_overlay_socket(&evt_path)
                };
                // Beri tahu consumer yang masih memetakan berkas lama agar segera membuka ulang inode baru.
                // SAFETY: `old.mapping` masih aktif sampai `old` di-drop di bawah.
                unsafe {
                    let old_hdr = &*old.mapping.as_ptr().cast::<OverlayShmHeader>();
                    old_hdr.generation.store(ng, Ordering::Release);
                    old_hdr.seq.store(s.wrapping_add(2) & !1, Ordering::Release);
                }
                (ng, s, sock)
            } else {
                (1u32, 0u32, bind_overlay_socket(&evt_path))
            };
        write_shm_frame(
            mapping,
            ShmFrameMeta {
                owner_hwnd,
                child_hwnd,
                child_pid: self_pid,
                generation: next_gen,
                x,
                y,
                width,
                height,
                z_depth,
                visible,
            },
            &mut seq,
            pixels,
        );
        if std::fs::rename(&tmp_path, &shm_path).is_err() {
            let _ = std::fs::remove_file(&tmp_path);
            unmap_region(mapping, mapped_len);
            return false;
        }
        state.overlay_ipc.published.insert(
            child_hwnd,
            PublisherOverlay {
                owner_hwnd,
                z_depth,
                shm_path,
                evt_path,
                socket,
                mapping,
                mapped_len,
                width,
                height,
                x,
                y,
                generation: next_gen,
                seq,
                visible,
                unlink_on_drop: true,
            },
        );
        return true;
    }
    if let Some(entry) = state.overlay_ipc.published.get_mut(&child_hwnd) {
        entry.z_depth = z_depth;
        entry.x = x;
        entry.y = y;
        entry.visible = visible;
        write_shm_frame(
            entry.mapping,
            ShmFrameMeta {
                owner_hwnd,
                child_hwnd,
                child_pid: self_pid,
                generation: entry.generation,
                x,
                y,
                width,
                height,
                z_depth,
                visible,
            },
            &mut entry.seq,
            pixels,
        );
        return true;
    }
    false
}

/// update_publisher_position - Memperbarui posisi `(x, y)` overlay aktif tanpa menyalin piksel.
pub(super) fn update_publisher_position(state: &mut User32State, child_hwnd: u64, x: i32, y: i32) {
    let Some(entry) = state.overlay_ipc.published.get_mut(&child_hwnd) else {
        return;
    };
    if entry.x == x && entry.y == y {
        return;
    }
    entry.x = x;
    entry.y = y;
    let odd_seq = entry.seq.wrapping_add(1) | 1;
    let even_seq = odd_seq.wrapping_add(1) & !1;
    // SAFETY: `entry.mapping` valid sebesar `entry.mapped_len >= OVERLAY_HEADER_SIZE`.
    unsafe {
        let hdr = &mut *entry.mapping.as_ptr().cast::<OverlayShmHeader>();
        hdr.seq.store(odd_seq, Ordering::Release);
        fence(Ordering::Release);
        hdr.x = x;
        hdr.y = y;
        fence(Ordering::Release);
        hdr.seq.store(even_seq, Ordering::Release);
    }
    entry.seq = even_seq;
}

/// set_publisher_visible - Menyembunyikan atau menampilkan kembali overlay terpublikasi.
pub(super) fn set_publisher_visible(state: &mut User32State, child_hwnd: u64, visible: bool) {
    let Some(entry) = state.overlay_ipc.published.get_mut(&child_hwnd) else {
        return;
    };
    if entry.visible == visible {
        return;
    }
    entry.visible = visible;
    let odd_seq = entry.seq.wrapping_add(1) | 1;
    let even_seq = odd_seq.wrapping_add(1) & !1;
    // SAFETY: `entry.mapping` valid sebesar `entry.mapped_len >= OVERLAY_HEADER_SIZE`.
    unsafe {
        let hdr = &mut *entry.mapping.as_ptr().cast::<OverlayShmHeader>();
        hdr.seq.store(odd_seq, Ordering::Release);
        fence(Ordering::Release);
        hdr.visible.store(u32::from(visible), Ordering::Release);
        fence(Ordering::Release);
        hdr.seq.store(even_seq, Ordering::Release);
    }
    entry.seq = even_seq;
}

/// remove_publisher_overlay - Menghapus overlay saat jendela dihancurkan (`DestroyWindow`).
pub(super) fn remove_publisher_overlay(state: &mut User32State, child_hwnd: u64) {
    let _ = state.overlay_ipc.published.remove(&child_hwnd);
}

mod consumer;
mod events;
#[cfg(test)]
mod tests;
pub(super) use consumer::{maybe_forward_wayland_event, sync_consumer_overlays};
pub(super) use events::drain_publisher_events;
