// Copyright (c) budicuy by dolphin developer 2026
//! Cache LRU kursor `wl_shm` 16 slot, validasi ukuran, dan visibilitas kursor Wayland.

use super::*;
use core::ffi::{CStr, c_void};
use core::num::NonZeroUsize;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::backend::wayland::protocol::{
    WL_BUFFER_DESTROY, WL_COMPOSITOR_CREATE_SURFACE, WL_MARSHAL_FLAG_DESTROY, WL_POINTER_SET_CURSOR, WL_SHM_POOL_DESTROY,
    WL_SURFACE_ATTACH, WL_SURFACE_COMMIT, WL_SURFACE_DAMAGE, WL_SURFACE_DAMAGE_BUFFER, WL_SURFACE_SET_BUFFER_SCALE, WP_CURSOR_SHAPE_DEFAULT, WP_CURSOR_SHAPE_DEV_SET_SHAPE,
    WP_CURSOR_SHAPE_MGR_GET_POINTER, WP_VIEWPORT_SET_DESTINATION, WlArgument, WlBufferListener, WlInterface,
};
use linux_host::FileDescriptor;
use linux_host::platform::syscall::{
    MAP_SHARED, MFD_CLOEXEC, PROT_READ, PROT_WRITE, sys_close, sys_ftruncate, sys_memfd_create,
    sys_mmap, sys_munmap,
};
use windows_runtime::input::cursor_bitmap::compute_cursor_logical_size;


#[derive(Clone, Copy)]
pub(super) struct PendingDataOffer {
    pub(super) offer: *mut c_void,
    pub(super) mime_rank: u8,
    pub(super) mime: Option<&'static CStr>,
}

/// Kapasitas maksimum cache kursor hardware `wl_shm` (16-slot LRU berbasis hash FNV-1a).
pub const CURSOR_CACHE_CAPACITY: usize = 16;

pub(super) struct CursorLruEntry<T> {
    pub(super) hash: u64,
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) last_used_seq: u64,
    pub(super) payload: T,
}

pub(super) struct CursorLruTable<T> {
    pub(super) capacity: usize,
    pub(super) seq: u64,
    pub(super) entries: Vec<CursorLruEntry<T>>,
}

impl<T> CursorLruTable<T> {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            seq: 0,
            entries: Vec::with_capacity(capacity.max(1)),
        }
    }

    pub(super) fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    pub(super) fn get_hit_mut(&mut self, hash: u64, width: u32, height: u32) -> Option<&mut T> {
        let pos = self
            .entries
            .iter()
            .position(|e| e.hash == hash && e.width == width && e.height == height)?;
        let seq = self.next_seq();
        let entry = self.entries.get_mut(pos)?;
        entry.last_used_seq = seq;
        Some(&mut entry.payload)
    }

    pub(super) fn insert(
        &mut self,
        hash: u64,
        width: u32,
        height: u32,
        payload: T,
        is_in_use: impl Fn(&T) -> bool,
    ) -> Option<T> {
        let mut evicted = None;
        if self.entries.len() >= self.capacity {
            // Utamakan eviksi entri yang tidak lagi dipegang compositor (`!in_use`).
            let victim = self
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| !is_in_use(&e.payload))
                .min_by_key(|(_, e)| e.last_used_seq)
                .map(|(i, _)| i)
                .or_else(|| {
                    self.entries
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, e)| e.last_used_seq)
                        .map(|(i, _)| i)
                });
            if let Some(idx) = victim {
                evicted = Some(self.entries.swap_remove(idx).payload);
            }
        }
        let seq = self.next_seq();
        self.entries.push(CursorLruEntry {
            hash,
            width,
            height,
            last_used_seq: seq,
            payload,
        });
        evicted
    }

    pub(super) fn drain_all(&mut self) -> Vec<T> {
        self.entries.drain(..).map(|e| e.payload).collect()
    }
}

pub(super) struct CursorShmBacking {
    pub(super) fd: FileDescriptor,
    pub(super) mmap_ptr: NonNull<u8>,
    pub(super) mmap_len: NonZeroUsize,
}

impl CursorShmBacking {
    pub(super) fn create(pixels_argb8888: &[u8]) -> Option<Self> {
        let len = NonZeroUsize::new(pixels_argb8888.len())?;
        let fd = sys_memfd_create(b"cursor-shm\0", MFD_CLOEXEC).ok()?;
        let len_i64 = match i64::try_from(len.get()) {
            Ok(n) => n,
            Err(_) => {
                let _ = sys_close(fd);
                return None;
            }
        };
        if sys_ftruncate(fd, len_i64).is_err() {
            let _ = sys_close(fd);
            return None;
        }
        let ptr = match sys_mmap(None, len, PROT_READ | PROT_WRITE, MAP_SHARED, Some(fd), 0) {
            Ok(p) => p,
            Err(_) => {
                let _ = sys_close(fd);
                return None;
            }
        };
        // SAFETY: `ptr` adalah pemetaan `MAP_SHARED` writable sebesar `len.get() == pixels_argb8888.len()`.
        unsafe {
            core::ptr::copy_nonoverlapping(pixels_argb8888.as_ptr(), ptr.as_ptr(), len.get());
        }
        Some(Self {
            fd,
            mmap_ptr: ptr,
            mmap_len: len,
        })
    }

    pub(super) fn write_pixels(&mut self, pixels_argb8888: &[u8]) -> bool {
        if pixels_argb8888.len() != self.mmap_len.get() {
            return false;
        }
        // SAFETY: `mmap_ptr` valid dan writable sepanjang `mmap_len == pixels_argb8888.len()`.
        unsafe {
            core::ptr::copy_nonoverlapping(
                pixels_argb8888.as_ptr(),
                self.mmap_ptr.as_ptr(),
                pixels_argb8888.len(),
            );
        }
        true
    }
}

impl Drop for CursorShmBacking {
    fn drop(&mut self) {
        let _ = sys_munmap(self.mmap_ptr, self.mmap_len);
        let _ = sys_close(self.fd);
    }
}

pub(super) struct CursorShmEntry {
    pub(super) _backing: CursorShmBacking,
    pub(super) pool: *mut c_void,
    pub(super) buffer: *mut c_void,
    pub(super) in_use: Box<AtomicBool>,
}

pub(super) unsafe extern "C" fn on_cursor_buffer_release(data: *mut c_void, _buf: *mut c_void) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<AtomicBool>` milik `CursorShmEntry` yang hidup selama `wl_buffer` aktif.
        let flag = unsafe { &*data.cast::<AtomicBool>() };
        flag.store(false, Ordering::Release);
    }
}

pub(super) static CURSOR_BUFFER_LISTENER: WlBufferListener = WlBufferListener {
    release: on_cursor_buffer_release,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CursorCommitPlan {
    pub(super) logical_w: i32,
    pub(super) logical_h: i32,
    pub(super) hotspot_x: i32,
    pub(super) hotspot_y: i32,
    pub(super) use_viewporter: bool,
    pub(super) buffer_scale: i32,
}

pub(super) fn plan_cursor_commit(
    phys_w: u32,
    phys_h: u32,
    hx: u32,
    hy: u32,
    scale_120: u32,
    has_viewporter: bool,
) -> CursorCommitPlan {
    if has_viewporter {
        let (lw, lh, lhx, lhy) = compute_cursor_logical_size(phys_w, phys_h, hx, hy, scale_120);
        CursorCommitPlan {
            logical_w: lw,
            logical_h: lh,
            hotspot_x: lhx,
            hotspot_y: lhy,
            use_viewporter: true,
            buffer_scale: 1,
        }
    } else {
        CursorCommitPlan {
            logical_w: i32::try_from(phys_w.max(1)).unwrap_or(1),
            logical_h: i32::try_from(phys_h.max(1)).unwrap_or(1),
            hotspot_x: i32::try_from(hx.min(phys_w.saturating_sub(1))).unwrap_or(0),
            hotspot_y: i32::try_from(hy.min(phys_h.saturating_sub(1))).unwrap_or(0),
            use_viewporter: false,
            buffer_scale: 1,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct ActiveCustomCursorState {
    pub(super) buffer: *mut c_void,
    pub(super) phys_w: u32,
    pub(super) phys_h: u32,
    pub(super) hotspot_x: u32,
    pub(super) hotspot_y: u32,
    pub(super) scale_120: u32,
}


pub(super) fn ensure_cursor_shape_device(globals: &mut RegistryGlobals) {
    if !globals.cursor_shape_device.is_null()
        || globals.cursor_shape_manager.is_null()
        || globals.pointer.is_null()
        || globals.cursor_shape_dev_iface.is_null()
    {
        return;
    }
    let mut args = [
        WlArgument {
            o: core::ptr::null_mut(),
        },
        WlArgument { o: globals.pointer },
    ];
    // SAFETY: `wp_cursor_shape_manager_v1.get_pointer` signature `"no"` (opcode 1).
    let dev = unsafe {
        (globals.proxy_marshal_array_flags)(
            globals.cursor_shape_manager,
            WP_CURSOR_SHAPE_MGR_GET_POINTER,
            globals.cursor_shape_dev_iface,
            1,
            0,
            args.as_mut_ptr(),
        )
    };
    if !dev.is_null() {
        globals.cursor_shape_device = dev;
    }
}

pub(super) fn destroy_cursor_shm_entry(globals: &RegistryGlobals, entry: CursorShmEntry) {
    // SAFETY: `wl_buffer.destroy` dihancurkan sebelum `wl_shm_pool.destroy` dan sebelum
    // `Box<AtomicBool>` serta `CursorShmBacking` (`munmap` + `close`) di-drop.
    unsafe {
        if !entry.buffer.is_null() {
            let _ = (globals.proxy_marshal_array_flags)(
                entry.buffer,
                WL_BUFFER_DESTROY,
                core::ptr::null(),
                1,
                WL_MARSHAL_FLAG_DESTROY,
                core::ptr::null_mut(),
            );
        }
        if !entry.pool.is_null() {
            let _ = (globals.proxy_marshal_array_flags)(
                entry.pool,
                WL_SHM_POOL_DESTROY,
                core::ptr::null(),
                1,
                WL_MARSHAL_FLAG_DESTROY,
                core::ptr::null_mut(),
            );
        }
    }
    drop(entry);
}

pub(super) fn ensure_cursor_surface_with_iface(
    globals: &mut RegistryGlobals,
    surface_iface: *const WlInterface,
) {
    if globals.cursor_surface.is_null()
        && !globals.compositor.is_null()
        && !surface_iface.is_null()
    {
        let mut args = [WlArgument {
            o: core::ptr::null_mut(),
        }];
        // SAFETY: `wl_compositor.create_surface` opcode 0 signature `"n"`.
        let surf = unsafe {
            let comp_ver = (globals.proxy_get_version)(globals.compositor);
            (globals.proxy_marshal_array_flags)(
                globals.compositor,
                WL_COMPOSITOR_CREATE_SURFACE,
                surface_iface,
                comp_ver,
                0,
                args.as_mut_ptr(),
            )
        };
        if !surf.is_null() {
            globals.cursor_surface = surf;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum VisibleCursorAction {
    AttachCustom,
    SetSystemShape,
    ClearToNull,
    NoOp,
}

pub(super) fn plan_visible_cursor_action(
    has_custom: bool,
    has_cursor_shape_dev: bool,
    last_attached_was_custom: bool,
) -> VisibleCursorAction {
    if has_custom {
        VisibleCursorAction::AttachCustom
    } else if has_cursor_shape_dev {
        VisibleCursorAction::SetSystemShape
    } else if last_attached_was_custom {
        VisibleCursorAction::ClearToNull
    } else {
        VisibleCursorAction::NoOp
    }
}

pub(super) fn apply_active_custom_cursor(globals: &RegistryGlobals, active: ActiveCustomCursorState) -> bool {
    if globals.pointer.is_null()
        || !globals.pointer_inside
        || globals.cursor_surface.is_null()
        || active.buffer.is_null()
    {
        return false;
    }
    let has_vp = !globals.cursor_viewport.is_null();
    let plan = plan_cursor_commit(
        active.phys_w,
        active.phys_h,
        active.hotspot_x,
        active.hotspot_y,
        active.scale_120,
        has_vp,
    );
    // SAFETY: Seluruh proxy (`cursor_surface`, `active.buffer`, `pointer`) telah dicek non-null.
    unsafe {
        let surf_ver = (globals.proxy_get_version)(globals.cursor_surface);
        let mut attach_args = [
            WlArgument { o: active.buffer },
            WlArgument { i: 0 },
            WlArgument { i: 0 },
        ];
        let _ = (globals.proxy_marshal_array_flags)(
            globals.cursor_surface,
            WL_SURFACE_ATTACH,
            core::ptr::null(),
            surf_ver,
            0,
            attach_args.as_mut_ptr(),
        );
        if surf_ver >= 4 {
            let mut dmg_args = [
                WlArgument { i: 0 },
                WlArgument { i: 0 },
                WlArgument {
                    i: i32::try_from(active.phys_w).unwrap_or(1),
                },
                WlArgument {
                    i: i32::try_from(active.phys_h).unwrap_or(1),
                },
            ];
            let _ = (globals.proxy_marshal_array_flags)(
                globals.cursor_surface,
                WL_SURFACE_DAMAGE_BUFFER,
                core::ptr::null(),
                surf_ver,
                0,
                dmg_args.as_mut_ptr(),
            );
        } else {
            let mut dmg_args = [
                WlArgument { i: 0 },
                WlArgument { i: 0 },
                WlArgument { i: plan.logical_w },
                WlArgument { i: plan.logical_h },
            ];
            let _ = (globals.proxy_marshal_array_flags)(
                globals.cursor_surface,
                WL_SURFACE_DAMAGE,
                core::ptr::null(),
                surf_ver,
                0,
                dmg_args.as_mut_ptr(),
            );
        }
        if plan.use_viewporter {
            let mut dst_args = [
                WlArgument { i: plan.logical_w },
                WlArgument { i: plan.logical_h },
            ];
            let _ = (globals.proxy_marshal_array_flags)(
                globals.cursor_viewport,
                WP_VIEWPORT_SET_DESTINATION,
                core::ptr::null(),
                1,
                0,
                dst_args.as_mut_ptr(),
            );
        } else if surf_ver >= 3 {
            let mut scale_args = [WlArgument {
                i: plan.buffer_scale,
            }];
            let _ = (globals.proxy_marshal_array_flags)(
                globals.cursor_surface,
                WL_SURFACE_SET_BUFFER_SCALE,
                core::ptr::null(),
                surf_ver,
                0,
                scale_args.as_mut_ptr(),
            );
        }
        let _ = (globals.proxy_marshal_array_flags)(
            globals.cursor_surface,
            WL_SURFACE_COMMIT,
            core::ptr::null(),
            surf_ver,
            0,
            core::ptr::null_mut(),
        );
        let ptr_ver = (globals.proxy_get_version)(globals.pointer);
        let mut cursor_args = [
            WlArgument {
                u: globals.pointer_enter_serial,
            },
            WlArgument {
                o: globals.cursor_surface,
            },
            WlArgument { i: plan.hotspot_x },
            WlArgument { i: plan.hotspot_y },
        ];
        let _ = (globals.proxy_marshal_array_flags)(
            globals.pointer,
            WL_POINTER_SET_CURSOR,
            core::ptr::null(),
            ptr_ver,
            0,
            cursor_args.as_mut_ptr(),
        );
    }
    true
}

pub(super) fn apply_wayland_cursor_visibility(globals: &mut RegistryGlobals) {
    if globals.pointer.is_null() || !globals.pointer_inside {
        return;
    }
    let send_null_cursor = |g: &RegistryGlobals| {
        let mut args = [
            WlArgument {
                u: g.pointer_enter_serial,
            },
            WlArgument {
                o: core::ptr::null_mut(),
            },
            WlArgument { i: 0 },
            WlArgument { i: 0 },
        ];
        // SAFETY: `wl_pointer.set_cursor(serial, NULL, 0, 0)` sesuai `wayland.xml`.
        unsafe {
            let ptr_ver = (g.proxy_get_version)(g.pointer);
            let _ = (g.proxy_marshal_array_flags)(
                g.pointer,
                WL_POINTER_SET_CURSOR,
                core::ptr::null(),
                ptr_ver,
                0,
                args.as_mut_ptr(),
            );
        }
    };
    if globals.cursor_hidden {
        send_null_cursor(globals);
        globals.last_attached_was_custom = false;
        return;
    }
    match plan_visible_cursor_action(
        globals.active_custom_cursor.is_some(),
        !globals.cursor_shape_device.is_null(),
        globals.last_attached_was_custom,
    ) {
        VisibleCursorAction::AttachCustom => {
            if let Some(active) = globals.active_custom_cursor
                && apply_active_custom_cursor(globals, active)
            {
                globals.last_attached_was_custom = true;
                for entry in &globals.cursor_cache.entries {
                    if entry.payload.buffer == active.buffer {
                        entry.payload.in_use.store(true, Ordering::Release);
                        break;
                    }
                }
            }
        }
        VisibleCursorAction::SetSystemShape => {
            let shape = if globals.active_cursor_shape == 0 {
                WP_CURSOR_SHAPE_DEFAULT
            } else {
                globals.active_cursor_shape
            };
            let mut args = [
                WlArgument {
                    u: globals.pointer_enter_serial,
                },
                WlArgument { u: shape },
            ];
            // SAFETY: `wp_cursor_shape_device_v1.set_shape(serial, shape)` memulihkan kursor sistem aktif.
            unsafe {
                let _ = (globals.proxy_marshal_array_flags)(
                    globals.cursor_shape_device,
                    WP_CURSOR_SHAPE_DEV_SET_SHAPE,
                    core::ptr::null(),
                    1,
                    0,
                    args.as_mut_ptr(),
                );
            }
            globals.last_attached_was_custom = false;
        }
        VisibleCursorAction::ClearToNull => {
            send_null_cursor(globals);
            globals.last_attached_was_custom = false;
        }
        VisibleCursorAction::NoOp => {}
    }
}

pub(super) unsafe extern "C" fn on_ptr_enter(
    data: *mut c_void,
    _ptr: *mut c_void,
    serial: u32,
    surf: *mut c_void,
    sx: i32,
    sy: i32,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.pointer_enter_serial = serial;
        globals.pointer_inside = true;
        globals.pointer_surface = surf;
        apply_wayland_cursor_visibility(globals);
        let ev = WaylandInputEvent::PointerMotion {
            x: f64::from(sx) / 256.0,
            y: f64::from(sy) / 256.0,
            time_ms: globals.last_motion_time,
        };
        globals
            .pending_frame
            .push_event(ev, globals.pointer_version, &mut globals.input_events);
    }
}
pub(super) unsafe extern "C" fn on_ptr_leave(
    data: *mut c_void,
    _ptr: *mut c_void,
    _serial: u32,
    surf: *mut c_void,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.pointer_inside = false;
        if globals.pointer_surface == surf {
            globals.pointer_surface = core::ptr::null_mut();
        }
        globals.pending_frame.push_event(
            WaylandInputEvent::PointerLeave,
            globals.pointer_version,
            &mut globals.input_events,
        );
    }
}
pub(super) unsafe extern "C" fn on_ptr_motion(
    data: *mut c_void,
    _ptr: *mut c_void,
    time_ms: u32,
    sx: i32,
    sy: i32,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.last_motion_time = time_ms;
        let ev = WaylandInputEvent::PointerMotion {
            x: f64::from(sx) / 256.0,
            y: f64::from(sy) / 256.0,
            time_ms,
        };
        globals
            .pending_frame
            .push_event(ev, globals.pointer_version, &mut globals.input_events);
    }
}
pub(super) unsafe extern "C" fn on_ptr_button(
    data: *mut c_void,
    _ptr: *mut c_void,
    _serial: u32,
    time_ms: u32,
    button: u32,
    state: u32,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        let ev = WaylandInputEvent::PointerButton {
            button,
            pressed: state != 0,
            time_ms,
        };
        globals
            .pending_frame
            .push_event(ev, globals.pointer_version, &mut globals.input_events);
    }
}
