// Copyright (c) budicuy by dolphin developer 2026
//! Constraint pointer, kursor kustom ARGB8888, roundtrip, event pump, dan `Drop` koneksi Wayland.

use super::*;
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::backend::wayland::protocol::{
    WL_MARSHAL_FLAG_DESTROY, WL_SHM_CREATE_POOL, WL_SHM_POOL_CREATE_BUFFER, WL_SHM_POOL_DESTROY,
    WL_SURFACE_COMMIT, WP_CURSOR_SHAPE_DEFAULT, WP_VIEWPORTER_GET_VIEWPORT, WlArgument,
    ZWP_CONFINED_PTR_DESTROY, ZWP_LOCKED_PTR_DESTROY, ZWP_LOCKED_PTR_SET_CURSOR_POSITION_HINT,
    ZWP_PTR_CONSTRAINTS_CONFINE_POINTER, ZWP_PTR_CONSTRAINTS_LIFETIME_PERSISTENT,
    ZWP_PTR_CONSTRAINTS_LOCK_POINTER, ZWP_REL_PTR_DESTROY, ZWP_REL_PTR_MGR_GET_RELATIVE_POINTER,
};
use windows_runtime::input::cursor_bitmap::{
    MAX_CURSOR_DIM, WL_SHM_FORMAT_ARGB8888,
};
use windows_runtime::input::input_fabric::PointerConstraintMode;


impl WaylandConnection {
    fn current_constraint(&self) -> ActiveConstraint {
        if !self.globals.locked_pointer.is_null() {
            ActiveConstraint::Locked(self.globals.locked_surface)
        } else if !self.globals.confined_pointer.is_null() {
            ActiveConstraint::Confined(self.globals.confined_surface)
        } else {
            ActiveConstraint::None
        }
    }

    pub(super) fn emit_locked_pointer_teardown(
        locked_ptr: *mut c_void,
        locked_surface: *mut c_void,
        hint_logical_pos: Option<(f64, f64)>,
        mut marshal: impl FnMut(*mut c_void, u32, u32, *mut WlArgument),
    ) {
        if let Some((hx, hy)) = hint_logical_pos {
            let mut hint_args = [
                WlArgument {
                    i: double_to_wl_fixed(hx),
                },
                WlArgument {
                    i: double_to_wl_fixed(hy),
                },
            ];
            marshal(
                locked_ptr,
                ZWP_LOCKED_PTR_SET_CURSOR_POSITION_HINT,
                0,
                hint_args.as_mut_ptr(),
            );
            if !locked_surface.is_null() {
                // `set_cursor_position_hint` bersifat double-buffered; wajib commit surface
                // sebelum proxy `zwp_locked_pointer_v1` dihancurkan agar compositor melakukan warp.
                marshal(locked_surface, WL_SURFACE_COMMIT, 0, core::ptr::null_mut());
            }
        }
        marshal(
            locked_ptr,
            ZWP_LOCKED_PTR_DESTROY,
            WL_MARSHAL_FLAG_DESTROY,
            core::ptr::null_mut(),
        );
    }

    fn destroy_active_constraint(&mut self, hint_logical_pos: Option<(f64, f64)>) {
        // SAFETY: Menghancurkan proxy child sebelum constraint baru dibuat atau permukaan dilepas.
        unsafe {
            if !self.globals.locked_pointer.is_null() {
                let p = self.globals.locked_pointer;
                let surf = self.globals.locked_surface;
                Self::emit_locked_pointer_teardown(
                    p,
                    surf,
                    hint_logical_pos,
                    |proxy, op, flags, args| {
                        let _ = (self.lib.proxy_marshal_array_flags)(
                            proxy,
                            op,
                            core::ptr::null(),
                            1,
                            flags,
                            args,
                        );
                    },
                );
                self.globals.locked_pointer = core::ptr::null_mut();
            }
            if !self.globals.confined_pointer.is_null() {
                let p = self.globals.confined_pointer;
                let _ = (self.lib.proxy_marshal_array_flags)(
                    p,
                    ZWP_CONFINED_PTR_DESTROY,
                    core::ptr::null(),
                    1,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
                self.globals.confined_pointer = core::ptr::null_mut();
            }
            if !self.globals.relative_pointer.is_null() {
                let p = self.globals.relative_pointer;
                let _ = (self.lib.proxy_marshal_array_flags)(
                    p,
                    ZWP_REL_PTR_DESTROY,
                    core::ptr::null(),
                    1,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
                self.globals.relative_pointer = core::ptr::null_mut();
            }
            if !self.display.is_null() {
                let _ = (self.lib.display_flush)(self.display);
            }
        }
        self.globals.locked_surface = core::ptr::null_mut();
        self.globals.confined_surface = core::ptr::null_mut();
        self.globals.pointer_locked = false;
        self.globals.pointer_confined = false;
    }

    /// apply_pointer_constraint - Menerapkan mode `Free`/`Confined`/`Locked` dengan destruksi
    /// constraint lama sebelum membuat constraint baru dan mengirim posisi hint saat melepas `Locked`.
    pub fn apply_pointer_constraint(
        &mut self,
        window: &WaylandWindowHandle,
        mode: PointerConstraintMode,
        hint_logical_pos: Option<(f64, f64)>,
    ) -> bool {
        let target_surface = window.surface.cast::<c_void>();
        let desired = match mode {
            PointerConstraintMode::Free => ActiveConstraint::None,
            PointerConstraintMode::Confined(_) => ActiveConstraint::Confined(target_surface),
            PointerConstraintMode::Locked(_) => ActiveConstraint::Locked(target_surface),
        };
        let plan = plan_constraint_transition(self.current_constraint(), desired);
        if !plan.destroy_existing && !plan.create_new {
            return !matches!(desired, ActiveConstraint::None);
        }
        if plan.destroy_existing {
            self.destroy_active_constraint(if plan.send_position_hint {
                hint_logical_pos
            } else {
                None
            });
        }
        if !plan.create_new {
            return false;
        }
        if self.globals.pointer.is_null()
            || self.globals.pointer_constraints.is_null()
            || window.surface.is_null()
        {
            return false;
        }
        let globals_ptr = core::ptr::from_mut(self.globals.as_mut()).cast::<c_void>();
        match desired {
            ActiveConstraint::None => false,
            ActiveConstraint::Confined(_) => {
                let mut confine_args = [
                    WlArgument {
                        o: core::ptr::null_mut(),
                    },
                    WlArgument {
                        o: target_surface,
                    },
                    WlArgument {
                        o: self.globals.pointer,
                    },
                    WlArgument {
                        o: core::ptr::null_mut(),
                    },
                    WlArgument {
                        u: ZWP_PTR_CONSTRAINTS_LIFETIME_PERSISTENT,
                    },
                ];
                // SAFETY: `pointer_constraints`, `target_surface`, dan `pointer` valid;
                // constraint lama sudah dihancurkan di atas.
                unsafe {
                    let confined = (self.lib.proxy_marshal_array_flags)(
                        self.globals.pointer_constraints,
                        ZWP_PTR_CONSTRAINTS_CONFINE_POINTER,
                        self.lib.unstable_ptr.confined_pointer,
                        1,
                        0,
                        confine_args.as_mut_ptr(),
                    );
                    if confined.is_null() {
                        return false;
                    }
                    let _ = (self.lib.proxy_add_listener)(
                        confined,
                        core::ptr::from_ref(&CONFINED_POINTER_LISTENER).cast(),
                        globals_ptr,
                    );
                    self.globals.confined_pointer = confined;
                    self.globals.confined_surface = target_surface;
                    self.globals.pointer_confined = true;
                    let _ = (self.lib.display_flush)(self.display);
                }
                true
            }
            ActiveConstraint::Locked(_) => {
                if self.globals.relative_pointer_manager.is_null() {
                    return false;
                }
                let created_rel_ptr = self.globals.relative_pointer.is_null();
                // SAFETY: `relative_pointer_manager`, `pointer_constraints`, `pointer`, dan `wl_surface` valid.
                unsafe {
                    if created_rel_ptr {
                        let mut rel_args = [
                            WlArgument {
                                o: core::ptr::null_mut(),
                            },
                            WlArgument {
                                o: self.globals.pointer,
                            },
                        ];
                        let rel_ptr = (self.lib.proxy_marshal_array_flags)(
                            self.globals.relative_pointer_manager,
                            ZWP_REL_PTR_MGR_GET_RELATIVE_POINTER,
                            self.lib.unstable_ptr.relative_pointer,
                            1,
                            0,
                            rel_args.as_mut_ptr(),
                        );
                        if !rel_ptr.is_null() {
                            let _ = (self.lib.proxy_add_listener)(
                                rel_ptr,
                                core::ptr::from_ref(&RELATIVE_POINTER_LISTENER).cast(),
                                globals_ptr,
                            );
                            self.globals.relative_pointer = rel_ptr;
                        }
                    }
                    let mut lock_args = [
                        WlArgument {
                            o: core::ptr::null_mut(),
                        },
                        WlArgument {
                            o: target_surface,
                        },
                        WlArgument {
                            o: self.globals.pointer,
                        },
                        WlArgument {
                            o: core::ptr::null_mut(),
                        },
                        WlArgument {
                            u: ZWP_PTR_CONSTRAINTS_LIFETIME_PERSISTENT,
                        },
                    ];
                    let locked = (self.lib.proxy_marshal_array_flags)(
                        self.globals.pointer_constraints,
                        ZWP_PTR_CONSTRAINTS_LOCK_POINTER,
                        self.lib.unstable_ptr.locked_pointer,
                        1,
                        0,
                        lock_args.as_mut_ptr(),
                    );
                    if locked.is_null() {
                        if created_rel_ptr && !self.globals.relative_pointer.is_null() {
                            let p = self.globals.relative_pointer;
                            let _ = (self.lib.proxy_marshal_array_flags)(
                                p,
                                ZWP_REL_PTR_DESTROY,
                                core::ptr::null(),
                                1,
                                WL_MARSHAL_FLAG_DESTROY,
                                core::ptr::null_mut(),
                            );
                            self.globals.relative_pointer = core::ptr::null_mut();
                        }
                        return false;
                    }
                    let _ = (self.lib.proxy_add_listener)(
                        locked,
                        core::ptr::from_ref(&LOCKED_POINTER_LISTENER).cast(),
                        globals_ptr,
                    );
                    self.globals.locked_pointer = locked;
                    self.globals.locked_surface = target_surface;
                    self.globals.pointer_locked = true;
                    let _ = (self.lib.display_flush)(self.display);
                }
                true
            }
        }
    }

    /// lock_pointer - Mengunci pointer pada `window` melalui unstable pointer v1 bila didukung compositor.
    #[cfg(test)]
    pub fn lock_pointer(&mut self, window: &WaylandWindowHandle) -> bool {
        self.apply_pointer_constraint(
            window,
            PointerConstraintMode::Locked(windows_runtime::input::input_fabric::PointerLockReason::ClipPoint),
            None,
        )
    }

    /// set_custom_cursor_argb8888 - Mengunggah/menggunakan kembali kursor premultiplied `ARGB8888` di `wl_shm` LRU cache.
    pub fn set_custom_cursor_argb8888(
        &mut self,
        hash: u64,
        width: u32,
        height: u32,
        hotspot_x: u32,
        hotspot_y: u32,
        pixels_argb8888: &[u8],
        active_scale_120: u32,
    ) {
        if self.globals.shm.is_null()
            || self.globals.shm_pool_iface.is_null()
            || self.globals.buffer_iface.is_null()
            || width == 0
            || height == 0
            || width > MAX_CURSOR_DIM
            || height > MAX_CURSOR_DIM
        {
            return;
        }
        let Ok(expected) = usize::try_from(width)
            .ok()
            .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
            .and_then(|px| px.checked_mul(4))
            .ok_or(())
        else {
            return;
        };
        let Ok(size_i32) = i32::try_from(expected) else {
            return;
        };
        let Some(stride_u32) = width.checked_mul(4) else {
            return;
        };
        let Ok(stride_i32) = i32::try_from(stride_u32) else {
            return;
        };
        if pixels_argb8888.len() != expected {
            return;
        }
        ensure_cursor_surface_with_iface(&mut self.globals, self.lib.surface_iface);
        if self.globals.cursor_viewport.is_null()
            && !self.globals.cursor_surface.is_null()
            && !self.globals.viewporter.is_null()
            && !self.lib.scaling.viewport.is_null()
        {
            let mut vp_args = [
                WlArgument {
                    o: core::ptr::null_mut(),
                },
                WlArgument {
                    o: self.globals.cursor_surface,
                },
            ];
            // SAFETY: `wp_viewporter.get_viewport` opcode 1 signature `"no"`.
            let vp = unsafe {
                (self.lib.proxy_marshal_array_flags)(
                    self.globals.viewporter,
                    WP_VIEWPORTER_GET_VIEWPORT,
                    self.lib.scaling.viewport,
                    1,
                    0,
                    vp_args.as_mut_ptr(),
                )
            };
            if !vp.is_null() {
                self.globals.cursor_viewport = vp;
            }
        }
        let buffer = if let Some(hit) = self.globals.cursor_cache.get_hit_mut(hash, width, height) {
            hit.buffer
        } else {
            let Some(backing) = CursorShmBacking::create(pixels_argb8888) else {
                return;
            };
            let mut pool_args = [
                WlArgument {
                    o: core::ptr::null_mut(),
                },
                WlArgument {
                    h: backing.fd.as_raw(),
                },
                WlArgument { i: size_i32 },
            ];
            // SAFETY: `wl_shm.create_pool` opcode 0 signature `"nhi"`.
            let pool = unsafe {
                (self.lib.proxy_marshal_array_flags)(
                    self.globals.shm,
                    WL_SHM_CREATE_POOL,
                    self.globals.shm_pool_iface,
                    1,
                    0,
                    pool_args.as_mut_ptr(),
                )
            };
            if pool.is_null() {
                return;
            }
            let mut buf_args = [
                WlArgument {
                    o: core::ptr::null_mut(),
                },
                WlArgument { i: 0 },
                WlArgument {
                    i: i32::try_from(width).unwrap_or(1),
                },
                WlArgument {
                    i: i32::try_from(height).unwrap_or(1),
                },
                WlArgument { i: stride_i32 },
                WlArgument {
                    u: WL_SHM_FORMAT_ARGB8888,
                },
            ];
            // SAFETY: `wl_shm_pool.create_buffer` opcode 0 signature `"niiiiu"`.
            let buf = unsafe {
                (self.lib.proxy_marshal_array_flags)(
                    pool,
                    WL_SHM_POOL_CREATE_BUFFER,
                    self.globals.buffer_iface,
                    1,
                    0,
                    buf_args.as_mut_ptr(),
                )
            };
            if buf.is_null() {
                // SAFETY: Menghancurkan pool bila pembuatan buffer gagal.
                unsafe {
                    let _ = (self.lib.proxy_marshal_array_flags)(
                        pool,
                        WL_SHM_POOL_DESTROY,
                        core::ptr::null(),
                        1,
                        WL_MARSHAL_FLAG_DESTROY,
                        core::ptr::null_mut(),
                    );
                }
                return;
            }
            let mut in_use = Box::new(AtomicBool::new(false));
            let in_use_ptr = core::ptr::from_mut(in_use.as_mut()).cast::<c_void>();
            // SAFETY: `CURSOR_BUFFER_LISTENER` hidup `'static`; `in_use` baru di-drop setelah `wl_buffer.destroy`.
            let _ = unsafe {
                (self.lib.proxy_add_listener)(
                    buf,
                    core::ptr::from_ref(&CURSOR_BUFFER_LISTENER).cast(),
                    in_use_ptr,
                )
            };
            let entry = CursorShmEntry {
                _backing: backing,
                pool,
                buffer: buf,
                in_use,
            };
            let evicted = self
                .globals
                .cursor_cache
                .insert(hash, width, height, entry, |e| e.in_use.load(Ordering::Acquire));
            if let Some(old) = evicted {
                destroy_cursor_shm_entry(&self.globals, old);
            }
            buf
        };
        self.globals.cursor_hidden = false;
        self.globals.active_custom_cursor = Some(ActiveCustomCursorState {
            buffer,
            phys_w: width,
            phys_h: height,
            hotspot_x,
            hotspot_y,
            scale_120: active_scale_120,
        });
        apply_wayland_cursor_visibility(&mut self.globals);
        if !self.display.is_null() {
            // SAFETY: `self.display` valid selama `WaylandConnection` hidup.
            unsafe {
                let _ = (self.lib.display_flush)(self.display);
            }
        }
    }

    /// set_system_cursor_shape - Mengaktifkan kursor sistem standar melalui `wp_cursor_shape_device_v1`.
    pub fn set_system_cursor_shape(&mut self, shape: u32) {
        self.globals.cursor_hidden = false;
        self.globals.active_custom_cursor = None;
        self.globals.active_cursor_shape = if shape == 0 {
            WP_CURSOR_SHAPE_DEFAULT
        } else {
            shape
        };
        apply_wayland_cursor_visibility(&mut self.globals);
        if !self.display.is_null() {
            // SAFETY: `self.display` valid selama `WaylandConnection` hidup.
            unsafe {
                let _ = (self.lib.display_flush)(self.display);
            }
        }
    }

    /// set_cursor_hidden - Menyembunyikan atau memulihkan kursor sistem Wayland pada jendela aktif.
    pub fn set_cursor_hidden(&mut self, hidden: bool) {
        self.globals.cursor_hidden = hidden;
        apply_wayland_cursor_visibility(&mut self.globals);
        if !self.display.is_null() {
            // SAFETY: `self.display` valid selama `WaylandConnection` hidup.
            unsafe {
                let _ = (self.lib.display_flush)(self.display);
            }
        }
    }

    /// unlock_pointer - Menghancurkan proxy `zwp_locked_pointer_v1`, `zwp_confined_pointer_v1`, dan `zwp_relative_pointer_v1`.
    pub fn unlock_pointer(&mut self) {
        self.destroy_active_constraint(None);
    }

}
