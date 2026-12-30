// Copyright (c) budicuy by dolphin developer 2026
//! Deskriptor `wl_interface` dan `wl_message` statis untuk seluruh protokol Wayland.

use std::sync::OnceLock;
use super::*;

/// ScalingInterfaces - Kumpulan pointer `'static` `WlInterface` untuk `wp_viewporter` dan `wp_fractional_scale_v1`.
#[derive(Clone, Copy)]
pub struct ScalingInterfaces {
    /// Pointer `wp_viewporter_interface`.
    pub viewporter: *const WlInterface,
    /// Pointer `wp_viewport_interface`.
    pub viewport: *const WlInterface,
    /// Pointer `wp_fractional_scale_manager_v1_interface`.
    pub fractional_scale_manager: *const WlInterface,
    /// Pointer `wp_fractional_scale_v1_interface`.
    pub fractional_scale: *const WlInterface,
}

// SAFETY: Seluruh pointer merujuk alokasi `Box::leak` immutable di dalam `OnceLock`.
unsafe impl Send for ScalingInterfaces {}
// SAFETY: Seluruh pointer merujuk alokasi `Box::leak` immutable di dalam `OnceLock`.
unsafe impl Sync for ScalingInterfaces {}

static SCALING_INTERFACES: OnceLock<ScalingInterfaces> = OnceLock::new();

impl ScalingInterfaces {
    /// init - Menginisialisasi tabel protokol `wp_viewporter` dan `wp_fractional_scale_v1` sekali seumur proses.
    ///
    /// # Parameters
    /// - `wl_surface_iface`: Pointer `wl_surface_interface` dari `libwayland-client.so.0`.
    ///
    /// # Returns
    /// Kumpulan pointer `'static` ke definisi `WlInterface` v1.
    ///
    /// # Context
    /// Aman dipanggil dari thread mana pun; diinisialisasi tepat sekali lewat `OnceLock`.
    pub fn init(wl_surface_iface: *const WlInterface) -> Self {
        *SCALING_INTERFACES.get_or_init(|| Self::build(wl_surface_iface))
    }

    pub(super) fn build(wl_surface_iface: *const WlInterface) -> Self {
        let null_types = leak_types(vec![core::ptr::null(); 4]);

        let viewport_iface = leak_interface(WlInterface {
            name: c"wp_viewport".as_ptr(),
            version: 1,
            method_count: 3,
            methods: leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_source".as_ptr(),
                    signature: c"ffff".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_destination".as_ptr(),
                    signature: c"ii".as_ptr(),
                    types: null_types,
                },
            ]),
            event_count: 0,
            events: core::ptr::null(),
        });

        let viewporter_iface = leak_interface(WlInterface {
            name: c"wp_viewporter".as_ptr(),
            version: 1,
            method_count: 2,
            methods: leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"get_viewport".as_ptr(),
                    signature: c"no".as_ptr(),
                    types: leak_types(vec![viewport_iface, wl_surface_iface]),
                },
            ]),
            event_count: 0,
            events: core::ptr::null(),
        });

        let fractional_scale_iface = leak_interface(WlInterface {
            name: c"wp_fractional_scale_v1".as_ptr(),
            version: 1,
            method_count: 1,
            methods: leak_messages(vec![WlMessage {
                name: c"destroy".as_ptr(),
                signature: c"".as_ptr(),
                types: null_types,
            }]),
            event_count: 1,
            events: leak_messages(vec![WlMessage {
                name: c"preferred_scale".as_ptr(),
                signature: c"u".as_ptr(),
                types: null_types,
            }]),
        });

        let fractional_scale_manager_iface = leak_interface(WlInterface {
            name: c"wp_fractional_scale_manager_v1".as_ptr(),
            version: 1,
            method_count: 2,
            methods: leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"get_fractional_scale".as_ptr(),
                    signature: c"no".as_ptr(),
                    types: leak_types(vec![fractional_scale_iface, wl_surface_iface]),
                },
            ]),
            event_count: 0,
            events: core::ptr::null(),
        });

        Self {
            viewporter: viewporter_iface,
            viewport: viewport_iface,
            fractional_scale_manager: fractional_scale_manager_iface,
            fractional_scale: fractional_scale_iface,
        }
    }
}

/// CursorShapeInterfaces - Kumpulan pointer `'static` `WlInterface` untuk `cursor-shape-v1`.
#[derive(Clone, Copy)]
pub struct CursorShapeInterfaces {
    /// Pointer `wp_cursor_shape_manager_v1_interface`.
    pub manager: *const WlInterface,
    /// Pointer `wp_cursor_shape_device_v1_interface`.
    pub device: *const WlInterface,
}

// SAFETY: Seluruh pointer merujuk alokasi `Box::leak` immutable di dalam `OnceLock`.
unsafe impl Send for CursorShapeInterfaces {}
// SAFETY: Seluruh pointer merujuk alokasi `Box::leak` immutable di dalam `OnceLock`.
unsafe impl Sync for CursorShapeInterfaces {}

static CURSOR_SHAPE_INTERFACES: OnceLock<CursorShapeInterfaces> = OnceLock::new();

impl CursorShapeInterfaces {
    /// init - Menginisialisasi descriptor `cursor-shape-v1` sekali dan mengembalikannya.
    pub fn init(wl_pointer_iface: *const WlInterface) -> Self {
        *CURSOR_SHAPE_INTERFACES.get_or_init(|| Self::build(wl_pointer_iface))
    }

    pub(super) fn build(wl_pointer_iface: *const WlInterface) -> Self {
        let null_types = leak_types(vec![core::ptr::null(); 2]);
        let device_iface = leak_interface(WlInterface {
            name: c"wp_cursor_shape_device_v1".as_ptr(),
            version: 1,
            method_count: 2,
            methods: leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_shape".as_ptr(),
                    signature: c"uu".as_ptr(),
                    types: null_types,
                },
            ]),
            event_count: 0,
            events: core::ptr::null(),
        });
        let manager_iface = leak_interface(WlInterface {
            name: c"wp_cursor_shape_manager_v1".as_ptr(),
            version: 1,
            method_count: 3,
            methods: leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"get_pointer".as_ptr(),
                    signature: c"no".as_ptr(),
                    types: leak_types(vec![device_iface, wl_pointer_iface]),
                },
                WlMessage {
                    name: c"get_tablet_tool_v2".as_ptr(),
                    signature: c"no".as_ptr(),
                    types: leak_types(vec![device_iface, core::ptr::null()]),
                },
            ]),
            event_count: 0,
            events: core::ptr::null(),
        });
        Self {
            manager: manager_iface,
            device: device_iface,
        }
    }
}

/// ToplevelIconInterfaces - Kumpulan pointer `'static` `WlInterface` untuk `xdg-toplevel-icon-v1`.
#[derive(Clone, Copy)]
pub struct ToplevelIconInterfaces {
    /// Pointer `xdg_toplevel_icon_manager_v1_interface`.
    pub manager: *const WlInterface,
    /// Pointer `xdg_toplevel_icon_v1_interface`.
    pub icon: *const WlInterface,
}

// SAFETY: Seluruh pointer merujuk alokasi `Box::leak` immutable di dalam `OnceLock`.
unsafe impl Send for ToplevelIconInterfaces {}
// SAFETY: Seluruh pointer merujuk alokasi `Box::leak` immutable di dalam `OnceLock`.
unsafe impl Sync for ToplevelIconInterfaces {}

static TOPLEVEL_ICON_INTERFACES: OnceLock<ToplevelIconInterfaces> = OnceLock::new();

impl ToplevelIconInterfaces {
    /// init - Menginisialisasi descriptor `xdg-toplevel-icon-v1` sekali dan mengembalikannya.
    pub fn init(
        xdg_toplevel_iface: *const WlInterface,
        wl_buffer_iface: *const WlInterface,
    ) -> Self {
        *TOPLEVEL_ICON_INTERFACES
            .get_or_init(|| Self::build(xdg_toplevel_iface, wl_buffer_iface))
    }

    pub(super) fn build(
        xdg_toplevel_iface: *const WlInterface,
        wl_buffer_iface: *const WlInterface,
    ) -> Self {
        let null_types = leak_types(vec![core::ptr::null(); 2]);
        let icon_iface = leak_interface(WlInterface {
            name: c"xdg_toplevel_icon_v1".as_ptr(),
            version: 1,
            method_count: 3,
            methods: leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_name".as_ptr(),
                    signature: c"s".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"add_buffer".as_ptr(),
                    signature: c"oi".as_ptr(),
                    types: leak_types(vec![wl_buffer_iface, core::ptr::null()]),
                },
            ]),
            event_count: 0,
            events: core::ptr::null(),
        });
        let manager_iface = leak_interface(WlInterface {
            name: c"xdg_toplevel_icon_manager_v1".as_ptr(),
            version: 1,
            method_count: 3,
            methods: leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"create_icon".as_ptr(),
                    signature: c"n".as_ptr(),
                    types: leak_types(vec![icon_iface]),
                },
                WlMessage {
                    name: c"set_icon".as_ptr(),
                    signature: c"o?o".as_ptr(),
                    types: leak_types(vec![xdg_toplevel_iface, icon_iface]),
                },
            ]),
            event_count: 2,
            events: leak_messages(vec![
                WlMessage {
                    name: c"icon_size".as_ptr(),
                    signature: c"i".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"done".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
            ]),
        });
        Self {
            manager: manager_iface,
            icon: icon_iface,
        }
    }
}

/// UnstablePointerInterfaces - Kumpulan pointer `'static` `WlInterface` untuk unstable pointer v1.
#[derive(Clone, Copy)]
pub struct UnstablePointerInterfaces {
    /// Pointer `zwp_relative_pointer_manager_v1_interface`.
    pub relative_pointer_manager: *const WlInterface,
    /// Pointer `zwp_relative_pointer_v1_interface`.
    pub relative_pointer: *const WlInterface,
    /// Pointer `zwp_pointer_constraints_v1_interface`.
    pub pointer_constraints: *const WlInterface,
    /// Pointer `zwp_locked_pointer_v1_interface`.
    pub locked_pointer: *const WlInterface,
    /// Pointer `zwp_confined_pointer_v1_interface`.
    pub confined_pointer: *const WlInterface,
}

// SAFETY: Seluruh pointer merujuk alokasi `Box::leak` immutable di dalam `OnceLock`.
unsafe impl Send for UnstablePointerInterfaces {}
// SAFETY: Seluruh pointer merujuk alokasi `Box::leak` immutable di dalam `OnceLock`.
unsafe impl Sync for UnstablePointerInterfaces {}

static UNSTABLE_PTR_INTERFACES: OnceLock<UnstablePointerInterfaces> = OnceLock::new();

impl UnstablePointerInterfaces {
    /// init - Menginisialisasi tabel protokol unstable pointer v1 sekali seumur proses.
    pub fn init(
        wl_surface_iface: *const WlInterface,
        wl_pointer_iface: *const WlInterface,
    ) -> Self {
        *UNSTABLE_PTR_INTERFACES.get_or_init(|| Self::build(wl_surface_iface, wl_pointer_iface))
    }

    pub(super) fn build(
        wl_surface_iface: *const WlInterface,
        wl_pointer_iface: *const WlInterface,
    ) -> Self {
        let null_types = leak_types(vec![core::ptr::null(); 6]);
        let rel_ptr_box = Box::leak(Box::new(WlInterface {
            name: c"zwp_relative_pointer_v1".as_ptr(),
            version: 1,
            method_count: 1,
            methods: leak_messages(vec![WlMessage {
                name: c"destroy".as_ptr(),
                signature: c"".as_ptr(),
                types: null_types,
            }]),
            event_count: 1,
            events: leak_messages(vec![WlMessage {
                name: c"relative_motion".as_ptr(),
                signature: c"uuffff".as_ptr(),
                types: null_types,
            }]),
        }));
        let rel_ptr_iface: *const WlInterface = rel_ptr_box;

        let rel_mgr_iface = leak_interface(WlInterface {
            name: c"zwp_relative_pointer_manager_v1".as_ptr(),
            version: 1,
            method_count: 2,
            methods: leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"get_relative_pointer".as_ptr(),
                    signature: c"no".as_ptr(),
                    types: leak_types(vec![rel_ptr_iface, wl_pointer_iface]),
                },
            ]),
            event_count: 0,
            events: core::ptr::null(),
        });

        let locked_ptr_iface = leak_interface(WlInterface {
            name: c"zwp_locked_pointer_v1".as_ptr(),
            version: 1,
            method_count: 3,
            methods: leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_cursor_position_hint".as_ptr(),
                    signature: c"ff".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_region".as_ptr(),
                    signature: c"?o".as_ptr(),
                    types: null_types,
                },
            ]),
            event_count: 2,
            events: leak_messages(vec![
                WlMessage {
                    name: c"locked".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"unlocked".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
            ]),
        });

        let confined_ptr_iface = leak_interface(WlInterface {
            name: c"zwp_confined_pointer_v1".as_ptr(),
            version: 1,
            method_count: 2,
            methods: leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_region".as_ptr(),
                    signature: c"?o".as_ptr(),
                    types: null_types,
                },
            ]),
            event_count: 2,
            events: leak_messages(vec![
                WlMessage {
                    name: c"confined".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"unconfined".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
            ]),
        });

        let lock_types = leak_types(vec![
            locked_ptr_iface,
            wl_surface_iface,
            wl_pointer_iface,
            core::ptr::null(),
            core::ptr::null(),
        ]);
        let confine_types = leak_types(vec![
            confined_ptr_iface,
            wl_surface_iface,
            wl_pointer_iface,
            core::ptr::null(),
            core::ptr::null(),
        ]);

        let constraints_iface = leak_interface(WlInterface {
            name: c"zwp_pointer_constraints_v1".as_ptr(),
            version: 1,
            method_count: 3,
            methods: leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"lock_pointer".as_ptr(),
                    signature: c"noo?ou".as_ptr(),
                    types: lock_types,
                },
                WlMessage {
                    name: c"confine_pointer".as_ptr(),
                    signature: c"noo?ou".as_ptr(),
                    types: confine_types,
                },
            ]),
            event_count: 0,
            events: core::ptr::null(),
        });

        Self {
            relative_pointer_manager: rel_mgr_iface,
            relative_pointer: rel_ptr_iface,
            pointer_constraints: constraints_iface,
            locked_pointer: locked_ptr_iface,
            confined_pointer: confined_ptr_iface,
        }
    }
}

/// XdgShellInterfaces - Kumpulan pointer `'static` `WlInterface` untuk `xdg-shell` v7.
#[derive(Clone, Copy)]
pub struct XdgShellInterfaces {
    /// Pointer `xdg_wm_base_interface`.
    pub wm_base: *const WlInterface,
    /// Pointer `xdg_surface_interface`.
    pub surface: *const WlInterface,
    /// Pointer `xdg_toplevel_interface`.
    pub toplevel: *const WlInterface,
}

// SAFETY: Seluruh pointer merujuk alokasi `Box::leak` immutable di dalam `OnceLock`.
unsafe impl Send for XdgShellInterfaces {}
// SAFETY: Seluruh pointer merujuk alokasi `Box::leak` immutable di dalam `OnceLock`.
unsafe impl Sync for XdgShellInterfaces {}

fn leak_types(types: Vec<*const WlInterface>) -> *const *const WlInterface {
    Box::leak(types.into_boxed_slice()).as_ptr()
}

fn leak_messages(msgs: Vec<WlMessage>) -> *const WlMessage {
    Box::leak(msgs.into_boxed_slice()).as_ptr()
}

fn leak_interface(iface: WlInterface) -> *const WlInterface {
    Box::leak(Box::new(iface))
}

static XDG_INTERFACES: OnceLock<XdgShellInterfaces> = OnceLock::new();

impl XdgShellInterfaces {
    /// init - Menginisialisasi tabel `xdg-shell` v7 sekali seumur proses.
    ///
    /// # Parameters
    /// - `wl_surface_iface`: Pointer `wl_surface_interface` dari `libwayland-client.so.0`.
    /// - `wl_seat_iface`: Pointer `wl_seat_interface` dari `libwayland-client.so.0`.
    /// - `wl_output_iface`: Pointer `wl_output_interface` dari `libwayland-client.so.0`.
    ///
    /// # Returns
    /// `XdgShellInterfaces` dengan seluruh signature tepat sesuai `xdg-shell.xml` v7.
    pub fn init(
        wl_surface_iface: *const WlInterface,
        wl_seat_iface: *const WlInterface,
        wl_output_iface: *const WlInterface,
    ) -> Self {
        *XDG_INTERFACES.get_or_init(|| Self::build(wl_surface_iface, wl_seat_iface, wl_output_iface))
    }

    pub(super) fn build(
        wl_surface_iface: *const WlInterface,
        wl_seat_iface: *const WlInterface,
        wl_output_iface: *const WlInterface,
    ) -> Self {
        {
            let null_types = leak_types(vec![core::ptr::null(); 4]);

            let positioner = leak_interface(WlInterface {
                name: c"xdg_positioner".as_ptr(),
                version: 7,
                method_count: 0,
                methods: core::ptr::null(),
                event_count: 0,
                events: core::ptr::null(),
            });
            let popup = leak_interface(WlInterface {
                name: c"xdg_popup".as_ptr(),
                version: 7,
                method_count: 0,
                methods: core::ptr::null(),
                event_count: 0,
                events: core::ptr::null(),
            });

            // Buat slot terlebih dulu lalu isi pointer silang agar referensi `types[]` valid.
            let wm_base_box = Box::leak(Box::new(WlInterface {
                name: c"xdg_wm_base".as_ptr(),
                version: 7,
                method_count: 0,
                methods: core::ptr::null(),
                event_count: 0,
                events: core::ptr::null(),
            }));
            let surface_box = Box::leak(Box::new(WlInterface {
                name: c"xdg_surface".as_ptr(),
                version: 7,
                method_count: 0,
                methods: core::ptr::null(),
                event_count: 0,
                events: core::ptr::null(),
            }));
            let toplevel_box = Box::leak(Box::new(WlInterface {
                name: c"xdg_toplevel".as_ptr(),
                version: 7,
                method_count: 0,
                methods: core::ptr::null(),
                event_count: 0,
                events: core::ptr::null(),
            }));

            let wm_base_ptr: *const WlInterface = wm_base_box;
            let surface_ptr: *const WlInterface = surface_box;
            let toplevel_ptr: *const WlInterface = toplevel_box;

            // xdg_wm_base: 4 requests, 1 event.
            let wm_base_methods = leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"create_positioner".as_ptr(),
                    signature: c"n".as_ptr(),
                    types: leak_types(vec![positioner]),
                },
                WlMessage {
                    name: c"get_xdg_surface".as_ptr(),
                    signature: c"no".as_ptr(),
                    types: leak_types(vec![surface_ptr, wl_surface_iface]),
                },
                WlMessage {
                    name: c"pong".as_ptr(),
                    signature: c"u".as_ptr(),
                    types: null_types,
                },
            ]);
            let wm_base_events = leak_messages(vec![WlMessage {
                name: c"ping".as_ptr(),
                signature: c"u".as_ptr(),
                types: null_types,
            }]);
            wm_base_box.method_count = 4;
            wm_base_box.methods = wm_base_methods;
            wm_base_box.event_count = 1;
            wm_base_box.events = wm_base_events;

            // xdg_surface: 5 requests, 1 event.
            let surface_methods = leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"get_toplevel".as_ptr(),
                    signature: c"n".as_ptr(),
                    types: leak_types(vec![toplevel_ptr]),
                },
                WlMessage {
                    name: c"get_popup".as_ptr(),
                    signature: c"n?oo".as_ptr(),
                    types: leak_types(vec![popup, surface_ptr, positioner]),
                },
                WlMessage {
                    name: c"set_window_geometry".as_ptr(),
                    signature: c"iiii".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"ack_configure".as_ptr(),
                    signature: c"u".as_ptr(),
                    types: null_types,
                },
            ]);
            let surface_events = leak_messages(vec![WlMessage {
                name: c"configure".as_ptr(),
                signature: c"u".as_ptr(),
                types: null_types,
            }]);
            surface_box.method_count = 5;
            surface_box.methods = surface_methods;
            surface_box.event_count = 1;
            surface_box.events = surface_events;

            // xdg_toplevel: 14 requests, 4 events.
            let seat_types = leak_types(vec![
                wl_seat_iface,
                core::ptr::null(),
                core::ptr::null(),
                core::ptr::null(),
            ]);
            let toplevel_methods = leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_parent".as_ptr(),
                    signature: c"?o".as_ptr(),
                    types: leak_types(vec![toplevel_ptr]),
                },
                WlMessage {
                    name: c"set_title".as_ptr(),
                    signature: c"s".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_app_id".as_ptr(),
                    signature: c"s".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"show_window_menu".as_ptr(),
                    signature: c"ouii".as_ptr(),
                    types: seat_types,
                },
                WlMessage {
                    name: c"move".as_ptr(),
                    signature: c"ou".as_ptr(),
                    types: seat_types,
                },
                WlMessage {
                    name: c"resize".as_ptr(),
                    signature: c"ouu".as_ptr(),
                    types: seat_types,
                },
                WlMessage {
                    name: c"set_max_size".as_ptr(),
                    signature: c"ii".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_min_size".as_ptr(),
                    signature: c"ii".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_maximized".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"unset_maximized".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_fullscreen".as_ptr(),
                    signature: c"?o".as_ptr(),
                    types: leak_types(vec![wl_output_iface]),
                },
                WlMessage {
                    name: c"unset_fullscreen".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_minimized".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
            ]);
            let toplevel_events = leak_messages(vec![
                WlMessage {
                    name: c"configure".as_ptr(),
                    signature: c"iia".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"close".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"configure_bounds".as_ptr(),
                    signature: c"4ii".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"wm_capabilities".as_ptr(),
                    signature: c"5a".as_ptr(),
                    types: null_types,
                },
            ]);
            toplevel_box.method_count = 14;
            toplevel_box.methods = toplevel_methods;
            toplevel_box.event_count = 4;
            toplevel_box.events = toplevel_events;

            Self {
                wm_base: wm_base_ptr,
                surface: surface_ptr,
                toplevel: toplevel_ptr,
            }
        }
    }
}

