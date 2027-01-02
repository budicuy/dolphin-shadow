// Copyright (c) budicuy by dolphin developer 2026
//! Tabel dispatch fungsi Vulkan per-`VkInstance` dan pemetaan `VkPhysicalDevice -> VkInstance`.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// InstanceProcs - Alamat pointer fungsi SysV per-`VkInstance` yang di-intercept oleh bridge.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct InstanceProcs {
    pub(super) create_wayland_surface: usize,
    pub(super) wayland_present_support: usize,
    pub(super) get_surface_formats: usize,
    pub(super) get_surface_formats2: usize,
    pub(super) destroy_instance: usize,
}

impl InstanceProcs {
    fn is_empty(self) -> bool {
        self == Self::default()
    }

    fn merge_from(&mut self, patch: Self) {
        if patch.create_wayland_surface != 0 {
            self.create_wayland_surface = patch.create_wayland_surface;
        }
        if patch.wayland_present_support != 0 {
            self.wayland_present_support = patch.wayland_present_support;
        }
        if patch.get_surface_formats != 0 {
            self.get_surface_formats = patch.get_surface_formats;
        }
        if patch.get_surface_formats2 != 0 {
            self.get_surface_formats2 = patch.get_surface_formats2;
        }
        if patch.destroy_instance != 0 {
            self.destroy_instance = patch.destroy_instance;
        }
    }
}

/// InstanceDispatchTable - Menyimpan proc pointer terisolasi per `VkInstance` tanpa pencampuran lintas instance.
#[derive(Default)]
pub(super) struct InstanceDispatchTable {
    by_instance: HashMap<u64, InstanceProcs>,
    phys_to_instance: HashMap<u64, u64>,
    instance_order: Vec<u64>,
    global_procs: InstanceProcs,
}

impl InstanceDispatchTable {
    fn touch_order(&mut self, instance: u64) {
        self.instance_order.retain(|&id| id != instance);
        self.instance_order.push(instance);
    }

    /// replace_instance_procs - Mengganti penuh entri `instance` agar daur ulang handle tidak mewarisi pointer lama.
    pub(super) fn replace_instance_procs(&mut self, instance: u64, procs: InstanceProcs) {
        if instance == 0 {
            self.global_procs = procs;
            return;
        }
        self.phys_to_instance.retain(|_, owner| *owner != instance);
        self.by_instance.insert(instance, procs);
        self.touch_order(instance);
    }

    /// merge_instance_procs - Menggabungkan field non-zero dari `patch` hanya pada entri `instance` terkait.
    pub(super) fn merge_instance_procs(&mut self, instance: u64, patch: InstanceProcs) {
        if instance == 0 {
            self.global_procs.merge_from(patch);
            return;
        }
        self.by_instance.entry(instance).or_default().merge_from(patch);
        self.touch_order(instance);
    }

    /// record_physical_devices - Memetakan sekumpulan handle `VkPhysicalDevice` ke `instance` pemiliknya.
    pub(super) fn record_physical_devices(&mut self, instance: u64, devices: &[u64]) {
        if instance == 0 {
            return;
        }
        for &dev in devices {
            if dev != 0 {
                self.phys_to_instance.insert(dev, instance);
            }
        }
    }

    /// lookup_by_instance - Mengambil `InstanceProcs` milik `instance` tanpa bocor lintas instance.
    ///
    /// Khusus `instance == 0`, mengembalikan proc global bila tersedia atau seluruh struct
    /// milik instance hidup paling baru secara deterministik.
    pub(super) fn lookup_by_instance(&self, instance: u64) -> InstanceProcs {
        if instance != 0 {
            return self.by_instance.get(&instance).copied().unwrap_or_default();
        }
        if !self.global_procs.is_empty() {
            return self.global_procs;
        }
        self.instance_order
            .last()
            .and_then(|id| self.by_instance.get(id))
            .copied()
            .unwrap_or_default()
    }

    /// lookup_by_physical_device - Mengambil `InstanceProcs` lewat pemilik `VkPhysicalDevice`.
    ///
    /// Mengembalikan `InstanceProcs::default()` apabila handle tidak tercatat atau pemiliknya telah dieviksi.
    pub(super) fn lookup_by_physical_device(&self, phys: u64) -> InstanceProcs {
        let Some(&instance) = self.phys_to_instance.get(&phys) else {
            return InstanceProcs::default();
        };
        self.by_instance.get(&instance).copied().unwrap_or_default()
    }

    /// evict_instance - Menghapus entri `instance` dan seluruh `VkPhysicalDevice` miliknya secara deterministik.
    pub(super) fn evict_instance(&mut self, instance: u64) -> InstanceProcs {
        if instance == 0 {
            return InstanceProcs::default();
        }
        let removed = self.by_instance.remove(&instance).unwrap_or_default();
        self.instance_order.retain(|&id| id != instance);
        self.phys_to_instance.retain(|_, owner| *owner != instance);
        removed
    }
}

/// instance_dispatch - Mengembalikan tabel dispatch Vulkan global yang terlindungi `Mutex`.
pub(super) fn instance_dispatch() -> &'static Mutex<InstanceDispatchTable> {
    static TABLE: OnceLock<Mutex<InstanceDispatchTable>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(InstanceDispatchTable::default()))
}
