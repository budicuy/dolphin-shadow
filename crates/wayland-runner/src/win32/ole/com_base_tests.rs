// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `com_base.rs`.

use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;

use windows_runtime::core::com_types::{
    E_INVALIDARG, E_NOINTERFACE, E_POINTER, GuidLayout, IID_IUNKNOWN, S_OK,
};

use super::*;

#[test]
fn com_base_add_ref_release_and_query_interface_manage_lifetime_safely() {
    const IID_DUMMY: GuidLayout = GuidLayout {
        data1: 0x1122_3344,
        data2: 0x5566,
        data3: 0x7788,
        data4: [1, 2, 3, 4, 5, 6, 7, 8],
    };
    const IID_OTHER: GuidLayout = GuidLayout {
        data1: 0x99AA_BBCC,
        data2: 0,
        data3: 0,
        data4: [0; 8],
    };
    #[repr(C)]
    struct DummyVtbl {
        _unused: u64,
    }
    static DUMMY_VTBL: DummyVtbl = DummyVtbl { _unused: 0 };
    const _: () = assert!(core::mem::size_of::<ComHeader<DummyVtbl>>() == 16);
    #[repr(C)]
    struct DummyObj {
        header: ComHeader<DummyVtbl>,
        drops: Arc<AtomicUsize>,
    }
    impl ComObject for DummyObj {
        fn refcount(&self) -> &AtomicU32 {
            &self.header.refcount
        }
    }
    impl Drop for DummyObj {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::AcqRel);
        }
    }

    let drops = Arc::new(AtomicUsize::new(0));
    let raw = Box::into_raw(Box::new(DummyObj {
        header: ComHeader::new(&DUMMY_VTBL),
        drops: Arc::clone(&drops),
    }));
    // SAFETY: `raw` berasal dari `Box::into_raw` dan seluruh pointer uji valid.
    unsafe {
        assert_eq!(com_add_ref::<DummyObj>(core::ptr::null_mut()), 0);
        assert_eq!(com_release::<DummyObj>(core::ptr::null_mut()), 0);
        assert_eq!(
            com_query_interface(raw, &IID_DUMMY, core::ptr::null_mut(), &[IID_DUMMY]),
            E_POINTER
        );
        let mut out: *mut c_void = raw.cast();
        assert_eq!(
            com_query_interface(raw, core::ptr::null(), &mut out, &[IID_DUMMY]),
            E_INVALIDARG
        );
        assert!(out.is_null());
        assert_eq!(
            com_query_interface(raw, &IID_OTHER, &mut out, &[IID_DUMMY]),
            E_NOINTERFACE
        );
        assert!(out.is_null());
        assert_eq!(
            com_query_interface(raw, &IID_IUNKNOWN, &mut out, &[IID_DUMMY]),
            S_OK
        );
        assert_eq!(out, raw.cast::<c_void>());
        assert_eq!(
            com_query_interface(raw, &IID_DUMMY, &mut out, &[IID_DUMMY]),
            S_OK
        );
        assert_eq!(com_release(raw), 2);
        assert_eq!(com_release(raw), 1);
        assert_eq!(drops.load(Ordering::Acquire), 0);
        assert_eq!(com_release(raw), 0);
        assert_eq!(drops.load(Ordering::Acquire), 1);
    }
}
