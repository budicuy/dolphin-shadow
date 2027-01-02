// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `stub_log.rs`.

use core::sync::atomic::{AtomicBool, Ordering};

use super::*;

#[test]
fn traced_stub_first_call_flag_and_return_values_behave_deterministically() {
    crate::debug::with_debug_flag_for_test(true, || {
        let first = AtomicBool::new(false);
        assert!(log_traced_stub_once("wldap32.dll", "#14", 0, &first));
        assert!(first.load(Ordering::Acquire));
        assert!(!log_traced_stub_once("wldap32.dll", "#14", 0, &first));

        define_traced_stub!(probe_zero, "test.dll", "ProbeZero", StubReturnKind::Zero);
        define_traced_stub!(probe_one, "test.dll", "ProbeOne", StubReturnKind::One);
        define_traced_stub!(
            probe_enotimpl,
            "test.dll",
            "ProbeENotImpl",
            StubReturnKind::Hresult(0x8000_4001)
        );
        assert_eq!(probe_zero(), 0);
        assert_eq!(probe_one(), 1);
        assert_eq!(probe_enotimpl(), 0x8000_4001);
    });
}

#[test]
fn define_stub_resolver_dispatches_custom_traced_ordinal_fallback_and_unknown_symbols() {
    extern "win64" fn custom_fn() -> u64 {
        0xCAFE
    }
    fn fb_resolver(name: &str) -> Option<portable_executable::VirtualAddress> {
        (name == "FallbackSym").then(|| portable_executable::VirtualAddress::new(0xBEEF))
    }

    crate::define_stub_resolver! {
        fn resolve_demo_lookup(lookup: SymbolLookup) for "demo.dll" {
            custom {
                "CustomA" | "CustomAlias" => custom_fn,
            }
            traced {
                "TracedZero" => demo_traced_zero => StubReturnKind::Zero,
                "TracedHr" => demo_traced_hr => StubReturnKind::Hresult(0x8000_4001),
            }
            ordinal {
                47 => demo_ord_47 => StubReturnKind::One,
            }
            fallback { fb_resolver }
        }
    }
    crate::define_stub_resolver! {
        fn resolve_demo_va(name: &str) -> VirtualAddress for "demo.dll" {
            traced { "VaSym" => demo_va_sym => StubReturnKind::One, }
        }
    }
    crate::define_stub_resolver! {
        fn resolve_demo_usize(name: &str) -> usize for "demo.dll" {
            custom { "RawCustom" => custom_fn, }
            traced { "RawTraced" => demo_raw_traced => StubReturnKind::Zero, }
        }
    }

    assert_eq!(
        resolve_demo_lookup(portable_executable::SymbolLookup::Name("CustomA")),
        resolve_demo_lookup(portable_executable::SymbolLookup::Name("CustomAlias"))
    );
    assert!(resolve_demo_lookup(portable_executable::SymbolLookup::Name("TracedZero")).is_some());
    assert!(resolve_demo_lookup(portable_executable::SymbolLookup::Name("TracedHr")).is_some());
    assert!(resolve_demo_lookup(portable_executable::SymbolLookup::Ordinal(47)).is_some());
    assert_eq!(
        resolve_demo_lookup(portable_executable::SymbolLookup::Name("FallbackSym")),
        Some(portable_executable::VirtualAddress::new(0xBEEF))
    );
    assert!(resolve_demo_lookup(portable_executable::SymbolLookup::Name("Unknown")).is_none());
    assert!(resolve_demo_va("VaSym").is_some());
    assert!(resolve_demo_va("Nope").is_none());
    assert!(resolve_demo_usize("RawCustom").is_some());
    assert!(resolve_demo_usize("RawTraced").is_some());
    assert!(resolve_demo_usize("Nope").is_none());
}
