// Copyright (c) budicuy by dolphin developer 2026
//! Proyeksi ABI Win32 grafis, audio, COM, jaringan HTTP, dan input untuk `wayland-runner`.

pub mod gdi32;
pub mod gdiplus;
pub mod input_api;
pub mod ole;
pub mod user32;
pub mod winhttp;

use linux_host::BuiltinRegistration;

/// graphics_builtins - Mengembalikan seluruh registrasi modul DLL grafis, audio, COM, jaringan HTTP, dan input.
pub fn graphics_builtins() -> [BuiltinRegistration; 13] {
    [
        BuiltinRegistration {
            name: "user32.dll",
            handle: user32::BUILTIN_USER32_HANDLE,
            resolver: user32::resolve_user32_symbol,
        },
        BuiltinRegistration {
            name: "gdi32.dll",
            handle: gdi32::BUILTIN_GDI32_HANDLE,
            resolver: gdi32::resolve_gdi32_symbol,
        },
        BuiltinRegistration {
            name: "gdiplus.dll",
            handle: gdiplus::BUILTIN_GDIPLUS_HANDLE,
            resolver: gdiplus::resolve_gdiplus_symbol,
        },
        BuiltinRegistration {
            name: "vulkan-1.dll",
            handle: crate::backend::vulkan::bridge::BUILTIN_VULKAN1_HANDLE,
            resolver: crate::backend::vulkan::bridge::resolve_vulkan1_symbol,
        },
        BuiltinRegistration {
            name: "winhttp.dll",
            handle: winhttp::BUILTIN_WINHTTP_HANDLE,
            resolver: winhttp::resolve_winhttp_symbol,
        },
        BuiltinRegistration {
            name: "ole32.dll",
            handle: ole::BUILTIN_OLE32_HANDLE,
            resolver: ole::resolve_ole32_symbol,
        },
        BuiltinRegistration {
            name: "oleaut32.dll",
            handle: ole::BUILTIN_OLEAUT32_HANDLE,
            resolver: ole::resolve_oleaut32_symbol,
        },
        BuiltinRegistration {
            name: "xinput1_4.dll",
            handle: input_api::xinput::BUILTIN_XINPUT_HANDLE,
            resolver: input_api::xinput::resolve_xinput_symbol,
        },
        BuiltinRegistration {
            name: "xinput1_3.dll",
            handle: input_api::xinput::BUILTIN_XINPUT_HANDLE,
            resolver: input_api::xinput::resolve_xinput_symbol,
        },
        BuiltinRegistration {
            name: "xinput9_1_0.dll",
            handle: input_api::xinput::BUILTIN_XINPUT_HANDLE,
            resolver: input_api::xinput::resolve_xinput_symbol,
        },
        BuiltinRegistration {
            name: "dinput8.dll",
            handle: input_api::dinput8::BUILTIN_DINPUT8_HANDLE,
            resolver: input_api::dinput8::resolve_dinput8_symbol,
        },
        BuiltinRegistration {
            name: "hid.dll",
            handle: input_api::hid::BUILTIN_HID_HANDLE,
            resolver: input_api::hid::resolve_hid_symbol,
        },
        BuiltinRegistration {
            name: "setupapi.dll",
            handle: input_api::setupapi_hid::BUILTIN_SETUPAPI_HANDLE,
            resolver: input_api::setupapi_hid::resolve_setupapi_symbol,
        },
    ]
}
