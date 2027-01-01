// Copyright (c) budicuy by dolphin developer 2026
//! Normalisasi dan forwarding nama pustaka DLL (`kernelbase`, `api-ms-win-*`, `ext-ms-win-*`).

/// canonicalize_library_name - Menerapkan forwarding `kernelbase.dll`, `api-ms-win-*`, dan `ext-ms-win-*`.
///
/// # Parameters
/// - `lowercase_library`: Nama DLL yang sudah dinormalisasi lowercase ASCII.
///
/// # Returns
/// Nama pustaka kanonis host (`"kernel32.dll"`, `"msvcrt.dll"`, `"advapi32.dll"`,
/// `"shell32.dll"`, `"ole32.dll"`, `"user32.dll"`), atau input asli.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap.
pub fn canonicalize_library_name(lowercase_library: &str) -> &str {
    if lowercase_library.starts_with("api-ms-win-core-")
        || lowercase_library.starts_with("api-ms-win-appmodel-runtime-")
        || lowercase_library.starts_with("ext-ms-win-kernel32-package-current-")
    {
        "kernel32.dll"
    } else if lowercase_library.starts_with("api-ms-win-crt-") {
        "msvcrt.dll"
    } else if lowercase_library.starts_with("api-ms-win-security-") {
        "advapi32.dll"
    } else if lowercase_library.starts_with("api-ms-win-downlevel-shell32-") {
        "shell32.dll"
    } else if lowercase_library.starts_with("api-ms-win-shcore-") {
        "shcore.dll"
    } else if lowercase_library.starts_with("api-ms-win-power-") {
        "powrprof.dll"
    } else if lowercase_library == "combase.dll" {
        "ole32.dll"
    } else if lowercase_library.starts_with("ext-ms-win-ntuser-") {
        "user32.dll"
    } else {
        lowercase_library
    }
}
