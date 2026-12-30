// Copyright (c) budicuy by dolphin developer 2026
//! Subsistem jaringan HTTP/HTTPS `winhttp.dll`.

mod request;
mod session;
#[cfg(test)]
mod tests;
mod transport;

use request::*;
pub use session::resolve_winhttp_symbol;
#[cfg(test)]
use session::*;
pub use transport::BUILTIN_WINHTTP_HANDLE;
use transport::*;
