// Copyright (c) budicuy by dolphin developer 2026
//! Parser dan validator Portable Executable 64-bit (PE32+) murni `no_std`.

#![no_std]

pub mod error;
pub mod header;
pub mod import;
pub mod reader;
pub mod relocation;
pub mod types;

pub use error::PortableExecutableError;
pub use header::{
    BASE_RELOCATION_DIRECTORY_INDEX, DataDirectory, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE, IMPORT_DIRECTORY_INDEX, PortableExecutable, SectionHeader,
};
pub use import::{ImportTable, ImportedLibrary, ImportedSymbol, SymbolLookup};
pub use relocation::apply_relocations;
pub use types::{FileOffset, RelativeVirtualAddress, VirtualAddress};
