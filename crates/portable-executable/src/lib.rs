// Copyright (c) budicuy by dolphin developer 2026
//! Parser dan validator Portable Executable 64-bit (PE32+) murni `no_std`.

#![no_std]

pub mod error;
pub mod exception;
pub mod export;
pub mod header;
pub mod import;
pub mod reader;
pub mod relocation;
pub mod resource;
pub mod tls;
pub mod types;

pub use error::PortableExecutableError;
pub use exception::{RuntimeFunction, find_runtime_function};
pub use export::{ExportTable, ExportTarget, ExportedSymbol};
pub use header::{
    BASE_RELOCATION_DIRECTORY_INDEX, DataDirectory, EXCEPTION_DIRECTORY_INDEX,
    EXPORT_DIRECTORY_INDEX, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
    IMPORT_DIRECTORY_INDEX, PortableExecutable, RESOURCE_DIRECTORY_INDEX, SectionHeader,
    TLS_DIRECTORY_INDEX,
};
pub use import::{ImportTable, ImportedLibrary, ImportedSymbol, SymbolLookup};
pub use relocation::apply_relocations;
pub use resource::{
    ImageResourceDataEntry, ImageResourceDirectory, ImageResourceDirectoryEntry,
    ResourceDataLocation, ResourceId, find_resource_in_mapped_image,
    parse_int_or_hash_resource_id,
};
pub use tls::TlsDirectory64;
pub use types::{FileOffset, RelativeVirtualAddress, VirtualAddress};
