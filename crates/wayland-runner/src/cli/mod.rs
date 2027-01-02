// Copyright (c) budicuy by dolphin developer 2026
//! Modul CLI `dolphin-shadow`: parsing argumen, manajemen prefix/IPC, dan quoting command line Windows.

mod args;
mod prefix_env;

#[cfg(test)]
mod tests;

pub(crate) use args::*;
pub(crate) use prefix_env::*;

pub(crate) const USAGE: &str = "usage: dolphin-shadow <doctor | inspect <file> | [run] [PROFILE=<id|path>] [PREFIX=<dir>] [GPU=<spec>] [--profile=<id|path>] [--no-profile] [--prefix=<dir>] [--gpu=<spec>] [--drive=<L>=<path>] [--use-steam-shim] [--steam-shim-path=<path>] [--emulate-parent-process=<name>] [--block-first-net-req] [--stub-wintrust] [--compat-builtin-dos-stub] [--driver-mode=safe|host] [--trace-loader] [--trace-symbols | --trace-module=<csv>] [--] <exe> [guest-args...] | --wayland-check>\n";
