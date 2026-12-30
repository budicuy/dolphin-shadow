#!/usr/bin/env python3
# Copyright (c) budicuy by dolphin developer 2026
"""Generator offline trampoline ABI `extern "win64"` -> `extern "C"` untuk `vulkan-1.dll`."""

import argparse
import os
import re
import sys


def build_type_map(core_h: str) -> dict[str, str]:
    """Mem-parse enum, handle, dan rantai typedef langsung dari `vulkan_core.h`."""
    base_types: dict[str, str] = {
        "void": "void",
        "float": "f32",
        "double": "f64",
        "char": "u32",
        "int": "u32",
        "int8_t": "u32",
        "uint8_t": "u32",
        "int16_t": "u32",
        "uint16_t": "u32",
        "int32_t": "u32",
        "uint32_t": "u32",
        "int64_t": "u64",
        "uint64_t": "u64",
        "size_t": "u64",
    }
    aliases: dict[str, str] = {}

    for match in re.finditer(r"\btypedef\s+enum\s+([A-Za-z0-9_]+)\s*\{[^}]*\}\s*([A-Za-z0-9_]+)\s*;", core_h, re.S):
        base_types[match.group(1)] = "u32"
        base_types[match.group(2)] = "u32"
    for match in re.finditer(r"\bVK_DEFINE_(?:NON_DISPATCHABLE_)?HANDLE\(([A-Za-z0-9_]+)\)", core_h):
        base_types[match.group(1)] = "u64"
    for match in re.finditer(r"\btypedef\s+([A-Za-z0-9_]+)\s+([A-Za-z0-9_]+)\s*;", core_h):
        src, dst = match.group(1), match.group(2)
        if src not in ("struct", "union", "enum"):
            aliases[dst] = src
    for match in re.finditer(r"\btypedef\s+[^;]*\(\s*VKAPI_PTR\s*\*\s*(PFN_[A-Za-z0-9_]+)\s*\)", core_h):
        base_types[match.group(1)] = "u64"

    resolved = dict(base_types)
    for _ in range(8):
        changed = False
        for dst, src in aliases.items():
            if dst not in resolved and src in resolved:
                resolved[dst] = resolved[src]
                changed = True
        if not changed:
            break
    return resolved


def load_symbols_from_header(core_h: str) -> list[tuple[str, str, list[str]]]:
    """Mengekstrak seluruh `PFN_vk*` dari `vulkan_core.h` dengan batas <= 11 argumen."""
    type_map = build_type_map(core_h)
    pfn_re = re.compile(
        r"typedef\s+([A-Za-z0-9_*\s]+?)\s*\(VKAPI_PTR\s*\*(PFN_vk[A-Za-z0-9_]+)\)\s*\(([^;]*?)\);",
        re.S,
    )
    out = []
    seen = set()
    for match in pfn_re.finditer(core_h):
        ret_c = " ".join(match.group(1).split())
        fn_name = match.group(2).strip()[4:]
        if fn_name in seen:
            continue
        raw_args = " ".join(match.group(3).split())
        if raw_args == "void" or raw_args == "":
            parts: list[str] = []
        else:
            parts = [p.strip() for p in raw_args.split(",") if p.strip()]
        if len(parts) > 11:
            continue
        arg_types = [classify_arg_type(p, type_map) for p in parts]
        if any(t is None for t in arg_types):
            continue
        seen.add(fn_name)
        ret_ty = classify_ret_type(ret_c, type_map)
        out.append((fn_name, ret_ty, [t for t in arg_types if t is not None]))
    return out


def classify_ret_type(ret_c: str, type_map: dict[str, str]) -> str:
    if ret_c == "void":
        return "void"
    if "*" in ret_c:
        return "u64"
    return type_map.get(ret_c.replace("const ", "").strip(), "u64")


def classify_arg_type(param: str, type_map: dict[str, str]) -> str | None:
    """Memetakan tipe parameter C Vulkan ke tipe ABI register fixed-width Rust."""
    if "*" in param or "[" in param:
        return "u64"
    tokens = param.replace("const ", "").strip().split()
    if len(tokens) < 2:
        c_type = tokens[0] if tokens else ""
    else:
        c_type = tokens[-2]
    return type_map.get(c_type, "u64")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--header", default="/usr/include/vulkan/vulkan_core.h")
    parser.add_argument("--output", required=True)
    parser.add_argument(
        "--filter-dll",
        action="append",
        default=[],
        help="Opsional: batasi ke simbol vk* yang muncul di DLL tertentu",
    )
    args = parser.parse_args()

    core_h = open(args.header, "r", encoding="utf-8").read()
    all_entries = load_symbols_from_header(core_h)

    allowed: set[str] | None = None
    if args.filter_dll:
        allowed = set()
        for dll in args.filter_dll:
            blob = open(dll, "rb").read()
            for m in re.finditer(rb"\bvk[A-Z][A-Za-z0-9_]+\b", blob):
                allowed.add(m.group().decode("ascii"))
    entries = [e for e in all_entries if allowed is None or e[0] in allowed]
    entries.sort(key=lambda item: item[0])

    # Kelompokkan signature unik agar kode sangat ringkas (nol duplikasi!).
    sig_to_id: dict[tuple[str, tuple[str, ...]], int] = {}
    sigs: list[tuple[str, tuple[str, ...]]] = []
    entry_sig_ids: list[int] = []
    for _, ret_ty, arg_types in entries:
        key = (ret_ty, tuple(arg_types))
        if key not in sig_to_id:
            sig_to_id[key] = len(sigs)
            sigs.append(key)
        entry_sig_ids.append(sig_to_id[key])

    lines: list[str] = [
        "// Copyright (c) budicuy by dolphin developer 2026",
        "//! @generated by scripts/gen_vulkan_thunks.py",
        "//! Trampoline adapter ABI `extern \"win64\"` -> `extern \"C\"` Vulkan (hasil generator offline).",
        "//!",
        "//! Jangan sunting manual; regenerasi melalui `scripts/gen_vulkan_thunks.py`.",
        "",
        "use core::sync::atomic::{AtomicUsize, Ordering};",
        "",
        f"const ENTRY_COUNT: usize = {len(entries)};",
        "",
        "static INSTANCE_SLOTS: [AtomicUsize; ENTRY_COUNT] = [const { AtomicUsize::new(0) }; ENTRY_COUNT];",
        "static DEVICE_SLOTS: [AtomicUsize; ENTRY_COUNT] = [const { AtomicUsize::new(0) }; ENTRY_COUNT];",
        "",
        "/// thunk_count - Jumlah total fungsi Vulkan yang memiliki trampoline Win64 -> SysV.",
        "#[cfg(test)]",
        "pub const fn thunk_count() -> usize {",
        "    ENTRY_COUNT",
        "}",
        "",
    ]

    # Emit helper per unique signature.
    for sid, (ret_ty, arg_types) in enumerate(sigs):
        params = ", ".join(f"a{i}: {t}" for i, t in enumerate(arg_types))
        call_args = ", ".join(f"a{i}" for i in range(len(arg_types)))
        fn_types = ", ".join(arg_types)
        rust_ret = "()" if ret_ty == "void" else ret_ty
        ret_sig = "" if ret_ty == "void" else f" -> {ret_ty}"
        lines.append("#[inline]")
        lines.append(
            f"fn call_sig_{sid}(slot: &AtomicUsize{', ' + params if params else ''}){ret_sig} {{"
        )
        lines.append("    let raw = slot.load(Ordering::Acquire);")
        if ret_ty == "void":
            lines.append("    if raw == 0 { return; }")
        elif ret_ty == "u32":
            lines.append("    if raw == 0 { return u32::from_ne_bytes((-3i32).to_ne_bytes()); }")
        else:
            lines.append("    if raw == 0 { return u64::from(u32::from_ne_bytes((-3i32).to_ne_bytes())); }")
        lines.append(
            f"    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok."
        )
        lines.append(
            f"    let f: extern \"C\" fn({fn_types}) -> {rust_ret} = unsafe {{ core::mem::transmute(raw) }};"
        )
        lines.append(f"    f({call_args})")
        lines.append("}")
        lines.append("")

    # Emit thin typed trampolines per entry for INSTANCE and DEVICE.
    for idx, (name, ret_ty, arg_types) in enumerate(entries):
        sid = entry_sig_ids[idx]
        params = ", ".join(f"a{i}: {t}" for i, t in enumerate(arg_types))
        call_args = ", ".join(f"a{i}" for i in range(len(arg_types)))
        ret_sig = "" if ret_ty == "void" else f" -> {ret_ty}"
        lines.append(
            f"extern \"win64\" fn inst_{idx}({params}){ret_sig} {{ "
            f"call_sig_{sid}(&INSTANCE_SLOTS[{idx}]{', ' + call_args if call_args else ''}) }}"
        )
        lines.append(
            f"extern \"win64\" fn dev_{idx}({params}){ret_sig} {{ "
            f"call_sig_{sid}(&DEVICE_SLOTS[{idx}]{', ' + call_args if call_args else ''}) }}"
        )
    lines.append("")

    # Emit lookup index function.
    lines.append("fn lookup_index(name: &str) -> Option<usize> {")
    lines.append("    match name {")
    for idx, (name, _, _) in enumerate(entries):
        lines.append(f'        "{name}" => Some({idx}),')
    lines.append("        _ => None,")
    lines.append("    }")
    lines.append("}")
    lines.append("")

    lines.append("fn inst_thunk_ptr(idx: usize) -> Option<usize> {")
    lines.append("    let addr = match idx {")
    for idx in range(len(entries)):
        lines.append(f"        {idx} => (inst_{idx} as *const ()).addr(),")
    lines.append("        _ => return None,")
    lines.append("    };")
    lines.append("    Some(addr)")
    lines.append("}")
    lines.append("")

    lines.append("fn dev_thunk_ptr(idx: usize) -> Option<usize> {")
    lines.append("    let addr = match idx {")
    for idx in range(len(entries)):
        lines.append(f"        {idx} => (dev_{idx} as *const ()).addr(),")
    lines.append("        _ => return None,")
    lines.append("    };")
    lines.append("    Some(addr)")
    lines.append("}")
    lines.append("")

    lines.extend([
        "/// resolve_instance_thunk - Menyimpan pointer SysV `vkGetInstanceProcAddr` dan mengembalikan trampoline Win64.",
        "pub fn resolve_instance_thunk(name: &str, raw_fn: usize) -> Option<usize> {",
        "    if raw_fn == 0 {",
        "        return None;",
        "    }",
        "    let idx = lookup_index(name)?;",
        "    INSTANCE_SLOTS[idx].store(raw_fn, Ordering::Release);",
        "    inst_thunk_ptr(idx)",
        "}",
        "",
        "/// resolve_device_thunk - Menyimpan pointer SysV `vkGetDeviceProcAddr` dan mengembalikan trampoline Win64.",
        "pub fn resolve_device_thunk(name: &str, raw_fn: usize) -> Option<usize> {",
        "    if raw_fn == 0 {",
        "        return None;",
        "    }",
        "    let idx = lookup_index(name)?;",
        "    DEVICE_SLOTS[idx].store(raw_fn, Ordering::Release);",
        "    dev_thunk_ptr(idx)",
        "}",
        "",
    ])
    for idx, (name, _, arg_types) in enumerate(entries):
        if name == "vkCmdSetFrontFace":
            lines.extend([
                "#[cfg(test)]",
                f"pub extern \"win64\" fn assert_front_face_sig(a0: {arg_types[0]}, a1: {arg_types[1]}) {{",
                f"    dev_{idx}(a0, a1)",
                "}",
                "",
            ])

    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    print(f"generated {args.output}: {len(entries)} entries, {len(sigs)} unique signatures")
    return 0


if __name__ == "__main__":
    sys.exit(main())
