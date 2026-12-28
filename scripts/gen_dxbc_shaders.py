#!/usr/bin/env python3
# Copyright (c) budicuy by dolphin developer 2026
"""Generator offline shader DXBC SM 4.0 (`vs_4_0` & `ps_4_0`) lengkap (`ISGN`/`OSGN`/`SHDR` + MD5)."""

import argparse
import os
import struct
import sys


# Konstanta MD5 standar (RFC 1321).
MD5_S = (
    [7, 12, 17, 22] * 4
    + [5, 9, 14, 20] * 4
    + [4, 11, 16, 23] * 4
    + [6, 10, 15, 21] * 4
)
MD5_K = [int(abs(__import__("math").sin(i + 1)) * (1 << 32)) & 0xFFFFFFFF for i in range(64)]


def _rotl32(x: int, n: int) -> int:
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _md5_compress(state: list[int], block: bytes) -> None:
    m = struct.unpack("<16I", block)
    a, b, c, d = state
    for i in range(64):
        if i < 16:
            f = (b & c) | ((~b & 0xFFFFFFFF) & d)
            g = i
        elif i < 32:
            f = (d & b) | ((~d & 0xFFFFFFFF) & c)
            g = (5 * i + 1) % 16
        elif i < 48:
            f = b ^ c ^ d
            g = (3 * i + 5) % 16
        else:
            f = c ^ (b | (~d & 0xFFFFFFFF))
            g = (7 * i) % 16
        temp = (a + f + MD5_K[i] + m[g]) & 0xFFFFFFFF
        a, d, c, b = d, c, b, (b + _rotl32(temp, MD5_S[i])) & 0xFFFFFFFF
    state[0] = (state[0] + a) & 0xFFFFFFFF
    state[1] = (state[1] + b) & 0xFFFFFFFF
    state[2] = (state[2] + c) & 0xFFFFFFFF
    state[3] = (state[3] + d) & 0xFFFFFFFF


def dxbc_checksum(payload: bytes) -> bytes:
    """Menghitung checksum MD5 16-byte varian Microsoft DXBC atas `data[20..]`."""
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    length = len(payload)
    full = (length // 64) * 64
    for off in range(0, full, 64):
        _md5_compress(state, payload[off : off + 64])
    rem = length - full
    tail = payload[full:]
    w_bits = (length << 3) & 0xFFFFFFFF
    w_hi = ((length << 1) | 1) & 0xFFFFFFFF
    if rem >= 56:
        block1 = tail + b"\x80" + b"\x00" * (63 - rem)
        _md5_compress(state, block1)
        block2 = struct.pack("<I", w_bits) + b"\x00" * 56 + struct.pack("<I", w_hi)
        _md5_compress(state, block2)
    else:
        padded = tail + b"\x80" + b"\x00" * (55 - rem)
        block = struct.pack("<I", w_bits) + padded + struct.pack("<I", w_hi)
        _md5_compress(state, block)
    return struct.pack("<4I", *state)


def build_signature_chunk(fourcc: bytes, entries: list[tuple[str, int, int, int, int, int, int]]) -> bytes:
    """Membangun chunk `ISGN`/`OSGN` (`(name, sem_idx, sys_val, comp_ty, reg, mask, rw_mask)`)."""
    count = len(entries)
    header_size = 8
    entry_size = 24
    strings = bytearray()
    records = bytearray()
    str_base = header_size + count * entry_size
    for name, sem_idx, sys_val, comp_ty, reg, mask, rw_mask in entries:
        name_off = str_base + len(strings)
        strings.extend(name.encode("ascii") + b"\x00")
        records.extend(
            struct.pack("<IIIIIBBBB", name_off, sem_idx, sys_val, comp_ty, reg, mask, rw_mask, 0, 0)
        )
    while len(strings) % 4 != 0:
        strings.append(0xAB)
    body = struct.pack("<II", count, header_size) + bytes(records) + bytes(strings)
    return fourcc + struct.pack("<I", len(body)) + body


def op_token(opcode: int, length_dwords: int) -> int:
    return (opcode & 0x7FF) | ((length_dwords & 0x7F) << 24)


def operand_token(
    num_comps: int,  # 0=0, 1=1, 2=4
    sel_mode: int,   # 0=mask, 1=swizzle, 2=scalar
    sel_bits: int,   # mask (4b) or swizzle (8b)
    reg_type: int,   # 0=temp, 1=input, 2=output, 4=imm32
    idx_dim: int,    # 0 or 1
) -> int:
    return (
        (num_comps & 0x3)
        | ((sel_mode & 0x3) << 2)
        | ((sel_bits & 0xFF) << 4)
        | ((reg_type & 0xFF) << 12)
        | ((idx_dim & 0x3) << 20)
    )


def f32_u32(val: float) -> int:
    return struct.unpack("<I", struct.pack("<f", val))[0]


def imm_vec4(x: float, y: float, z: float, w: float) -> list[int]:
    return [operand_token(2, 0, 0, 4, 0), f32_u32(x), f32_u32(y), f32_u32(z), f32_u32(w)]


def imm_scalar_u32(val: int) -> list[int]:
    return [operand_token(1, 0, 0, 4, 0), val & 0xFFFFFFFF]


def build_shdr_chunk(prog_version: int, tokens: list[int]) -> bytes:
    total_dwords = 2 + len(tokens)
    body = struct.pack(f"<{total_dwords}I", prog_version, total_dwords, *tokens)
    return b"SHDR" + struct.pack("<I", len(body)) + body


def build_dxbc_container(chunks: list[bytes]) -> bytes:
    count = len(chunks)
    header_len = 32 + count * 4
    offsets = []
    pos = header_len
    for ch in chunks:
        offsets.append(pos)
        pos += len(ch)
    total_size = pos
    after_checksum = (
        struct.pack("<III", 1, total_size, count)
        + struct.pack(f"<{count}I", *offsets)
        + b"".join(chunks)
    )
    checksum = dxbc_checksum(after_checksum)
    return b"DXBC" + checksum + after_checksum


def build_vs_triangle_dxbc() -> bytes:
    """Vertex shader SM 4.0: segitiga RGB dari `SV_VertexID` (0, 1, 2)."""
    isgn = build_signature_chunk(
        b"ISGN",
        [("SV_VertexID", 0, 6, 1, 0, 0x1, 0x1)],  # comp_type=1 (uint32)
    )
    osgn = build_signature_chunk(
        b"OSGN",
        [
            ("SV_Position", 0, 1, 3, 0, 0xF, 0x0),  # comp_type=3 (float32)
            ("COLOR", 0, 0, 3, 1, 0xF, 0x0),
        ],
    )
    # Opcode SM4.0:
    # dcl_input_sgv=0x61, dcl_output_siv=0x67, dcl_output=0x65, dcl_temps=0x68
    # ieq=0x25, mov=0x36, movc=0x37, ret=0x3E
    swiz_xxxx = 0x00  # (0<<0)|(0<<2)|(0<<4)|(0<<6)
    swiz_xyzw = 0xE4  # (0<<0)|(1<<2)|(2<<4)|(3<<6)
    tokens: list[int] = []
    # dcl_input_sgv v0.x, vertex_id(6)
    tokens += [op_token(0x61, 4), operand_token(2, 0, 0x1, 1, 1), 0, 6]
    # dcl_output_siv o0.xyzw, position(1)
    tokens += [op_token(0x67, 4), operand_token(2, 0, 0xF, 2, 1), 0, 1]
    # dcl_output o1.xyzw
    tokens += [op_token(0x65, 3), operand_token(2, 0, 0xF, 2, 1), 1]
    # dcl_temps 3 (r0=cmp, r1=pos, r2=color; tidak membaca balik register output o*)
    tokens += [op_token(0x68, 2), 3]

    # ieq r0.x, v0.xxxx, l(0)
    t_ieq0 = [operand_token(2, 0, 0x1, 0, 1), 0, operand_token(2, 2, 0, 1, 1), 0] + imm_scalar_u32(0)
    # Urutan clockwise (depan di D3D11 default CULL_BACK): v0=(-0.6,-0.5), v1=(0.0,0.6), v2=(0.6,-0.5).
    # movc r1.xyzw, r0.xxxx, l(-0.6,-0.5,0,1), l(0.0,0.6,0,1)
    t_p0 = (
        [operand_token(2, 0, 0xF, 0, 1), 1, operand_token(2, 1, swiz_xxxx, 0, 1), 0]
        + imm_vec4(-0.6, -0.5, 0.0, 1.0)
        + imm_vec4(0.0, 0.6, 0.0, 1.0)
    )
    tokens += [op_token(0x25, 1 + len(t_ieq0))] + t_ieq0
    tokens += [op_token(0x37, 1 + len(t_p0))] + t_p0
    # movc r2.xyzw, r0.xxxx, l(1,0.2,0.2,1), l(0.2,0.4,1,1)
    t_c0 = (
        [operand_token(2, 0, 0xF, 0, 1), 2, operand_token(2, 1, swiz_xxxx, 0, 1), 0]
        + imm_vec4(1.0, 0.2, 0.2, 1.0)
        + imm_vec4(0.2, 0.4, 1.0, 1.0)
    )
    tokens += [op_token(0x37, 1 + len(t_c0))] + t_c0

    # ieq r0.x, v0.xxxx, l(2)
    t_ieq2 = [operand_token(2, 0, 0x1, 0, 1), 0, operand_token(2, 2, 0, 1, 1), 0] + imm_scalar_u32(2)
    tokens += [op_token(0x25, 1 + len(t_ieq2))] + t_ieq2
    # movc o0.xyzw, r0.xxxx, l(0.6,-0.5,0,1), r1.xyzw
    t_p2 = (
        [operand_token(2, 0, 0xF, 2, 1), 0, operand_token(2, 1, swiz_xxxx, 0, 1), 0]
        + imm_vec4(0.6, -0.5, 0.0, 1.0)
        + [operand_token(2, 1, swiz_xyzw, 0, 1), 1]
    )
    tokens += [op_token(0x37, 1 + len(t_p2))] + t_p2
    # movc o1.xyzw, r0.xxxx, l(0.2,1,0.2,1), r2.xyzw
    t_c2 = (
        [operand_token(2, 0, 0xF, 2, 1), 1, operand_token(2, 1, swiz_xxxx, 0, 1), 0]
        + imm_vec4(0.2, 1.0, 0.2, 1.0)
        + [operand_token(2, 1, swiz_xyzw, 0, 1), 2]
    )
    tokens += [op_token(0x37, 1 + len(t_c2))] + t_c2
    # ret
    tokens += [op_token(0x3E, 1)]

    shdr = build_shdr_chunk(0x0001_0040, tokens)  # vs_4_0
    return build_dxbc_container([isgn, osgn, shdr])


def build_ps_triangle_dxbc() -> bytes:
    """Pixel shader SM 4.0: meneruskan warna `COLOR0` (`v1`) ke `SV_Target0` (`o0`)."""
    isgn = build_signature_chunk(
        b"ISGN",
        [
            ("SV_Position", 0, 1, 3, 0, 0xF, 0x0),
            ("COLOR", 0, 0, 3, 1, 0xF, 0xF),
        ],
    )
    osgn = build_signature_chunk(
        b"OSGN",
        [("SV_Target", 0, 0, 3, 0, 0xF, 0x0)],
    )
    swiz_xyzw = 0xE4
    # dcl_input_ps_siv=0x67? No: dcl_input_ps=0x62, dcl_input_ps_siv=0x63?
    # Exact SM4.0 D3D10_SB_OPCODE_TYPE:
    # DCL_INPUT_PS = 0x62, DCL_INPUT_PS_SIV = 0x67? Wait: verify exact enum!
    # 0x61=DCL_INPUT_SGV? No:
    # D3D10_SB_OPCODE_DCL_INPUT=0x5F, DCL_INPUT_SIV=0x60, DCL_INPUT_SGV=0x61,
    # DCL_INPUT_PS=0x62, DCL_INPUT_PS_SIV=0x63, DCL_INPUT_PS_SGV=0x64,
    # DCL_OUTPUT=0x65, DCL_OUTPUT_SIV=0x67, DCL_TEMPS=0x68, MOV=0x36, RET=0x3E!
    tokens: list[int] = []
    # dcl_input_ps_siv linear_noperspective(4) v0.xyzw, position(1)
    tokens += [op_token(0x63, 4) | (4 << 11), operand_token(2, 0, 0xF, 1, 1), 0, 1]
    # dcl_input_ps linear(2) v1.xyzw
    tokens += [op_token(0x62, 3) | (2 << 11), operand_token(2, 0, 0xF, 1, 1), 1]
    # dcl_output o0.xyzw
    tokens += [op_token(0x65, 3), operand_token(2, 0, 0xF, 2, 1), 0]
    # mov o0.xyzw, v1.xyzw
    tokens += [op_token(0x36, 5), operand_token(2, 0, 0xF, 2, 1), 0, operand_token(2, 1, swiz_xyzw, 1, 1), 1]
    # ret
    tokens += [op_token(0x3E, 1)]

    shdr = build_shdr_chunk(0x0000_0040, tokens)  # ps_4_0
    return build_dxbc_container([isgn, osgn, shdr])


def verify_dxbc(blob: bytes, label: str) -> None:
    if blob[:4] != b"DXBC":
        raise ValueError(f"{label}: invalid magic")
    digest = blob[4:20]
    expected = dxbc_checksum(blob[20:])
    if digest != expected:
        raise ValueError(f"{label}: checksum mismatch")
    version, total_size, count = struct.unpack_from("<III", blob, 20)
    if version != 1 or total_size != len(blob) or count != 3:
        raise ValueError(f"{label}: header mismatch")
    offsets = struct.unpack_from(f"<{count}I", blob, 32)
    names = []
    for off in offsets:
        fourcc = blob[off : off + 4]
        sz = struct.unpack_from("<I", blob, off + 4)[0]
        if sz % 4 != 0 or off + 8 + sz > len(blob):
            raise ValueError(f"{label}: invalid chunk {fourcc!r}")
        names.append(fourcc)
    if names != [b"ISGN", b"OSGN", b"SHDR"]:
        raise ValueError(f"{label}: unexpected chunks {names}")


def format_c_array(name: str, data: bytes) -> str:
    lines = [f"static const unsigned char {name}[] = {{"]
    for i in range(0, len(data), 12):
        row = ", ".join(f"0x{b:02X}" for b in data[i : i + 12])
        lines.append(f"    {row},")
    lines.append("};")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()

    vs = build_vs_triangle_dxbc()
    ps = build_ps_triangle_dxbc()
    if args.verify:
        verify_dxbc(vs, "VS")
        verify_dxbc(ps, "PS")
        print(f"DXBC verified: vs={len(vs)}B ps={len(ps)}B")

    header = "\n\n".join([
        "// Copyright (c) budicuy by dolphin developer 2026",
        "#pragma once",
        format_c_array("VS_DXBC", vs),
        format_c_array("PS_DXBC", ps),
    ]) + "\n"
    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(header)
    return 0


if __name__ == "__main__":
    sys.exit(main())
