#!/usr/bin/env python3
"""CTF 二进制（ELF）离线静态体检工具：纯标准库，在 Windows/Linux 上均可解析架构、NX/PIE/RELRO/Canary 与高危符号。"""
import argparse
import json
import re
import struct
from pathlib import Path
from typing import Dict, List, Optional

ELF_MACHINES = {
    0x03: "x86 (i386)",
    0x08: "MIPS",
    0x28: "ARM (32-bit)",
    0x3E: "x86-64",
    0xB7: "AArch64 (ARM64)",
    0xF3: "RISC-V",
}

ELF_TYPES = {
    1: "ET_REL (Relocatable)",
    2: "ET_EXEC (Executable, No PIE)",
    3: "ET_DYN (Shared Object / PIE)",
    4: "ET_CORE (Core Dump)",
}

PT_INTERP = 3
PT_DYNAMIC = 2
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
DT_BIND_NOW = 24
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1

INTERESTING_FUNCS = [
    "gets",
    "strcpy",
    "strcat",
    "sprintf",
    "scanf",
    "read",
    "printf",
    "fprintf",
    "snprintf",
    "malloc",
    "calloc",
    "realloc",
    "free",
    "system",
    "execve",
    "popen",
    "mprotect",
    "seccomp",
    "prctl",
    "ptrace",
    "dlopen",
    "__stack_chk_fail",
]


def extract_ascii_strings(data: bytes, min_len: int = 5) -> List[str]:
    """全量提取二进制中的可打印 ASCII 字符串（不做 head 截断）。"""
    pattern = re.compile(rb"[ -~]{" + str(min_len).encode() + rb",}")
    return [m.group(0).decode("ascii", errors="ignore") for m in pattern.finditer(data)]


def parse_elf(data: bytes) -> Optional[Dict[str, object]]:
    """使用纯标准库解析 ELF32/ELF64 基本头、Program Headers 及安全保护位。"""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return None

    ei_class = data[4]  # 1=32bit, 2=64bit
    ei_data = data[5]   # 1=little, 2=big
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return None

    endian = "<" if ei_data == 1 else ">"
    bits = 64 if ei_class == 2 else 32

    if bits == 64:
        e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, _, _, _ = struct.unpack(
            endian + "HHIQQQIHHHHHH", data[16:64]
        )
    else:
        e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, _, _, _ = struct.unpack(
            endian + "HHIIIIIHHHHHH", data[16:52]
        )

    has_interp = False
    interp_path = ""
    nx_enabled: Optional[bool] = None
    has_relro = False
    bind_now = False
    dyn_off = None
    dyn_size = 0

    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + e_phentsize > len(data):
            break
        if bits == 64:
            p_type, p_flags, p_offset, _, _, p_filesz, _, _ = struct.unpack(endian + "IIQQQQQQ", data[off : off + 56])
        else:
            p_type, p_offset, _, _, p_filesz, _, p_flags, _ = struct.unpack(endian + "IIIIIIII", data[off : off + 32])

        if p_type == PT_INTERP and p_offset + p_filesz <= len(data):
            has_interp = True
            interp_path = data[p_offset : p_offset + p_filesz].rstrip(b"\x00").decode("ascii", errors="ignore")
        elif p_type == PT_GNU_STACK:
            # PF_X = 1，若置位表示栈可执行（NX 关闭）
            nx_enabled = not bool(p_flags & 1)
        elif p_type == PT_GNU_RELRO:
            has_relro = True
        elif p_type == PT_DYNAMIC:
            dyn_off, dyn_size = p_offset, p_filesz

    # 解析 DYNAMIC 段检查 BIND_NOW（判断 Full RELRO）
    if dyn_off is not None and dyn_off + dyn_size <= len(data):
        entry_size = 16 if bits == 64 else 8
        fmt = endian + ("qQ" if bits == 64 else "iI")
        for pos in range(dyn_off, dyn_off + dyn_size - entry_size + 1, entry_size):
            d_tag, d_val = struct.unpack(fmt, data[pos : pos + entry_size])
            if d_tag == 0:
                break
            if d_tag == DT_BIND_NOW:
                bind_now = True
            elif d_tag == DT_FLAGS and (d_val & DF_BIND_NOW):
                bind_now = True
            elif d_tag == DT_FLAGS_1 and (d_val & DF_1_NOW):
                bind_now = True

    relro_status = "Full RELRO" if (has_relro and bind_now) else ("Partial RELRO" if has_relro else "No RELRO")
    pie_enabled = e_type == 3

    return {
        "bits": bits,
        "endian": "little" if ei_data == 1 else "big",
        "arch": ELF_MACHINES.get(e_machine, f"Unknown(0x{e_machine:x})"),
        "elf_type": ELF_TYPES.get(e_type, f"Unknown({e_type})"),
        "entry_point": hex(e_entry),
        "linking": "dynamically linked" if has_interp else "statically linked",
        "interpreter": interp_path or None,
        "mitigations": {
            "PIE": pie_enabled,
            "NX": nx_enabled if nx_enabled is not None else "Unknown (no PT_GNU_STACK)",
            "RELRO": relro_status,
            "Canary_symbol_found": b"__stack_chk_fail" in data,
        },
        "has_section_headers": e_shoff > 0,
    }


def triage_binary(path: Path) -> Dict[str, object]:
    """对 ELF/二进制文件做全面离线体检。"""
    data = path.read_bytes()
    elf_info = parse_elf(data)
    all_strings = extract_ascii_strings(data, min_len=4)

    # 精确匹配常见关键函数/符号词
    symbol_hits = [fn for fn in INTERESTING_FUNCS if re.search(rf"\b{re.escape(fn)}\b", "\n".join(all_strings))]

    # 筛选高信号字符串（不过滤截断原始搜索，只展示命中线索）
    signal_re = re.compile(r"(flag|ctf\{|correct|wrong|congrat|win|shell|seccomp|upx!|go\.buildid|rustc|glibc)", re.I)
    signal_strings = [s for s in all_strings if signal_re.search(s)][:80]

    compiler_hints: List[str] = []
    if b"UPX!" in data:
        compiler_hints.append("UPX packed")
    if b"Go build ID:" in data or b"runtime.morestack" in data:
        compiler_hints.append("Go binary (注意 Go 协程栈保护，建议结合 ctf-anti-ai-trap)")
    if b"rustc" in data or b"core::panicking" in data:
        compiler_hints.append("Rust binary")
    if b"PyInstaller" in data or b"MEI\x0c\x0b\x0a\x0b\x0e" in data:
        compiler_hints.append("PyInstaller archive")

    return {
        "file": str(path),
        "size": len(data),
        "is_elf": elf_info is not None,
        "elf": elf_info,
        "compiler_hints": compiler_hints,
        "interesting_symbols": symbol_hits,
        "total_strings_scanned": len(all_strings),
        "signal_strings": signal_strings,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="CTF ELF 二进制离线静态体检工具（纯标准库）")
    parser.add_argument("binary", type=Path, help="目标二进制文件路径（只读）")
    args = parser.parse_args()
    print(json.dumps(triage_binary(args.binary), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
