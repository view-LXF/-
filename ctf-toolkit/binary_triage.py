#!/usr/bin/env python3
"""CTF 二进制（ELF）离线静态体检工具（v5.0）：
- B01: 显式返回线索总数、已显示数、截断标记与精确字节偏移，支持 --offset/--limit 分页续读；
- B02: 严格区分已核实的 ELF 符号表符号（.dynsym/.symtab）与纯文本字符串提示，普通文本绝不误报导入符号；
- B03: 区分 ELF32（>=52B）与 ELF64（>=64B）头长，完整校验程序头/节表条目大小与边界；
- L01: 流式分块扫描字符串与编译器特征（带重叠窗口），不整体拼接大字符串，报告扫描覆盖范围。
"""
import argparse
import json
import re
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

TOOLKIT_DIR = Path(__file__).resolve().parent
if str(TOOLKIT_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLKIT_DIR))

from _common import EXIT_OK, EXIT_USAGE_ERROR, ToolkitError, emit_error  # noqa: E402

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

PT_DYNAMIC = 2
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
DT_BIND_NOW = 24
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
SHT_SYMTAB = 2
SHT_DYNSYM = 11

INTERESTING_FUNCS = [
    "gets", "strcpy", "strcat", "sprintf", "scanf", "read",
    "printf", "fprintf", "snprintf", "malloc", "calloc", "realloc", "free",
    "system", "execve", "popen", "mprotect", "seccomp", "prctl", "ptrace",
    "dlopen", "__stack_chk_fail",
]
INTERESTING_SET = set(INTERESTING_FUNCS)
SIGNAL_RE = re.compile(r"(flag|ctf\{|correct|wrong|congrat|win|shell|seccomp|upx!|go\.buildid|rustc|glibc)", re.I)


def _read_cstr(buf: bytes, offset: int) -> str:
    """从字符串表缓冲区读取 NUL 结尾 ASCII 名称。"""
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset)
    if end == -1:
        end = len(buf)
    return buf[offset:end].decode("ascii", errors="replace")


def parse_elf(path: Path) -> Optional[Dict[str, Any]]:
    """严格按 ELF32(>=52B)/ELF64(>=64B) 解析头、程序头与真实符号表（.dynsym/.symtab）。"""
    file_size = path.stat().st_size
    if file_size < 16:
        return None
    with path.open("rb") as f:
        e_ident = f.read(16)
        if e_ident[:4] != b"\x7fELF":
            return None
        ei_class = e_ident[4]
        ei_data = e_ident[5]
        warnings: List[str] = []

        if ei_class not in (1, 2) or ei_data not in (1, 2):
            return {
                "valid_header": False,
                "parse_level": "ident_only",
                "warnings": [f"非法 ELF 类别/端序标记: class={ei_class}, data={ei_data}"],
            }

        bits = 64 if ei_class == 2 else 32
        endian = "<" if ei_data == 1 else ">"
        min_hdr = 64 if bits == 64 else 52
        if file_size < min_hdr:
            return {
                "valid_header": False,
                "bits": bits,
                "endian": "little" if ei_data == 1 else "big",
                "parse_level": "truncated_header",
                "warnings": [f"ELF{bits} 头部不完整（仅 {file_size} 字节，至少需要 {min_hdr} 字节）"],
            }

        f.seek(0)
        hdr = f.read(min_hdr)
        if bits == 64:
            e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, _ = struct.unpack(
                endian + "HHIQQQIHHHHHH", hdr[16:64]
            )
            min_ph_size, min_sh_size, sym_size = 56, 64, 24
        else:
            e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, _ = struct.unpack(
                endian + "HHIIIIIHHHHHH", hdr[16:52]
            )
            min_ph_size, min_sh_size, sym_size = 32, 40, 16

        parse_level = "header_only"
        has_interp = False
        interp_path: Optional[str] = None
        nx_enabled: Optional[bool] = None
        has_relro = False
        bind_now = False
        dyn_off: Optional[int] = None
        dyn_size = 0
        ph_parsed = 0

        # 解析 Program Headers（校验表项宽度与边界）
        if e_phnum > 0:
            if e_phentsize < min_ph_size:
                warnings.append(f"Program Header 条目声明长度 {e_phentsize} 小于最小要求 {min_ph_size}，已跳过解析")
            elif e_phoff >= file_size:
                warnings.append(f"e_phoff ({e_phoff}) 超出文件大小 ({file_size})")
            else:
                parse_level = "program_headers"
                for i in range(e_phnum):
                    off = e_phoff + i * e_phentsize
                    if off + min_ph_size > file_size:
                        warnings.append(f"Program Header 第 {i} 项越界截断（共声明 {e_phnum} 项）")
                        break
                    f.seek(off)
                    raw_ph = f.read(min_ph_size)
                    if bits == 64:
                        p_type, p_flags, p_offset, _, _, p_filesz, _, _ = struct.unpack(endian + "IIQQQQQQ", raw_ph)
                    else:
                        p_type, p_offset, _, _, p_filesz, _, p_flags, _ = struct.unpack(endian + "IIIIIIII", raw_ph)
                    ph_parsed += 1
                    if p_type == PT_INTERP and p_offset + p_filesz <= file_size and p_filesz <= 4096:
                        has_interp = True
                        f.seek(p_offset)
                        interp_path = f.read(p_filesz).rstrip(b"\x00").decode("ascii", errors="replace")
                    elif p_type == PT_GNU_STACK:
                        nx_enabled = not bool(p_flags & 1)
                    elif p_type == PT_GNU_RELRO:
                        has_relro = True
                    elif p_type == PT_DYNAMIC and p_offset + p_filesz <= file_size:
                        dyn_off, dyn_size = p_offset, min(p_filesz, 1024 * 1024)

        if dyn_off is not None and dyn_size > 0:
            entry_size = 16 if bits == 64 else 8
            fmt = endian + ("qQ" if bits == 64 else "iI")
            f.seek(dyn_off)
            dyn_raw = f.read(dyn_size)
            for pos in range(0, len(dyn_raw) - entry_size + 1, entry_size):
                d_tag, d_val = struct.unpack(fmt, dyn_raw[pos : pos + entry_size])
                if d_tag == 0:
                    break
                if d_tag == DT_BIND_NOW or (d_tag == DT_FLAGS and (d_val & DF_BIND_NOW)) or (d_tag == DT_FLAGS_1 and (d_val & DF_1_NOW)):
                    bind_now = True

        # 解析 Section Headers 与真实符号表（.dynsym / .symtab）
        verified_symbols: Set[str] = set()
        symtab_status = "absent_or_stripped"
        if e_shoff > 0 and e_shnum > 0:
            if e_shentsize < min_sh_size:
                warnings.append(f"Section Header 条目声明长度 {e_shentsize} 小于最小要求 {min_sh_size}")
            elif e_shoff >= file_size:
                warnings.append(f"e_shoff ({e_shoff}) 超出文件大小 ({file_size})")
            else:
                sections: List[Dict[str, int]] = []
                for i in range(e_shnum):
                    off = e_shoff + i * e_shentsize
                    if off + min_sh_size > file_size:
                        warnings.append(f"Section Header 第 {i} 项越界截断（共声明 {e_shnum} 项）")
                        break
                    f.seek(off)
                    raw_sh = f.read(min_sh_size)
                    if bits == 64:
                        _, sh_type, _, _, sh_offset, sh_size, sh_link, _, _, sh_entsize = struct.unpack(endian + "IIQQQQIIQQ", raw_sh)
                    else:
                        _, sh_type, _, _, sh_offset, sh_size, sh_link, _, _, sh_entsize = struct.unpack(endian + "IIIIIIIIII", raw_sh)
                    sections.append({"type": sh_type, "offset": sh_offset, "size": sh_size, "link": sh_link, "entsize": sh_entsize})
                if sections:
                    parse_level = "section_headers"
                for sec in sections:
                    if sec["type"] not in (SHT_SYMTAB, SHT_DYNSYM):
                        continue
                    link = sec["link"]
                    if not (0 <= link < len(sections)):
                        continue
                    str_sec = sections[link]
                    if str_sec["offset"] + str_sec["size"] > file_size or str_sec["size"] > 16 * 1024 * 1024:
                        continue
                    if sec["offset"] + sec["size"] > file_size or sec["size"] > 16 * 1024 * 1024:
                        continue
                    step = sec["entsize"] if sec["entsize"] >= sym_size else sym_size
                    f.seek(str_sec["offset"])
                    strtab = f.read(str_sec["size"])
                    f.seek(sec["offset"])
                    symraw = f.read(sec["size"])
                    symtab_status = "parsed"
                    for p in range(0, len(symraw) - sym_size + 1, step):
                        st_name = struct.unpack(endian + "I", symraw[p : p + 4])[0]
                        name = _read_cstr(strtab, st_name)
                        if name:
                            base_name = name.split("@", 1)[0]
                            if base_name in INTERESTING_SET:
                                verified_symbols.add(base_name)

        if ph_parsed == 0:
            relro_status = "unknown (no program headers)"
            linking = "unknown (no program headers)"
        else:
            relro_status = "Full RELRO" if (has_relro and bind_now) else ("Partial RELRO" if has_relro else "No RELRO")
            linking = "dynamically linked" if has_interp else "statically linked"

        canary_status: Any = "unknown"
        if symtab_status == "parsed":
            canary_status = "__stack_chk_fail" in verified_symbols

        return {
            "valid_header": True,
            "parse_level": parse_level,
            "bits": bits,
            "endian": "little" if ei_data == 1 else "big",
            "arch": ELF_MACHINES.get(e_machine, f"Unknown(0x{e_machine:x})"),
            "elf_type": ELF_TYPES.get(e_type, f"Unknown({e_type})"),
            "entry_point": hex(e_entry),
            "linking": linking,
            "interpreter": interp_path,
            "program_headers_parsed": ph_parsed,
            "symbol_table_status": symtab_status,
            "verified_elf_symbols": sorted(verified_symbols),
            "mitigations": {
                "PIE": (e_type == 3),
                "NX": nx_enabled if nx_enabled is not None else "unknown (no PT_GNU_STACK)",
                "RELRO": relro_status,
                "Canary_verified_symbol": canary_status,
            },
            "warnings": warnings,
        }


def stream_scan_strings_and_hints(
    path: Path,
    min_len: int = 4,
    max_scan_bytes: int = 32 * 1024 * 1024,
    offset: int = 0,
    limit: int = 80,
) -> Dict[str, Any]:
    """分块流式提取高信号字符串与关键词提示（带跨块重叠与精确文件偏移，支持分页续读）。"""
    file_size = path.stat().st_size
    scan_limit = min(file_size, max_scan_bytes) if max_scan_bytes > 0 else file_size
    chunk_size = 1024 * 1024
    overlap = 256
    str_re = re.compile(rb"[ -~]{" + str(min_len).encode() + rb",}")
    kw_re = re.compile(r"\b(" + "|".join(re.escape(fn) for fn in INTERESTING_FUNCS) + r")\b")

    seen_offsets: Set[int] = set()
    total_strings = 0
    signal_matches: List[Dict[str, Any]] = []
    keyword_hints: Set[str] = set()
    compiler_flags: Dict[str, bool] = {"upx": False, "go": False, "rust": False, "pyinstaller": False}

    with path.open("rb") as f:
        bytes_read = 0
        prev_tail = b""
        while bytes_read < scan_limit:
            chunk = f.read(min(chunk_size, scan_limit - bytes_read))
            if not chunk:
                break
            window = prev_tail + chunk
            win_base = bytes_read - len(prev_tail)

            if b"UPX!" in window:
                compiler_flags["upx"] = True
            if b"Go build ID:" in window or b"runtime.morestack" in window:
                compiler_flags["go"] = True
            if b"rustc" in window or b"core::panicking" in window:
                compiler_flags["rust"] = True
            if b"PyInstaller" in window or b"MEI\x0c\x0b\x0a\x0b\x0e" in window:
                compiler_flags["pyinstaller"] = True

            for m in str_re.finditer(window):
                # 避免在块尾截断字符串：若恰好碰到本窗口末尾且后面还有数据，留给下一块处理
                if m.end() == len(window) and (bytes_read + len(chunk)) < scan_limit:
                    continue
                abs_off = win_base + m.start()
                if abs_off in seen_offsets:
                    continue
                seen_offsets.add(abs_off)
                total_strings += 1
                s = m.group(0).decode("ascii", errors="ignore")
                for km in kw_re.finditer(s):
                    keyword_hints.add(km.group(1))
                if SIGNAL_RE.search(s):
                    signal_matches.append({"byte_offset": abs_off, "hex_offset": hex(abs_off), "text": s[:300], "text_truncated": len(s) > 300})

            bytes_read += len(chunk)
            prev_tail = window[-overlap:] if len(window) >= overlap else window

    compiler_hints: List[str] = []
    if compiler_flags["upx"]:
        compiler_hints.append("UPX packed (string hint)")
    if compiler_flags["go"]:
        compiler_hints.append("Go binary (string hint)")
    if compiler_flags["rust"]:
        compiler_hints.append("Rust binary (string hint)")
    if compiler_flags["pyinstaller"]:
        compiler_hints.append("PyInstaller archive (string hint)")

    total_signals = len(signal_matches)
    page = signal_matches[offset : offset + limit]
    shown = len(page)
    has_more = (offset + shown) < total_signals

    return {
        "coverage": {
            "bytes_scanned": bytes_read,
            "total_bytes": file_size,
            "complete": bytes_read == file_size,
        },
        "total_strings_scanned": total_strings,
        "compiler_hints": compiler_hints,
        "string_keyword_hints": sorted(keyword_hints),
        "signal_strings_total": total_signals,
        "signal_strings_offset": offset,
        "signal_strings_shown": shown,
        "signal_strings_truncated": has_more,
        "next_offset": (offset + shown) if has_more else None,
        "signal_strings": page,
    }


def triage_binary(
    path: Path,
    offset: int = 0,
    limit: int = 80,
    max_scan_bytes: int = 32 * 1024 * 1024,
) -> Dict[str, Any]:
    """对目标文件执行证据分层的 ELF 静态体检。"""
    if not path.exists():
        raise ToolkitError(f"输入文件不存在: {path}", "file_not_found", EXIT_USAGE_ERROR)
    if path.is_dir():
        raise ToolkitError(f"输入路径是目录而非文件: {path}", "usage_error", EXIT_USAGE_ERROR)

    elf_info = parse_elf(path)
    is_valid_elf = bool(elf_info is not None and elf_info.get("valid_header"))
    scan = stream_scan_strings_and_hints(path, max_scan_bytes=max_scan_bytes, offset=offset, limit=limit)

    # B02: 严格区分真实 ELF 符号表符号与纯字符串提示；非 ELF 绝不将文本词报为导入符号
    if is_valid_elf and elf_info is not None:
        verified_syms = list(elf_info.get("verified_elf_symbols", []))
        if elf_info.get("symbol_table_status") == "parsed":
            sym_evidence = "verified_elf_symbol_table"
            interesting_syms = verified_syms
        else:
            sym_evidence = "elf_without_symbol_table_see_string_hints"
            interesting_syms = []
    else:
        sym_evidence = "not_valid_elf_plain_text_only"
        interesting_syms = []

    return {
        "ok": True,
        "file": str(path),
        "size": path.stat().st_size,
        "is_elf": is_valid_elf,
        "elf": elf_info,
        "symbol_evidence_level": sym_evidence,
        "interesting_symbols": interesting_syms,
        "string_keyword_hints": scan["string_keyword_hints"],
        "compiler_hints": scan["compiler_hints"],
        "coverage": scan["coverage"],
        "total_strings_scanned": scan["total_strings_scanned"],
        "signal_strings_total": scan["signal_strings_total"],
        "signal_strings_offset": scan["signal_strings_offset"],
        "signal_strings_shown": scan["signal_strings_shown"],
        "signal_strings_truncated": scan["signal_strings_truncated"],
        "next_offset": scan["next_offset"],
        "signal_strings": scan["signal_strings"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="CTF ELF 二进制离线静态体检工具（证据分层 + 分页线索 + 流式扫描）")
    parser.add_argument("binary", type=Path, help="目标二进制文件路径（只读）")
    parser.add_argument("--offset", type=int, default=0, help="高信号字符串分页起始索引（默认 0）")
    parser.add_argument("--limit", type=int, default=80, help="每页最多返回高信号字符串条数（默认 80）")
    parser.add_argument("--max-bytes", type=int, default=32 * 1024 * 1024, help="流式扫描上限字节数（默认 32MB，0 表示不限）")
    parser.add_argument("--debug", action="store_true", help="出错时输出堆栈信息")
    args = parser.parse_args()

    if args.offset < 0 or args.limit <= 0 or args.max_bytes < 0:
        return emit_error(ToolkitError("--offset 必须 >= 0，--limit 必须 > 0，--max-bytes 必须 >= 0", "usage_error", EXIT_USAGE_ERROR), debug=args.debug)

    try:
        rep = triage_binary(args.binary, offset=args.offset, limit=args.limit, max_scan_bytes=args.max_bytes)
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return EXIT_OK
    except ToolkitError as exc:
        return emit_error(exc, debug=args.debug)


if __name__ == "__main__":
    raise SystemExit(main())
