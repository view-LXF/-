#!/usr/bin/env python3
"""CTF PNG 诊断与修复器：全 Chunk 审计、tEXt/zTXt 文本提取、IHDR 宽高 CRC 自动爆破修复、可选位平面 ASCII 线索扫描。"""
import argparse
import json
import re
import struct
import zlib
from pathlib import Path
from typing import Dict, List, Optional, Tuple

PNG_SIG = b"\x89PNG\r\n\x1a\n"
FLAG_RE = re.compile(r"(?:flag|ctf|dasctf|nssctf|picoctf|htb|bjd|sctf|iscc)\{[^\s\}]{2,120}\}", re.I)


def parse_chunks(data: bytes) -> Tuple[List[Dict[str, object]], List[Dict[str, str]]]:
    """解析 PNG 全部 Chunk，校验每块 CRC 并提取 tEXt/zTXt/iTXt 文本。"""
    if not data.startswith(PNG_SIG):
        raise ValueError("输入文件不是合法 PNG（缺少标准 8 字节文件头）")
    pos = 8
    chunks: List[Dict[str, object]] = []
    texts: List[Dict[str, str]] = []

    while pos + 12 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        cdata_start = pos + 8
        cdata_end = cdata_start + length
        if cdata_end + 4 > len(data):
            chunks.append({"type": ctype.decode("latin-1"), "offset": pos, "length": length, "error": "truncated"})
            break
        cdata = data[cdata_start:cdata_end]
        stored_crc = struct.unpack(">I", data[cdata_end : cdata_end + 4])[0]
        calc_crc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
        cname = ctype.decode("latin-1")
        chunks.append(
            {
                "type": cname,
                "offset": pos,
                "length": length,
                "crc_valid": stored_crc == calc_crc,
            }
        )

        if cname == "tEXt" and b"\x00" in cdata:
            k, v = cdata.split(b"\x00", 1)
            texts.append({"chunk": "tEXt", "key": k.decode("latin-1"), "value": v.decode("utf-8", errors="replace")[:500]})
        elif cname == "zTXt" and b"\x00" in cdata:
            k, rest = cdata.split(b"\x00", 1)
            if len(rest) >= 2:
                try:
                    val = zlib.decompress(rest[1:]).decode("utf-8", errors="replace")
                except Exception as exc:
                    val = f"<decompress error: {exc}>"
                texts.append({"chunk": "zTXt", "key": k.decode("latin-1"), "value": val[:500]})
        elif cname == "iTXt" and b"\x00" in cdata:
            k, rest = cdata.split(b"\x00", 1)
            texts.append({"chunk": "iTXt", "key": k.decode("latin-1"), "value": rest.decode("utf-8", errors="replace")[:500]})

        pos = cdata_end + 4
        if cname == "IEND":
            break
    return chunks, texts


def brute_ihdr_dimensions(
    data: bytes,
    max_dim: int = 4096,
    brute_both: bool = False,
) -> Optional[Tuple[int, int]]:
    """根据 IHDR 块的原始 CRC 反推真实的 (width, height)。"""
    if not data.startswith(PNG_SIG) or len(data) < 33 or data[12:16] != b"IHDR":
        return None
    orig_w, orig_h = struct.unpack(">II", data[16:24])
    rest5 = data[24:29]
    target_crc = struct.unpack(">I", data[29:33])[0]

    # 1. 先固定宽度只扫高度（CTF 90% 情况都是改小高度截断下半张图）
    for h in range(1, max_dim + 1):
        cand = b"IHDR" + struct.pack(">II", orig_w, h) + rest5
        if (zlib.crc32(cand) & 0xFFFFFFFF) == target_crc:
            return (orig_w, h)

    # 2. 再固定高度只扫宽度
    for w in range(1, max_dim + 1):
        cand = b"IHDR" + struct.pack(">II", w, orig_h) + rest5
        if (zlib.crc32(cand) & 0xFFFFFFFF) == target_crc:
            return (w, orig_h)

    # 3. 如显式开启 --brute-both，执行二维网格搜索（限制上限防卡死）
    if brute_both:
        cap = min(max_dim, 2500)
        for w in range(1, cap + 1):
            prefix = b"IHDR" + struct.pack(">I", w)
            crc_w = zlib.crc32(prefix)
            for h in range(1, cap + 1):
                if (zlib.crc32(struct.pack(">I", h) + rest5, crc_w) & 0xFFFFFFFF) == target_crc:
                    return (w, h)
    return None


def scan_lsb_planes(path: Path, max_bits: int = 2) -> List[Dict[str, object]]:
    """若本机安装了 Pillow，自动扫描 R/G/B 通道最低位平面并提取可打印 ASCII/Flag 线索（替代 Stegsolve）。"""
    try:
        from PIL import Image
    except ImportError:
        return [{"note": "Pillow 未安装，跳过位平面扫描（pip install Pillow 后可用）"}]

    img = Image.open(path).convert("RGB")
    pixels = list(img.getdata())
    findings: List[Dict[str, object]] = []
    channels = ("R", "G", "B")

    for ch_idx, ch_name in enumerate(channels):
        for bit in range(max_bits):
            bits = [(px[ch_idx] >> bit) & 1 for px in pixels[:65536]]
            out_bytes = bytearray()
            for i in range(0, len(bits) - 7, 8):
                val = 0
                for b in bits[i : i + 8]:
                    val = (val << 1) | b
                out_bytes.append(val)
            ascii_runs = re.findall(rb"[ -~]{6,}", bytes(out_bytes))
            flag_hits = [m.group(0).decode("ascii", errors="ignore") for m in FLAG_RE.finditer(bytes(out_bytes).decode("latin-1"))]
            if flag_hits or ascii_runs:
                findings.append(
                    {
                        "plane": f"{ch_name}_bit{bit}",
                        "flag_hits": flag_hits[:5],
                        "sample_strings": [s.decode("ascii", errors="ignore")[:100] for s in ascii_runs[:5]],
                    }
                )
    return findings


def diagnose_png(
    path: Path,
    fix_out: Optional[Path] = None,
    max_dim: int = 4096,
    brute_both: bool = False,
    scan_planes: bool = False,
) -> Dict[str, object]:
    """执行 PNG 全套诊断与可选 IHDR 修复。"""
    data = path.read_bytes()
    chunks, texts = parse_chunks(data)
    orig_w, orig_h = struct.unpack(">II", data[16:24])
    ihdr_ok = bool(chunks and chunks[0].get("type") == "IHDR" and chunks[0].get("crc_valid"))

    repaired_dims: Optional[Tuple[int, int]] = None
    fixed_path_str: Optional[str] = None
    if not ihdr_ok:
        repaired_dims = brute_ihdr_dimensions(data, max_dim=max_dim, brute_both=brute_both)
        if repaired_dims and fix_out is not None:
            patched = bytearray(data)
            patched[16:24] = struct.pack(">II", repaired_dims[0], repaired_dims[1])
            fix_out.parent.mkdir(parents=True, exist_ok=True)
            fix_out.write_bytes(bytes(patched))
            fixed_path_str = str(fix_out)

    planes = scan_lsb_planes(path) if scan_planes else None
    return {
        "file": str(path),
        "orig_dimensions": [orig_w, orig_h],
        "ihdr_crc_valid": ihdr_ok,
        "repaired_dimensions": list(repaired_dims) if repaired_dims else None,
        "fixed_output": fixed_path_str,
        "chunk_count": len(chunks),
        "chunks": chunks,
        "text_chunks": texts,
        "bitplane_scan": planes,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="CTF PNG 诊断与 IHDR CRC 宽高自动修复器")
    parser.add_argument("file", type=Path, help="目标 PNG 文件路径（只读）")
    parser.add_argument("--fix-out", type=Path, default=None, help="IHDR CRC 爆破命中后输出修复 PNG 的路径")
    parser.add_argument("--max-dim", type=int, default=4096, help="宽高爆破上限（默认 4096）")
    parser.add_argument("--brute-both", action="store_true", help="宽高同时被修改时开启二维爆破（上限 2500）")
    parser.add_argument("--bitplanes", action="store_true", help="扫描 RGB 低位平面提取隐藏 ASCII/Flag（需 Pillow）")
    args = parser.parse_args()
    rep = diagnose_png(args.file, fix_out=args.fix_out, max_dim=args.max_dim, brute_both=args.brute_both, scan_planes=args.bitplanes)
    print(json.dumps(rep, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
