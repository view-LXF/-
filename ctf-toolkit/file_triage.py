#!/usr/bin/env python3
"""CTF 文件快速分诊工具：魔数鉴定、Shannon 熵、零字节率、内嵌签名扫描、PNG 尾部切分与 ZIP 伪加密修复。"""
import argparse
import json
import math
import struct
import zlib
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Tuple

SIGNATURES: List[Tuple[bytes, str]] = [
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"\xff\xd8\xff", "JPEG"),
    (b"GIF87a", "GIF87a"),
    (b"GIF89a", "GIF89a"),
    (b"PK\x03\x04", "ZIP"),
    (b"PK\x05\x06", "ZIP_EOCD"),
    (b"Rar!\x1a\x07", "RAR"),
    (b"7z\xbc\xaf\x27\x1c", "7Z"),
    (b"\x1f\x8b\x08", "GZIP"),
    (b"%PDF-", "PDF"),
    (b"\x7fELF", "ELF"),
    (b"MZ", "PE/DOS"),
    (b"OggS", "OGG"),
    (b"RIFF", "RIFF(WAV/AVI/WEBP)"),
    (b"SQLite format 3\x00", "SQLite3"),
    (b"\xd4\xc3\xb2\xa1", "PCAP_LE"),
    (b"\xa1\xb2\xc3\xd4", "PCAP_BE"),
    (b"\x0a\x0d\x0d\x0a", "PCAPNG"),
]


def shannon_entropy(data: bytes) -> float:
    """计算字节序列的 Shannon 熵（0.0 ~ 8.0）。"""
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def detect_magic(data: bytes) -> str:
    """识别文件头部真实魔数。"""
    for sig, name in SIGNATURES:
        if data.startswith(sig):
            return name
    if len(data) >= 4 and all(32 <= b <= 126 or b in (9, 10, 13) for b in data[:64]):
        return "ASCII_TEXT"
    return "UNKNOWN/RAW"


def scan_embedded(data: bytes, max_hits: int = 30) -> List[Dict[str, object]]:
    """扫描文件内部嵌入的常见文件头签名（跳过偏移 0）。"""
    hits: List[Dict[str, object]] = []
    for sig, name in SIGNATURES:
        if len(sig) < 3:
            continue
        pos = data.find(sig, 1)
        while pos != -1 and len(hits) < max_hits:
            hits.append({"offset": pos, "hex_offset": hex(pos), "type": name})
            pos = data.find(sig, pos + 1)
    hits.sort(key=lambda item: int(item["offset"]))
    return hits[:max_hits]


def inspect_png_tail(data: bytes) -> Optional[Dict[str, object]]:
    """检查 PNG IHDR 宽高与 IEND 尾部附加数据。"""
    if not data.startswith(b"\x89PNG\r\n\x1a\n") or len(data) < 33:
        return None
    width, height = struct.unpack(">II", data[16:24])
    ihdr_chunk = data[12:29]
    stored_crc = struct.unpack(">I", data[29:33])[0]
    calc_crc = zlib.crc32(ihdr_chunk) & 0xFFFFFFFF
    iend_pos = data.find(b"IEND")
    tail_offset = iend_pos + 8 if iend_pos != -1 else None
    tail_len = (len(data) - tail_offset) if (tail_offset is not None and tail_offset <= len(data)) else 0
    tail_magic = detect_magic(data[tail_offset:]) if (tail_offset is not None and tail_len > 0) else None
    return {
        "width": width,
        "height": height,
        "ihdr_crc_valid": stored_crc == calc_crc,
        "tail_offset": tail_offset,
        "tail_bytes": tail_len,
        "tail_magic": tail_magic,
    }


def inspect_zip_pseudo_encryption(data: bytes) -> Optional[Dict[str, object]]:
    """检测 ZIP 文件中本地文件头与中央目录的加密标记是否构成伪加密。"""
    if not data.startswith(b"PK\x03\x04"):
        return None
    lfh_flags: List[Tuple[int, int]] = []
    cd_flags: List[Tuple[int, int]] = []

    pos = 0
    while True:
        idx = data.find(b"PK\x03\x04", pos)
        if idx == -1 or idx + 8 > len(data):
            break
        flag = struct.unpack("<H", data[idx + 6 : idx + 8])[0]
        lfh_flags.append((idx, flag))
        pos = idx + 4

    pos = 0
    while True:
        idx = data.find(b"PK\x01\x02", pos)
        if idx == -1 or idx + 10 > len(data):
            break
        flag = struct.unpack("<H", data[idx + 8 : idx + 10])[0]
        cd_flags.append((idx, flag))
        pos = idx + 4

    lfh_enc = any(f & 1 for _, f in lfh_flags)
    cd_enc = any(f & 1 for _, f in cd_flags)
    return {
        "local_headers": len(lfh_flags),
        "central_headers": len(cd_flags),
        "lfh_encrypted_bit": lfh_enc,
        "cd_encrypted_bit": cd_enc,
        "suspected_pseudo_encryption": (not lfh_enc) and cd_enc,
    }


def fix_zip_pseudo_encryption(data: bytes) -> Tuple[bytes, int]:
    """将 ZIP 中央目录加密标志位（bit 0）清零并返回修复后字节与改动计数。"""
    buf = bytearray(data)
    fixed = 0
    pos = 0
    while True:
        idx = buf.find(b"PK\x01\x02", pos)
        if idx == -1 or idx + 10 > len(buf):
            break
        flag = struct.unpack("<H", buf[idx + 8 : idx + 10])[0]
        if flag & 1:
            buf[idx + 8 : idx + 10] = struct.pack("<H", flag & ~1)
            fixed += 1
        pos = idx + 4
    return bytes(buf), fixed


def triage_file(path: Path, extract_tail_to: Optional[Path] = None, fix_zip_to: Optional[Path] = None) -> Dict[str, object]:
    """执行完整文件分诊并返回结构化报告。"""
    data = path.read_bytes()
    zero_ratio = (data.count(0) / len(data)) if data else 0.0
    entropy = shannon_entropy(data)
    magic = detect_magic(data)
    embedded = scan_embedded(data)
    png_info = inspect_png_tail(data)
    zip_info = inspect_zip_pseudo_encryption(data)

    advice: List[str] = []
    if path.suffix.lower() in (".jpg", ".jpeg", ".png", ".gif") and magic == "UNKNOWN/RAW":
        advice.append("扩展名与魔数不匹配：优先排查文件头损坏、字节反转或异或/对称加密。")
    if entropy >= 7.8:
        advice.append("高熵（>=7.8）：内容大概率已压缩或加密。")
    if zero_ratio >= 0.4:
        advice.append(f"零字节占比偏高（{zero_ratio:.1%}）：可能存在填充、稀疏结构或编码偏移。")
    if png_info and not png_info["ihdr_crc_valid"]:
        advice.append("PNG IHDR CRC 校验失败：可能修改了图片宽高，建议按 CRC 爆破还原宽高。")
    if png_info and int(png_info["tail_bytes"]) > 0:
        advice.append(f"PNG IEND 后存在 {png_info['tail_bytes']} 字节尾部数据（类型：{png_info['tail_magic']}），建议切出分析。")
        if extract_tail_to is not None:
            tail_offset = int(png_info["tail_offset"])
            extract_tail_to.parent.mkdir(parents=True, exist_ok=True)
            extract_tail_to.write_bytes(data[tail_offset:])
            png_info["extracted_tail_path"] = str(extract_tail_to)
    if zip_info and zip_info["suspected_pseudo_encryption"]:
        advice.append("疑似 ZIP 伪加密（LFH 未置加密位而 CD 置位），可直接使用 --fix-zip 生成修复副本。")
    if fix_zip_to is not None and zip_info is not None:
        fixed_bytes, count = fix_zip_pseudo_encryption(data)
        fix_zip_to.parent.mkdir(parents=True, exist_ok=True)
        fix_zip_to.write_bytes(fixed_bytes)
        zip_info["fixed_zip_path"] = str(fix_zip_to)
        zip_info["fixed_headers"] = count

    return {
        "file": str(path),
        "size": len(data),
        "extension": path.suffix,
        "magic": magic,
        "head_hex": data[:16].hex(),
        "tail_hex": data[-16:].hex() if data else "",
        "entropy": round(entropy, 4),
        "zero_ratio": round(zero_ratio, 4),
        "embedded_signatures": embedded,
        "png_info": png_info,
        "zip_info": zip_info,
        "advice": advice,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="CTF 文件魔数/熵/内嵌签名/PNG尾部/ZIP伪加密一键分诊工具")
    parser.add_argument("file", type=Path, help="待分析的目标文件路径（只读）")
    parser.add_argument("--extract-tail", type=Path, default=None, help="将 PNG IEND 尾部附加数据导出到指定文件")
    parser.add_argument("--fix-zip", type=Path, default=None, help="将修复伪加密后的 ZIP 副本写入指定文件")
    args = parser.parse_args()
    result = triage_file(args.file, extract_tail_to=args.extract_tail, fix_zip_to=args.fix_zip)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
