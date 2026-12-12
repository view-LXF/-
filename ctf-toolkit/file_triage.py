#!/usr/bin/env python3
"""CTF 文件快速分诊工具（v5.0）：
- F01: 拒绝输出与输入或双输出路径冲突，原子写入保护原件；
- F02: 严格基于 ZIP EOCD -> 中央目录真实条目偏移解析与验证伪加密，绝不误改普通正文；
- F03: 严格按 PNG Chunk 长度推进验证真实 IEND 结束块，绝不被文本注释中的 IEND 欺骗；
- F04: 全局偏移排序内嵌签名并汇报总数与截断状态，准确区分已知格式与扩展名冲突；
- L01: 大文件自动分块流式计算熵、零字节率与内嵌签名，明确报告扫描覆盖范围。
"""
import json
import math
import struct
import sys
import zipfile
import zlib
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

TOOLKIT_DIR = Path(__file__).resolve().parent
if str(TOOLKIT_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLKIT_DIR))

from _common import (  # noqa: E402
    EXIT_OK,
    EXIT_RUNTIME_ERROR,
    EXIT_USAGE_ERROR,
    ToolkitError,
    ToolkitParser,
    atomic_write_bytes,
    emit_error,
    validate_output_path,
)

PNG_SIG = b"\x89PNG\r\n\x1a\n"
SIGNATURES: List[Tuple[bytes, str]] = [
    (PNG_SIG, "PNG"),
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

EXT_EXPECTED_MAGIC: Dict[str, Tuple[str, ...]] = {
    ".png": ("PNG",),
    ".jpg": ("JPEG",),
    ".jpeg": ("JPEG",),
    ".gif": ("GIF87a", "GIF89a"),
    ".zip": ("ZIP", "ZIP_EOCD"),
    ".apk": ("ZIP",),
    ".jar": ("ZIP",),
    ".rar": ("RAR",),
    ".7z": ("7Z",),
    ".gz": ("GZIP",),
    ".pdf": ("PDF",),
    ".elf": ("ELF",),
    ".exe": ("PE/DOS",),
    ".dll": ("PE/DOS",),
    ".pcap": ("PCAP_LE", "PCAP_BE"),
    ".pcapng": ("PCAPNG",),
    ".sqlite": ("SQLite3",),
    ".db": ("SQLite3",),
}


def shannon_entropy_from_counts(counts: Counter, total: int) -> float:
    """根据全局字节频次表计算 Shannon 熵（支持大文件流式汇总）。"""
    if total <= 0:
        return 0.0
    return -sum((c / total) * math.log2(c / total) for c in counts.values() if c > 0)


def detect_magic(head: bytes) -> str:
    """依据头部字节识别真实文件魔数。"""
    for sig, name in SIGNATURES:
        if head.startswith(sig):
            return name
    if len(head) >= 4 and all(32 <= b <= 126 or b in (9, 10, 13) for b in head[:64]):
        return "ASCII_TEXT"
    return "UNKNOWN/RAW"


def stream_stats_and_embedded(
    path: Path,
    max_scan_bytes: int = 32 * 1024 * 1024,
    chunk_size: int = 1024 * 1024,
    max_hits: int = 30,
) -> Dict[str, Any]:
    """流式分块扫描文件统计熵、零字节率与按全局偏移排序的内嵌文件签名（跨块保留重叠防漏检）。"""
    file_size = path.stat().st_size
    scan_limit = min(file_size, max_scan_bytes) if max_scan_bytes > 0 else file_size
    counts: Counter = Counter()
    overlap = 64
    all_hits: List[Tuple[int, str]] = []
    seen_hits = set()
    head_bytes = b""
    tail_bytes = b""

    with path.open("rb") as f:
        head_bytes = f.read(64)
        if file_size > 0:
            f.seek(max(0, file_size - 16))
            tail_bytes = f.read(16)
        f.seek(0)

        bytes_read = 0
        prev_tail = b""
        while bytes_read < scan_limit:
            to_read = min(chunk_size, scan_limit - bytes_read)
            chunk = f.read(to_read)
            if not chunk:
                break
            counts.update(chunk)
            window = prev_tail + chunk
            win_base = bytes_read - len(prev_tail)

            for sig, name in SIGNATURES:
                if len(sig) < 3:
                    continue
                pos = window.find(sig)
                while pos != -1:
                    abs_off = win_base + pos
                    if abs_off > 0 and (abs_off, name) not in seen_hits:
                        seen_hits.add((abs_off, name))
                        all_hits.append((abs_off, name))
                    pos = window.find(sig, pos + 1)

            bytes_read += len(chunk)
            prev_tail = window[-overlap:] if len(window) >= overlap else window

    all_hits.sort(key=lambda item: (item[0], item[1]))
    displayed = [
        {"offset": off, "hex_offset": hex(off), "type": name}
        for off, name in all_hits[:max_hits]
    ]
    zero_count = counts.get(0, 0)
    return {
        "file_size": file_size,
        "bytes_scanned": bytes_read,
        "complete": bytes_read == file_size,
        "head_bytes": head_bytes,
        "tail_bytes": tail_bytes,
        "entropy": round(shannon_entropy_from_counts(counts, bytes_read), 4),
        "zero_ratio": round((zero_count / bytes_read) if bytes_read else 0.0, 4),
        "embedded_total": len(all_hits),
        "embedded_shown": len(displayed),
        "embedded_truncated": len(all_hits) > max_hits,
        "embedded_signatures": displayed,
    }


def inspect_png_strict(data: bytes) -> Optional[Dict[str, Any]]:
    """严格按 PNG Chunk 长度逐块遍历，验证 IHDR 与真实 IEND 结束位置（杜绝注释内同名文本误判）。"""
    if not data.startswith(PNG_SIG):
        return None
    if len(data) < 33 or data[12:16] != b"IHDR":
        return {
            "valid_structure": False,
            "error": "PNG 文件过短或首块非标准 IHDR",
            "iend_trusted": False,
            "tail_offset": None,
            "tail_bytes": 0,
            "tail_magic": None,
        }

    ihdr_len = struct.unpack(">I", data[8:12])[0]
    if ihdr_len != 13:
        return {
            "valid_structure": False,
            "error": f"IHDR 长度异常: {ihdr_len}（标准应为 13）",
            "iend_trusted": False,
            "tail_offset": None,
            "tail_bytes": 0,
            "tail_magic": None,
        }

    width, height = struct.unpack(">II", data[16:24])
    stored_ihdr_crc = struct.unpack(">I", data[29:33])[0]
    calc_ihdr_crc = zlib.crc32(data[12:29]) & 0xFFFFFFFF

    pos = 8
    chunk_count = 0
    has_idat = False
    all_crc_valid = True
    iend_found = False
    iend_valid = False
    tail_offset: Optional[int] = None
    parse_error: Optional[str] = None

    while pos + 12 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        cdata_start = pos + 8
        cdata_end = cdata_start + length
        if cdata_end + 4 > len(data):
            parse_error = f"块 {ctype.decode('latin-1', errors='replace')} 在偏移 {pos} 处越界截断"
            break
        cdata = data[cdata_start:cdata_end]
        stored_crc = struct.unpack(">I", data[cdata_end : cdata_end + 4])[0]
        calc_crc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
        chunk_count += 1
        if ctype == b"IDAT":
            has_idat = True
        if stored_crc != calc_crc:
            all_crc_valid = False
        next_pos = cdata_end + 4

        if ctype == b"IEND":
            iend_found = True
            iend_valid = (length == 0) and (stored_crc == calc_crc)
            tail_offset = next_pos
            break
        pos = next_pos

    tail_len = (len(data) - tail_offset) if (iend_valid and tail_offset is not None) else 0
    tail_magic = detect_magic(data[tail_offset : tail_offset + 64]) if (iend_valid and tail_offset is not None and tail_len > 0) else None

    return {
        "valid_structure": has_idat and all_crc_valid and iend_valid and parse_error is None,
        "has_idat": has_idat,
        "all_chunk_crc_valid": all_crc_valid and parse_error is None,
        "width": width,
        "height": height,
        "ihdr_crc_valid": stored_ihdr_crc == calc_ihdr_crc,
        "chunks_parsed": chunk_count,
        "iend_found": iend_found,
        "iend_trusted": iend_valid,
        "parse_error": parse_error,
        "tail_offset": tail_offset if iend_valid else None,
        "tail_bytes": tail_len,
        "tail_magic": tail_magic,
    }


def _find_zip_eocd(data: bytes) -> Optional[int]:
    """从文件末尾合规窗口（最大 65557 字节）中定位真实 ZIP EOCD 签名位置。"""
    min_pos = max(0, len(data) - 65557)
    pos = data.rfind(b"PK\x05\x06", min_pos)
    while pos != -1:
        if pos + 22 <= len(data):
            comment_len = struct.unpack("<H", data[pos + 20 : pos + 22])[0]
            if pos + 22 + comment_len == len(data):
                return pos
        pos = data.rfind(b"PK\x05\x06", min_pos, pos)
    return None


def inspect_zip_strict(data: bytes) -> Optional[Dict[str, Any]]:
    """严格基于 EOCD -> Central Directory -> Local File Header 结构解析 ZIP，杜绝正文偶含签名造成误判。"""
    if not (data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06")):
        return None

    eocd_off = _find_zip_eocd(data)
    if eocd_off is None:
        return {
            "structure_valid": False,
            "supported_for_auto_fix": False,
            "error": "未找到合法 EOCD（文件截断、带尾部附加或结构损坏）",
            "suspected_pseudo_encryption": False,
        }

    disk_no, cd_disk, disk_entries, total_entries, cd_size, cd_offset = struct.unpack(
        "<HHHHII", data[eocd_off + 4 : eocd_off + 20]
    )
    if disk_no != 0 or cd_disk != 0 or disk_entries != total_entries:
        return {
            "structure_valid": False,
            "supported_for_auto_fix": False,
            "error": "暂不支持多卷分片 ZIP 自动修改",
            "suspected_pseudo_encryption": False,
        }
    if total_entries == 0xFFFF or cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF:
        return {
            "structure_valid": True,
            "supported_for_auto_fix": False,
            "error": "检测到 ZIP64 扩展结构，禁止自动位修改",
            "suspected_pseudo_encryption": False,
        }
    if cd_offset + cd_size > eocd_off:
        return {
            "structure_valid": False,
            "supported_for_auto_fix": False,
            "error": "中央目录偏移或长度越界，结构不可信",
            "suspected_pseudo_encryption": False,
        }

    entries: List[Dict[str, Any]] = []
    pseudo_candidates: List[int] = []
    real_encrypted_count = 0
    inconsistent = False
    pos = cd_offset
    cd_end = cd_offset + cd_size

    for _ in range(total_entries):
        if pos + 46 > cd_end or data[pos : pos + 4] != b"PK\x01\x02":
            inconsistent = True
            break
        cd_flag, cd_method = struct.unpack("<HH", data[pos + 8 : pos + 12])
        name_len, extra_len, comment_len = struct.unpack("<HHH", data[pos + 28 : pos + 34])
        lfh_offset = struct.unpack("<I", data[pos + 42 : pos + 46])[0]
        rec_end = pos + 46 + name_len + extra_len + comment_len
        if rec_end > cd_end:
            inconsistent = True
            break
        name_bytes = data[pos + 46 : pos + 46 + name_len]
        # Match zipfile's default for legacy names when the UTF-8 flag is unset.
        encoding = "utf-8" if cd_flag & 0x800 else "cp437"
        entry_name = name_bytes.decode(encoding, errors="replace")

        if lfh_offset + 30 > cd_offset or data[lfh_offset : lfh_offset + 4] != b"PK\x03\x04":
            inconsistent = True
            break
        lfh_flag, lfh_method = struct.unpack("<HH", data[lfh_offset + 6 : lfh_offset + 10])
        lfh_name_len = struct.unpack("<H", data[lfh_offset + 26 : lfh_offset + 28])[0]
        lfh_name = data[lfh_offset + 30 : lfh_offset + 30 + lfh_name_len]
        if lfh_name != name_bytes or lfh_method != cd_method:
            inconsistent = True
            break

        cd_enc = bool(cd_flag & 1)
        lfh_enc = bool(lfh_flag & 1)
        is_aes = cd_method == 99
        is_pseudo = cd_enc and (not lfh_enc) and (not is_aes)
        if cd_enc and lfh_enc:
            real_encrypted_count += 1
        if is_pseudo:
            pseudo_candidates.append(pos)

        entries.append(
            {
                "name": entry_name,
                "cd_offset": pos,
                "lfh_offset": lfh_offset,
                "method": cd_method,
                "cd_encrypted_bit": cd_enc,
                "lfh_encrypted_bit": lfh_enc,
                "pseudo_candidate": is_pseudo,
            }
        )
        pos = rec_end

    if pos != cd_end or len(entries) != total_entries:
        inconsistent = True

    return {
        "structure_valid": not inconsistent,
        "total_entries": total_entries,
        "parsed_entries": len(entries),
        "real_encrypted_entries": real_encrypted_count,
        "pseudo_candidate_offsets": pseudo_candidates,
        "suspected_pseudo_encryption": (not inconsistent) and len(pseudo_candidates) > 0 and real_encrypted_count == 0,
        "supported_for_auto_fix": (not inconsistent) and len(pseudo_candidates) > 0 and real_encrypted_count == 0,
        "entries": entries[:50],
        "entries_truncated": len(entries) > 50,
    }


def fix_zip_pseudo_entries(data: bytes, pseudo_offsets: List[int]) -> bytes:
    """仅修改经真实中央目录核实的伪加密条目 CD 标志位（bit 0），绝不触碰任何正文或其他条目。"""
    buf = bytearray(data)
    for cd_off in pseudo_offsets:
        if buf[cd_off : cd_off + 4] != b"PK\x01\x02":
            raise ToolkitError(f"偏移 {cd_off} 处非中央目录签名，中止修复", error_type="zip_fix_error", exit_code=EXIT_RUNTIME_ERROR)
        flag = struct.unpack("<H", buf[cd_off + 8 : cd_off + 10])[0]
        buf[cd_off + 8 : cd_off + 10] = struct.pack("<H", flag & ~1)
    return bytes(buf)


def _verify_zip_integrity(zip_path: Path) -> None:
    """用标准 zipfile.testzip() 逐条核对修复后副本的压缩流与 CRC32，任意条目损坏立即拒绝发布。"""
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            bad = zf.testzip()
            if bad is not None:
                raise ToolkitError(
                    f"修复副本 CRC 完整性验证失败，损坏条目: {bad}（可能为真加密而非伪加密）",
                    error_type="zip_verify_failed",
                    exit_code=EXIT_RUNTIME_ERROR,
                )
    except ToolkitError:
        raise
    except Exception as exc:
        raise ToolkitError(
            f"修复副本无法作为合法 ZIP 打开或解压校验失败: {exc}",
            error_type="zip_verify_failed",
            exit_code=EXIT_RUNTIME_ERROR,
        ) from exc


def triage_file(
    path: Path,
    extract_tail_to: Optional[Path] = None,
    fix_zip_to: Optional[Path] = None,
    overwrite: bool = False,
    max_scan_bytes: int = 32 * 1024 * 1024,
    max_hits: int = 30,
) -> Dict[str, Any]:
    """执行完整文件分诊、冲突安全检查与可选的验证式导出/修复。"""
    if not path.exists():
        raise ToolkitError(f"输入文件不存在: {path}", error_type="file_not_found", exit_code=EXIT_USAGE_ERROR)
    if path.is_dir():
        raise ToolkitError(f"输入路径是目录而非文件: {path}", error_type="usage_error", exit_code=EXIT_USAGE_ERROR)

    # 先行校验所有输出路径冲突（F01）
    if extract_tail_to is not None:
        validate_output_path(
            extract_tail_to,
            input_paths=[path],
            other_output_paths=[fix_zip_to] if fix_zip_to is not None else [],
            overwrite=overwrite,
        )
    if fix_zip_to is not None:
        validate_output_path(
            fix_zip_to,
            input_paths=[path],
            other_output_paths=[extract_tail_to] if extract_tail_to is not None else [],
            overwrite=overwrite,
        )

    if extract_tail_to is not None and fix_zip_to is not None:
        raise ToolkitError("尾部导出和 ZIP 修复需分步执行", "usage_error", EXIT_USAGE_ERROR)

    stats = stream_stats_and_embedded(path, max_scan_bytes=max_scan_bytes, max_hits=max_hits)
    magic = detect_magic(stats["head_bytes"])
    ext = path.suffix.lower()

    # 仅在文件合理范围内且需要深度结构检查（PNG/ZIP）时读取完整内容
    full_data: Optional[bytes] = None
    if magic in ("PNG", "ZIP", "ZIP_EOCD") and stats["file_size"] <= max(max_scan_bytes, 64 * 1024 * 1024):
        full_data = path.read_bytes()

    png_info = inspect_png_strict(full_data) if (full_data is not None and magic == "PNG") else None
    zip_info = inspect_zip_strict(full_data) if (full_data is not None and magic in ("ZIP", "ZIP_EOCD")) else None

    advice: List[str] = []
    ext_conflict: Dict[str, Any] = {"status": "unchecked", "extension": ext, "detected_magic": magic}
    if ext in EXT_EXPECTED_MAGIC:
        expected = EXT_EXPECTED_MAGIC[ext]
        if magic in expected:
            ext_conflict["status"] = "match"
        elif magic == "UNKNOWN/RAW":
            ext_conflict["status"] = "unknown_format"
            advice.append(f"扩展名 {ext} 对应头部无法识别为已知魔数：排查缺头、反转或加密。")
        else:
            ext_conflict["status"] = "known_type_mismatch"
            advice.append(f"格式冲突：扩展名为 {ext}（期望 {'/'.join(expected)}），但真实魔数为 {magic}。")

    if stats["entropy"] >= 7.8:
        advice.append("高熵（>=7.8）：内容大概率已压缩或加密。")
    if stats["zero_ratio"] >= 0.4:
        advice.append(f"零字节占比偏高（{stats['zero_ratio']:.1%}）：可能存在填充、稀疏结构或编码偏移。")
    if not stats["complete"]:
        advice.append(f"文件超出默认扫描上限，仅扫描前 {stats['bytes_scanned']} / {stats['file_size']} 字节（可用 --max-bytes 扩大）。")

    if extract_tail_to is not None and png_info is None:
        if magic == "PNG":
            raise ToolkitError("PNG 超出结构检查预算，未导出", "png_not_scanned", EXIT_RUNTIME_ERROR)
        raise ToolkitError("--extract-tail 仅适用于 PNG", "usage_error", EXIT_USAGE_ERROR)

    if png_info is not None:
        if png_info.get("ihdr_crc_valid") is False:
            advice.append("PNG IHDR CRC 校验失败：可能修改了宽高，建议运行 ctf_cli.py png 修复。")
        if not png_info.get("iend_trusted"):
            advice.append("PNG 未检测到可信 IEND 结束块，已禁用自动尾部导出。")
            if extract_tail_to is not None:
                raise ToolkitError(
                    "PNG IEND 结束块缺失或 CRC 不可信，拒绝盲目导出尾部数据",
                    error_type="untrusted_png_iend",
                    exit_code=EXIT_RUNTIME_ERROR,
                )
        elif int(png_info["tail_bytes"]) > 0:
            advice.append(f"PNG 可信 IEND 后存在 {png_info['tail_bytes']} 字节尾部数据（类型：{png_info['tail_magic']}）。")
            if extract_tail_to is not None and full_data is not None:
                tail_off = int(png_info["tail_offset"])
                atomic_write_bytes(
                    extract_tail_to,
                    full_data[tail_off:],
                    input_paths=[path],
                    other_output_paths=[fix_zip_to] if fix_zip_to is not None else [],
                    overwrite=overwrite,
                )
                png_info["extracted_tail_path"] = str(extract_tail_to)
        elif extract_tail_to is not None:
            raise ToolkitError("PNG 无尾部数据可导出", "no_tail_data", EXIT_RUNTIME_ERROR)

    if zip_info is not None:
        if zip_info.get("suspected_pseudo_encryption"):
            advice.append(
                f"经真实中央目录核实，发现 {len(zip_info['pseudo_candidate_offsets'])} 个疑似伪加密条目，可用 --fix-zip 生成验证后的修复副本。"
            )
        if fix_zip_to is not None:
            if not zip_info.get("supported_for_auto_fix"):
                raise ToolkitError(
                    zip_info.get("error") or "该 ZIP 非已确认伪加密（普通正常 ZIP、真加密或结构不一致），拒绝自动修改",
                    error_type="zip_not_pseudo_encrypted",
                    exit_code=EXIT_USAGE_ERROR,
                )
            assert full_data is not None
            fixed_bytes = fix_zip_pseudo_entries(full_data, list(zip_info["pseudo_candidate_offsets"]))
            atomic_write_bytes(
                fix_zip_to,
                fixed_bytes,
                input_paths=[path],
                other_output_paths=[extract_tail_to] if extract_tail_to is not None else [],
                overwrite=overwrite,
                validator=_verify_zip_integrity,
            )
            zip_info["fixed_zip_path"] = str(fix_zip_to)
            zip_info["fixed_headers"] = len(zip_info["pseudo_candidate_offsets"])
            zip_info["crc_verified"] = True
    elif fix_zip_to is not None:
        raise ToolkitError("输入文件不是可解析的 ZIP 压缩包，拒绝 --fix-zip", error_type="usage_error", exit_code=EXIT_USAGE_ERROR)

    # 移除内部原始 bytes 字段并构造清晰 JSON
    return {
        "ok": True,
        "file": str(path),
        "size": stats["file_size"],
        "extension": ext,
        "magic": magic,
        "extension_check": ext_conflict,
        "head_hex": stats["head_bytes"][:16].hex(),
        "tail_hex": stats["tail_bytes"].hex(),
        "coverage": {
            "mode": "full" if stats["complete"] else "prefix_chunked",
            "bytes_scanned": stats["bytes_scanned"],
            "total_bytes": stats["file_size"],
            "complete": stats["complete"],
        },
        "entropy": stats["entropy"],
        "zero_ratio": stats["zero_ratio"],
        "embedded_total": stats["embedded_total"],
        "embedded_shown": stats["embedded_shown"],
        "embedded_truncated": stats["embedded_truncated"],
        "embedded_signatures": stats["embedded_signatures"],
        "png_info": png_info,
        "zip_info": zip_info,
        "advice": advice,
    }


def main() -> int:
    parser = ToolkitParser(description="CTF 文件魔数/熵/内嵌签名/PNG严格尾部/ZIP真实目录伪加密分诊工具")
    parser.add_argument("file", type=Path, help="待分析的目标文件路径（只读）")
    parser.add_argument("--extract-tail", type=Path, default=None, help="将 PNG 可信 IEND 尾部数据导出到新文件")
    parser.add_argument("--fix-zip", type=Path, default=None, help="将经真实目录核实并校验 CRC 的伪加密修复副本写入新文件")
    parser.add_argument("--overwrite", action="store_true", help="允许覆盖已存在的非输入输出文件")
    parser.add_argument("--max-bytes", type=int, default=32 * 1024 * 1024, help="流式扫描上限字节数（默认 32MB，0 表示不限）")
    parser.add_argument("--max-hits", type=int, default=30, help="最多显示内嵌签名条数（默认 30）")
    parser.add_argument("--debug", action="store_true", help="出错时输出堆栈信息")
    args = parser.parse_args()

    if args.max_bytes < 0 or args.max_hits <= 0:
        return emit_error(ToolkitError("--max-bytes 必须 >= 0 且 --max-hits 必须 > 0", "usage_error", EXIT_USAGE_ERROR), debug=args.debug)

    try:
        result = triage_file(
            args.file,
            extract_tail_to=args.extract_tail,
            fix_zip_to=args.fix_zip,
            overwrite=args.overwrite,
            max_scan_bytes=args.max_bytes,
            max_hits=args.max_hits,
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return EXIT_OK
    except ToolkitError as exc:
        return emit_error(exc, debug=args.debug)


if __name__ == "__main__":
    raise SystemExit(main())
