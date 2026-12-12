#!/usr/bin/env python3
"""CTF PNG 诊断与修复器（v5.0）：
- F01: 路径冲突检查与原子写入保护原件；
- G01: 统一字符串类型，彻底消除位平面命中时重复 .decode() 崩溃，区分依赖缺失/无命中/命中/错误；
- G02: 同时修复与扫描时优先扫描已验证修复副本（或内存修复流），扫描失败不影响基础与修复报告输出；
- G03: 完整校验最短长度、IHDR 合法性、逐块边界、IEND 存在与 CRC，区分尺寸候选与完整图片可读；
- G04: 完整按规范解析 tEXt/zTXt/iTXt（含压缩中文），限制解压炸弹上限并报告截断与完整性；
- L02: 按行分批扫描位平面，不一次性全图转列表，明确报告像素/通道/位覆盖范围。
"""
import io
import json
import re
import struct
import sys
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

TOOLKIT_DIR = Path(__file__).resolve().parent
if str(TOOLKIT_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLKIT_DIR))

from _common import (  # noqa: E402
    EXIT_OK,
    EXIT_PATH_CONFLICT,
    EXIT_USAGE_ERROR,
    ToolkitError,
    ToolkitParser,
    atomic_write_bytes,
    atomic_write_text,
    emit_error,
    validate_output_path,
)

PNG_SIG = b"\x89PNG\r\n\x1a\n"
FLAG_RE = re.compile(r"(?:flag|ctf|dasctf|nssctf|picoctf|htb|bjd|sctf|iscc)\{[^\s\}]{1,120}\}", re.I)


def _safe_zlib_decompress(comp: bytes, max_out: int) -> Tuple[Optional[bytes], bool, Optional[str]]:
    """有界 zlib 解压，防解压炸弹并明确返回 (bytes, truncated, error)。"""
    try:
        decomp = zlib.decompressobj()
        out = decomp.decompress(comp, max_out + 1)
        truncated = len(out) > max_out or bool(decomp.unconsumed_tail)
        if truncated:
            out = out[:max_out]
        elif not decomp.eof:
            return None, False, "压缩数据流不完整"
        return out, truncated, None
    except Exception as exc:
        return None, False, str(exc)


def _decode_text_chunk(
    cname: str,
    cdata: bytes,
    preview_limit: int = 500,
    max_decompress: int = 1024 * 1024,
) -> Dict[str, Any]:
    """按 PNG 规范解析 tEXt / zTXt / iTXt 文本块，完整支持压缩中文与截断标记。"""
    entry: Dict[str, Any] = {"chunk": cname, "key": "", "error": None}
    if b"\x00" not in cdata:
        entry["error"] = "缺少关键字分隔符 NUL"
        return entry

    key_bytes, rest = cdata.split(b"\x00", 1)
    entry["key"] = key_bytes.decode("latin-1", errors="replace")

    if cname == "tEXt":
        full_text = rest.decode("latin-1", errors="replace")
        entry["original_length"] = len(full_text)
        entry["truncated"] = len(full_text) > preview_limit
        entry["value"] = full_text[:preview_limit]
        entry["_full_text"] = full_text
        return entry

    if cname == "zTXt":
        if len(rest) < 1:
            entry["error"] = "zTXt 缺少压缩方法字节"
            return entry
        comp_method = rest[0]
        if comp_method != 0:
            entry["error"] = f"不支持的 zTXt 压缩方法: {comp_method}"
            return entry
        raw, dec_trunc, err = _safe_zlib_decompress(rest[1:], max_decompress)
        if err is not None or raw is None:
            entry["error"] = f"zTXt 解压失败: {err}"
            return entry
        full_text = raw.decode("latin-1", errors="replace")
        entry["decompressed_truncated"] = dec_trunc
        entry["original_length"] = len(full_text)
        entry["truncated"] = dec_trunc or (len(full_text) > preview_limit)
        entry["value"] = full_text[:preview_limit]
        entry["_full_text"] = full_text
        return entry

    if cname == "iTXt":
        # 规范格式：keyword \0 comp_flag(1) comp_method(1) lang_tag \0 translated_keyword \0 text
        if len(rest) < 2:
            entry["error"] = "iTXt 头部长度不足"
            return entry
        comp_flag = rest[0]
        comp_method = rest[1]
        tail = rest[2:]
        parts = tail.split(b"\x00", 2)
        if len(parts) < 3:
            entry["error"] = "iTXt 缺少 language_tag 或 translated_keyword 分隔符"
            return entry
        lang_bytes, trans_bytes, payload = parts
        entry["compression_flag"] = comp_flag
        entry["compression_method"] = comp_method
        entry["language_tag"] = lang_bytes.decode("ascii", errors="replace")
        entry["translated_keyword"] = trans_bytes.decode("utf-8", errors="replace")

        if comp_flag == 1:
            if comp_method != 0:
                entry["error"] = f"不支持的 iTXt 压缩方法: {comp_method}"
                return entry
            raw, dec_trunc, err = _safe_zlib_decompress(payload, max_decompress)
            if err is not None or raw is None:
                entry["error"] = f"iTXt 解压失败: {err}"
                return entry
            full_text = raw.decode("utf-8", errors="replace")
            entry["decompressed_truncated"] = dec_trunc
        elif comp_flag == 0:
            full_text = payload.decode("utf-8", errors="replace")
            entry["decompressed_truncated"] = False
        else:
            entry["error"] = f"非法 iTXt compression_flag: {comp_flag}"
            return entry

        entry["original_length"] = len(full_text)
        entry["truncated"] = bool(entry["decompressed_truncated"]) or (len(full_text) > preview_limit)
        entry["value"] = full_text[:preview_limit]
        entry["_full_text"] = full_text
        return entry

    return entry


def parse_png_structure(
    data: bytes,
    preview_limit: int = 500,
    max_decompress: int = 1024 * 1024,
) -> Dict[str, Any]:
    """安全解析 PNG 全部块结构、校验每块边界与 CRC、核查 IEND 状态，绝不对短文件崩溃。"""
    if len(data) == 0:
        return {"valid_signature": False, "error": "空文件", "chunks": [], "text_chunks": [], "iend_found": False, "iend_valid": False, "image_complete": False}
    if not data.startswith(PNG_SIG):
        return {"valid_signature": False, "error": "缺少标准 8 字节 PNG 文件头", "chunks": [], "text_chunks": [], "iend_found": False, "iend_valid": False, "image_complete": False}
    if len(data) < 33:
        return {
            "valid_signature": True,
            "error": f"文件过短（仅 {len(data)} 字节），不足以包含完整 IHDR 块（至少 33 字节）",
            "orig_dimensions": None,
            "ihdr_present": False,
            "ihdr_crc_valid": False,
            "chunks": [],
            "text_chunks": [],
            "iend_found": False,
            "iend_valid": False,
            "image_complete": False,
        }

    pos = 8
    chunks: List[Dict[str, Any]] = []
    texts: List[Dict[str, Any]] = []
    iend_found = False
    iend_valid = False
    has_idat = False
    parse_error: Optional[str] = None
    all_crc_valid = True

    while pos < len(data):
        if pos + 12 > len(data):
            parse_error = f"偏移 {pos} 处剩余字节不足 12 字节，无法构成合法 Chunk 头"
            break
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        cname = ctype.decode("latin-1", errors="replace")
        cdata_start = pos + 8
        cdata_end = cdata_start + length
        if cdata_end + 4 > len(data):
            chunks.append({"type": cname, "offset": pos, "length": length, "crc_valid": False, "error": "truncated"})
            parse_error = f"Chunk {cname} 在偏移 {pos} 声明长度 {length} 越界截断"
            all_crc_valid = False
            break
        cdata = data[cdata_start:cdata_end]
        stored_crc = struct.unpack(">I", data[cdata_end : cdata_end + 4])[0]
        calc_crc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
        crc_ok = stored_crc == calc_crc
        if not crc_ok:
            all_crc_valid = False
        chunks.append({"type": cname, "offset": pos, "length": length, "crc_valid": crc_ok})

        if cname == "IDAT":
            has_idat = True
        elif cname in ("tEXt", "zTXt", "iTXt"):
            texts.append(_decode_text_chunk(cname, cdata, preview_limit=preview_limit, max_decompress=max_decompress))

        pos = cdata_end + 4
        if cname == "IEND":
            iend_found = True
            iend_valid = (length == 0) and crc_ok
            break

    ihdr_present = bool(chunks and chunks[0]["type"] == "IHDR" and chunks[0]["length"] == 13 and "error" not in chunks[0])
    ihdr_crc_valid = bool(ihdr_present and chunks[0]["crc_valid"])
    orig_dims = list(struct.unpack(">II", data[16:24])) if ihdr_present else None
    tail_bytes = (len(data) - pos) if iend_found else 0

    if not iend_found and parse_error is None:
        parse_error = "文件缺少 IEND 结束块（可能被截断）"

    return {
        "valid_signature": True,
        "error": parse_error,
        "orig_dimensions": orig_dims,
        "ihdr_present": ihdr_present,
        "ihdr_crc_valid": ihdr_crc_valid,
        "has_idat": has_idat,
        "iend_found": iend_found,
        "iend_valid": iend_valid,
        "all_chunk_crc_valid": all_crc_valid,
        "tail_bytes_after_iend": tail_bytes,
        "image_complete": ihdr_present and all_crc_valid and has_idat and iend_valid and parse_error is None,
        "chunks": chunks,
        "text_chunks": texts,
    }


def brute_ihdr_dimensions(
    data: bytes,
    max_dim: int = 4096,
    brute_both: bool = False,
) -> Optional[Tuple[int, int]]:
    """根据 IHDR 块的原始 CRC 反推真实 (width, height)。"""
    if len(data) < 33 or not data.startswith(PNG_SIG) or data[12:16] != b"IHDR":
        return None
    if struct.unpack(">I", data[8:12])[0] != 13:
        return None
    orig_w, orig_h = struct.unpack(">II", data[16:24])
    rest5 = data[24:29]
    target_crc = struct.unpack(">I", data[29:33])[0]

    for h in range(1, max_dim + 1):
        cand = b"IHDR" + struct.pack(">II", orig_w, h) + rest5
        if (zlib.crc32(cand) & 0xFFFFFFFF) == target_crc:
            return (orig_w, h)

    for w in range(1, max_dim + 1):
        cand = b"IHDR" + struct.pack(">II", w, orig_h) + rest5
        if (zlib.crc32(cand) & 0xFFFFFFFF) == target_crc:
            return (w, orig_h)

    if brute_both:
        cap = min(max_dim, 2500)
        for w in range(1, cap + 1):
            crc_w = zlib.crc32(b"IHDR" + struct.pack(">I", w))
            for h in range(1, cap + 1):
                if (zlib.crc32(struct.pack(">I", h) + rest5, crc_w) & 0xFFFFFFFF) == target_crc:
                    return (w, h)
    return None


def _check_pillow_readable(img_bytes: bytes) -> Tuple[Optional[bool], Optional[str]]:
    """可选使用 Pillow 实际解码验证图片像素数据是否可读（若未装 Pillow 返回 None）。"""
    try:
        from PIL import Image
    except ImportError:
        return None, "Pillow 未安装，无法验证像素解码可读性"
    try:
        with Image.open(io.BytesIO(img_bytes)) as im:
            im.load()
        return True, None
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def scan_lsb_planes(
    img_bytes: bytes,
    source_label: str,
    max_bits: int = 2,
    max_pixels: int = 65536,
    max_image_pixels: int = 40_000_000,
) -> Dict[str, Any]:
    """按行分批扫描 RGB 低位平面提取隐藏 ASCII/Flag（统一 str 类型，显式报告覆盖率与状态）。"""
    try:
        from PIL import Image
    except ImportError:
        return {
            "status": "dependency_missing",
            "source": source_label,
            "error": "Pillow 未安装（pip install Pillow 后可用）",
            "coverage": None,
            "findings": [],
        }

    try:
        with Image.open(io.BytesIO(img_bytes)) as raw_img:
            w, h = raw_img.size
            total_pixels = w * h
            if total_pixels > max_image_pixels:
                return {
                    "status": "error",
                    "source": source_label,
                    "error": f"图像总像素 {total_pixels} 超出安全预算上限 {max_image_pixels}",
                    "coverage": {"pixels_scanned": 0, "total_pixels": total_pixels, "complete": False},
                    "findings": [],
                }
            rgb_img = raw_img.convert("RGB")
            # 按行计算需要扫描的行数，绝不将整图一次性转成大列表
            rows_needed = min(h, max(1, (max_pixels + w - 1) // w)) if w > 0 else 0
            crop_box = (0, 0, w, rows_needed)
            sampled_pixels: List[Tuple[int, int, int]] = []
            # 每次按最多 64 行分批迭代
            for y0 in range(0, rows_needed, 64):
                y1 = min(rows_needed, y0 + 64)
                band = rgb_img.crop((0, y0, w, y1))
                pixel_iter = band.get_flattened_data() if hasattr(band, "get_flattened_data") else band.getdata()
                for px in pixel_iter:
                    sampled_pixels.append(px)
                    if len(sampled_pixels) >= max_pixels:
                        break
                if len(sampled_pixels) >= max_pixels:
                    break
    except Exception as exc:
        return {
            "status": "error",
            "source": source_label,
            "error": f"{type(exc).__name__}: {exc}",
            "coverage": None,
            "findings": [],
        }

    pixels_scanned = len(sampled_pixels)
    channels = ("R", "G", "B")
    findings: List[Dict[str, Any]] = []
    any_flag_hit = False

    for ch_idx, ch_name in enumerate(channels):
        for bit in range(max_bits):
            out_bytes = bytearray()
            acc = 0
            bit_cnt = 0
            for px in sampled_pixels:
                acc = (acc << 1) | ((px[ch_idx] >> bit) & 1)
                bit_cnt += 1
                if bit_cnt == 8:
                    out_bytes.append(acc)
                    acc = 0
                    bit_cnt = 0

            latin_text = out_bytes.decode("latin-1")
            # G01 修复：FLAG_RE 在 str 上匹配，m.group(0) 本身就是 str，严禁再次 .decode()
            flag_hits = [m.group(0) for m in FLAG_RE.finditer(latin_text)]
            ascii_runs = [m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[ -~]{6,}", bytes(out_bytes))]
            if flag_hits:
                any_flag_hit = True
            if flag_hits or ascii_runs:
                findings.append(
                    {
                        "plane": f"{ch_name}_bit{bit}",
                        "flag_hits_total": len(flag_hits),
                        "flag_hits": flag_hits[:10],
                        "sample_strings_total": len(ascii_runs),
                        "sample_strings": [s[:120] for s in ascii_runs[:5]],
                    }
                )

    return {
        "status": "hits_found" if (any_flag_hit or findings) else "no_hits",
        "source": source_label,
        "error": None,
        "coverage": {
            "pixels_scanned": pixels_scanned,
            "total_pixels": total_pixels,
            "channels": list(channels),
            "bits": list(range(max_bits)),
            "bit_order": "MSB-first",
            "complete": pixels_scanned >= total_pixels,
        },
        "findings": findings,
    }


def diagnose_png(
    path: Path,
    fix_out: Optional[Path] = None,
    dump_texts_dir: Optional[Path] = None,
    overwrite: bool = False,
    max_dim: int = 4096,
    brute_both: bool = False,
    scan_planes: bool = False,
    max_bits: int = 2,
    max_pixels: int = 65536,
) -> Dict[str, Any]:
    """执行 PNG 全套诊断、验证式宽高修复与安全位平面扫描（各步独立容错）。"""
    if not path.exists():
        raise ToolkitError(f"输入文件不存在: {path}", error_type="file_not_found", exit_code=EXIT_USAGE_ERROR)
    if path.is_dir():
        raise ToolkitError(f"输入路径是目录而非文件: {path}", error_type="usage_error", exit_code=EXIT_USAGE_ERROR)

    image_path = None
    if fix_out is not None:
        image_path = validate_output_path(fix_out, input_paths=[path], overwrite=overwrite)

    data = path.read_bytes()
    struct_info = parse_png_structure(data)
    orig_readable, orig_read_err = _check_pillow_readable(data) if struct_info.get("valid_signature") else (False, struct_info.get("error"))

    repaired_dims: Optional[Tuple[int, int]] = None
    repaired_bytes: Optional[bytes] = None
    repaired_readable: Optional[bool] = None
    repaired_read_err: Optional[str] = None
    fixed_path_str: Optional[str] = None

    if struct_info.get("ihdr_present") and not struct_info.get("ihdr_crc_valid"):
        repaired_dims = brute_ihdr_dimensions(data, max_dim=max_dim, brute_both=brute_both)
        if repaired_dims is not None:
            patched = bytearray(data)
            patched[16:24] = struct.pack(">II", repaired_dims[0], repaired_dims[1])
            repaired_bytes = bytes(patched)
            repaired_readable, repaired_read_err = _check_pillow_readable(repaired_bytes)

    # 先核对所有目标，再写入首个文件。允许覆盖旧文件不代表两个输出可以共用路径。
    pending_texts: List[Tuple[Path, str, Dict[str, Any]]] = []
    image_targets = [fix_out] if fix_out is not None else []
    cleaned_texts: List[Dict[str, Any]] = []
    for idx, t in enumerate(struct_info.get("text_chunks", [])):
        full_txt = t.pop("_full_text", None)
        if dump_texts_dir is not None and full_txt is not None:
            safe_key = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(t.get("key") or "text"))[:40]
            out_txt = dump_texts_dir / f"{idx:02d}_{t['chunk']}_{safe_key}.txt"
            text_path = validate_output_path(
                out_txt, input_paths=[path], other_output_paths=image_targets, overwrite=overwrite,
            )
            if image_path is not None and (image_path in text_path.parents or text_path in image_path.parents):
                raise ToolkitError("图片和文本的输出路径不能互为父目录", "path_conflict", EXIT_PATH_CONFLICT)
            if dump_texts_dir.exists() and not dump_texts_dir.is_dir():
                raise ToolkitError("文本导出目标不是目录", "path_conflict", EXIT_PATH_CONFLICT)
            pending_texts.append((out_txt, full_txt, t))
        cleaned_texts.append(t)

    if fix_out is not None and repaired_bytes is not None:
        atomic_write_bytes(fix_out, repaired_bytes, input_paths=[path], overwrite=overwrite)
        fixed_path_str = str(fix_out)

    dumped_text_files: List[str] = []
    for out_txt, full_txt, entry in pending_texts:
        atomic_write_text(out_txt, full_txt, input_paths=[path], other_output_paths=image_targets, overwrite=overwrite)
        entry["dumped_path"] = str(out_txt)
        dumped_text_files.append(str(out_txt))

    # G02 修复：优先扫描已修复后的内存/副本数据，且扫描错误独立记录不吞基础报告
    bitplane_report: Optional[Dict[str, Any]] = None
    if scan_planes:
        if repaired_bytes is not None:
            src_label = f"repaired:{fixed_path_str}" if fixed_path_str else "repaired:in_memory"
            bitplane_report = scan_lsb_planes(repaired_bytes, src_label, max_bits=max_bits, max_pixels=max_pixels)
        else:
            bitplane_report = scan_lsb_planes(data, f"original:{path}", max_bits=max_bits, max_pixels=max_pixels)

    return {
        "ok": True,
        "file": str(path),
        "size": len(data),
        "valid_signature": struct_info["valid_signature"],
        "structure_error": struct_info.get("error"),
        "orig_dimensions": struct_info.get("orig_dimensions"),
        "ihdr_present": struct_info.get("ihdr_present", False),
        "ihdr_crc_valid": struct_info.get("ihdr_crc_valid", False),
        "has_idat": struct_info.get("has_idat", False),
        "iend_found": struct_info.get("iend_found", False),
        "iend_valid": struct_info.get("iend_valid", False),
        "all_chunk_crc_valid": struct_info.get("all_chunk_crc_valid", False),
        "image_complete": struct_info.get("image_complete", False),
        "orig_image_readable": orig_readable,
        "orig_image_read_error": orig_read_err,
        "repaired_dimensions": list(repaired_dims) if repaired_dims else None,
        "repaired_image_readable": repaired_readable,
        "repaired_image_read_error": repaired_read_err,
        "fixed_output": fixed_path_str,
        "tail_bytes_after_iend": struct_info.get("tail_bytes_after_iend", 0),
        "chunk_count": len(struct_info.get("chunks", [])),
        "chunks": struct_info.get("chunks", []),
        "text_chunks": cleaned_texts,
        "dumped_text_files": dumped_text_files,
        "bitplane_scan": bitplane_report,
    }


def main() -> int:
    parser = ToolkitParser(description="CTF PNG 诊断、文本块解析、IHDR CRC 宽高修复与预算内位平面扫描器")
    parser.add_argument("file", type=Path, help="目标 PNG 文件路径（只读）")
    parser.add_argument("--fix-out", type=Path, default=None, help="IHDR CRC 爆破命中后输出修复 PNG 的新路径")
    parser.add_argument("--dump-texts-dir", type=Path, default=None, help="将全部完整 tEXt/zTXt/iTXt 文本导出到指定目录")
    parser.add_argument("--overwrite", action="store_true", help="允许覆盖已存在的非输入输出文件")
    parser.add_argument("--max-dim", type=int, default=4096, help="宽高爆破上限（默认 4096）")
    parser.add_argument("--brute-both", action="store_true", help="宽高同时被修改时开启二维爆破（上限 2500）")
    parser.add_argument("--bitplanes", action="store_true", help="扫描 RGB 低位平面提取隐藏 ASCII/Flag（可选依赖 Pillow）")
    parser.add_argument("--max-bits", type=int, default=2, help="位平面扫描每个通道检查的低位数（默认 2，最大 8）")
    parser.add_argument("--max-pixels", type=int, default=65536, help="位平面扫描像素预算上限（默认 65536）")
    parser.add_argument("--debug", action="store_true", help="出错时输出堆栈信息")
    args = parser.parse_args()

    if args.max_dim <= 0 or not (1 <= args.max_bits <= 8) or args.max_pixels <= 0:
        return emit_error(ToolkitError("参数 --max-dim/--max-bits/--max-pixels 必须在合法正数范围内", "usage_error", EXIT_USAGE_ERROR), debug=args.debug)

    try:
        rep = diagnose_png(
            args.file,
            fix_out=args.fix_out,
            dump_texts_dir=args.dump_texts_dir,
            overwrite=args.overwrite,
            max_dim=args.max_dim,
            brute_both=args.brute_both,
            scan_planes=args.bitplanes,
            max_bits=args.max_bits,
            max_pixels=args.max_pixels,
        )
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return EXIT_OK
    except ToolkitError as exc:
        return emit_error(exc, debug=args.debug)


if __name__ == "__main__":
    raise SystemExit(main())
