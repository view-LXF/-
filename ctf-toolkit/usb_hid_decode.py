#!/usr/bin/env python3
"""CTF USB HID 键盘/鼠标流量还原工具（v5.0）：
- F01: --csv-out 接入路径冲突检查与原子写入，保护输入原件；
- B04: 严格校验行格式与报告字节宽度，明确区分原始行、空行、有效帧与跳过帧（附行号与原因），绝不把短帧或列名混入有效帧。
"""
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

TOOLKIT_DIR = Path(__file__).resolve().parent
if str(TOOLKIT_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLKIT_DIR))

from _common import (  # noqa: E402
    EXIT_OK,
    EXIT_USAGE_ERROR,
    ToolkitError,
    ToolkitParser,
    atomic_write_text,
    emit_error,
    validate_output_path,
)

HID_KEYS: Dict[int, Tuple[str, str]] = {
    0x04: ("a", "A"), 0x05: ("b", "B"), 0x06: ("c", "C"), 0x07: ("d", "D"),
    0x08: ("e", "E"), 0x09: ("f", "F"), 0x0A: ("g", "G"), 0x0B: ("h", "H"),
    0x0C: ("i", "I"), 0x0D: ("j", "J"), 0x0E: ("k", "K"), 0x0F: ("l", "L"),
    0x10: ("m", "M"), 0x11: ("n", "N"), 0x12: ("o", "O"), 0x13: ("p", "P"),
    0x14: ("q", "Q"), 0x15: ("r", "R"), 0x16: ("s", "S"), 0x17: ("t", "T"),
    0x18: ("u", "U"), 0x19: ("v", "V"), 0x1A: ("w", "W"), 0x1B: ("x", "X"),
    0x1C: ("y", "Y"), 0x1D: ("z", "Z"),
    0x1E: ("1", "!"), 0x1F: ("2", "@"), 0x20: ("3", "#"), 0x21: ("4", "$"),
    0x22: ("5", "%"), 0x23: ("6", "^"), 0x24: ("7", "&"), 0x25: ("8", "*"),
    0x26: ("9", "("), 0x27: ("0", ")"),
    0x28: ("\n", "\n"),
    0x2B: ("\t", "\t"),
    0x2C: (" ", " "),
    0x2D: ("-", "_"), 0x2E: ("=", "+"), 0x2F: ("[", "{"), 0x30: ("]", "}"),
    0x31: ("\\", "|"), 0x32: ("#", "~"), 0x33: (";", ":"), 0x34: ("'", '"'),
    0x35: ("`", "~"), 0x36: (",", "<"), 0x37: (".", ">"), 0x38: ("/", "?"),
    0x54: ("/", "/"), 0x55: ("*", "*"), 0x56: ("-", "-"), 0x57: ("+", "+"),
    0x58: ("\n", "\n"),
    0x59: ("1", "1"), 0x5A: ("2", "2"), 0x5B: ("3", "3"), 0x5C: ("4", "4"),
    0x5D: ("5", "5"), 0x5E: ("6", "6"), 0x5F: ("7", "7"), 0x60: ("8", "8"),
    0x61: ("9", "9"), 0x62: ("0", "0"), 0x63: (".", "."),
}

# 严格接受纯十六进制（允许冒号或空格分隔字节，拒绝任意英文列名混入）
HEX_LINE_RE = re.compile(r"^[0-9a-fA-F]{2}(?:[:\s]?[0-9a-fA-F]{2})*$")


def parse_hid_lines(
    raw_text: str,
    mode: str,
    column: Optional[int] = None,
    has_report_id: bool = False,
) -> Dict[str, Any]:
    """严格逐行解析 HID 十六进制报告，返回有效帧与完整跳过原因统计。"""
    expected_len = (9 if has_report_id else 8) if mode == "keyboard" else (5 if has_report_id else 4)
    raw_lines = raw_text.splitlines()
    valid_frames: List[Tuple[int, bytes]] = []
    empty_lines = 0
    skipped: List[Dict[str, Any]] = []
    skip_reasons: Dict[str, int] = {}

    def _skip(line_no: int, reason: str, sample: str) -> None:
        skip_reasons[reason] = skip_reasons.get(reason, 0) + 1
        if len(skipped) < 30:
            skipped.append({"line": line_no, "reason": reason, "sample": sample[:80]})

    for line_no, line in enumerate(raw_lines, 1):
        s = line.strip()
        if not s:
            empty_lines += 1
            continue

        field = s
        if column is not None:
            parts = re.split(r"[\t,]+", s)
            if column >= len(parts):
                _skip(line_no, "missing_column", s)
                continue
            field = parts[column].strip()

        if not HEX_LINE_RE.fullmatch(field):
            _skip(line_no, "invalid_hex_or_header", field)
            continue

        clean_hex = re.sub(r"[:\s]", "", field)
        raw_bytes = bytes.fromhex(clean_hex)
        if len(raw_bytes) != expected_len:
            _skip(line_no, f"unexpected_width_{len(raw_bytes)}B_expected_{expected_len}B", field)
            continue

        payload = raw_bytes[1:] if has_report_id else raw_bytes
        valid_frames.append((line_no, payload))

    return {
        "raw_lines": len(raw_lines),
        "empty_lines": empty_lines,
        "expected_frame_bytes": expected_len,
        "valid_frames_count": len(valid_frames),
        "skipped_frames_count": sum(skip_reasons.values()),
        "skip_reason_counts": skip_reasons,
        "skipped_samples": skipped,
        "frames": valid_frames,
    }


def decode_keyboard_text(
    raw_text: str,
    dedupe_hold: bool = True,
    column: Optional[int] = None,
    has_report_id: bool = False,
) -> Dict[str, Any]:
    """严格解析并还原 USB HID 键盘输入序列。"""
    parsed = parse_hid_lines(raw_text, mode="keyboard", column=column, has_report_id=has_report_id)
    caps_lock = False
    prev_state = set()
    raw_stream: List[str] = []
    edited_buf: List[str] = []

    for _, report in parsed["frames"]:
        modifier = report[0]
        shift = bool(modifier & 0x22)
        cur_keys = [k for k in report[2:8] if k != 0]
        cur_state = {(shift, k) for k in cur_keys}
        new_keys = [k for k in cur_keys if (not dedupe_hold) or ((shift, k) not in prev_state)]
        prev_state = cur_state

        for code in new_keys:
            if code == 0x39:
                caps_lock = not caps_lock
                raw_stream.append("<CAPSLOCK>")
                continue
            if code == 0x2A:
                raw_stream.append("<BS>")
                if edited_buf:
                    edited_buf.pop()
                continue
            if code in HID_KEYS:
                normal, shifted = HID_KEYS[code]
                is_letter = 0x04 <= code <= 0x1D
                use_shift = (shift ^ caps_lock) if is_letter else shift
                ch = shifted if use_shift else normal
                raw_stream.append(ch)
                edited_buf.append(ch)
            else:
                raw_stream.append(f"<0x{code:02x}>")

    return {
        "ok": True,
        "mode": "keyboard",
        "raw_lines": parsed["raw_lines"],
        "empty_lines": parsed["empty_lines"],
        "expected_frame_bytes": parsed["expected_frame_bytes"],
        "valid_frames": parsed["valid_frames_count"],
        "skipped_frames": parsed["skipped_frames_count"],
        "skip_reason_counts": parsed["skip_reason_counts"],
        "skipped_samples": parsed["skipped_samples"],
        "raw_keystrokes": "".join(raw_stream),
        "final_text": "".join(edited_buf),
    }


def decode_mouse_text(
    raw_text: str,
    csv_out: Optional[Path] = None,
    input_path: Optional[Path] = None,
    overwrite: bool = False,
    column: Optional[int] = None,
    has_report_id: bool = False,
) -> Dict[str, Any]:
    """严格解析 4 字节 USB HID 鼠标相对位移并可选安全原子导出轨迹 CSV。"""
    if csv_out is not None:
        validate_output_path(csv_out, input_paths=[input_path] if input_path else [], overwrite=overwrite)

    parsed = parse_hid_lines(raw_text, mode="mouse", column=column, has_report_id=has_report_id)
    x, y = 0, 0
    points: List[Tuple[int, int, int]] = []
    for _, pkt in parsed["frames"]:
        btn = pkt[0]
        dx = pkt[1] - 256 if pkt[1] >= 128 else pkt[1]
        dy = pkt[2] - 256 if pkt[2] >= 128 else pkt[2]
        x += dx
        y += dy
        points.append((x, y, btn))

    if csv_out is not None:
        csv_content = "\n".join(["x,y,button"] + [f"{px},{py},{b}" for px, py, b in points]) + "\n"
        atomic_write_text(csv_out, csv_content, input_paths=[input_path] if input_path else [], overwrite=overwrite)

    return {
        "ok": True,
        "mode": "mouse",
        "raw_lines": parsed["raw_lines"],
        "empty_lines": parsed["empty_lines"],
        "expected_frame_bytes": parsed["expected_frame_bytes"],
        "valid_frames": parsed["valid_frames_count"],
        "skipped_frames": parsed["skipped_frames_count"],
        "skip_reason_counts": parsed["skip_reason_counts"],
        "skipped_samples": parsed["skipped_samples"],
        "total_points": len(points),
        "pressed_points": sum(1 for _, _, b in points if b != 0),
        "bounds": {
            "min_x": min((p[0] for p in points), default=0),
            "max_x": max((p[0] for p in points), default=0),
            "min_y": min((p[1] for p in points), default=0),
            "max_y": max((p[1] for p in points), default=0),
        },
        "csv_output": str(csv_out) if csv_out else None,
    }


def main() -> int:
    parser = ToolkitParser(description="CTF USB HID 键盘/鼠标流量还原工具（严格帧宽校验 + 安全导出）")
    parser.add_argument("input", type=Path, help="由 tshark 导出的十六进制 HID 数据文本文件")
    parser.add_argument("--mode", choices=["keyboard", "mouse"], default="keyboard", help="解析模式（默认 keyboard）")
    parser.add_argument("--column", type=int, default=None, help="当输入为多列制表符/逗号表格时显式指定 0 起始的数据列索引")
    parser.add_argument("--report-id", action="store_true", help="显式声明每帧前含 1 字节 Report ID（键盘 9B / 鼠标 5B）")
    parser.add_argument("--no-dedupe", action="store_true", help="关闭连续同键去重（适用于已过滤全零释放帧的数据）")
    parser.add_argument("--csv-out", type=Path, default=None, help="mouse 模式下导出轨迹坐标 CSV 新路径")
    parser.add_argument("--overwrite", action="store_true", help="允许覆盖已存在的非输入输出文件")
    parser.add_argument("--debug", action="store_true", help="出错时输出堆栈信息")
    args = parser.parse_args()

    if args.csv_out is not None and args.mode != "mouse":
        parser.error("--csv-out 仅支持 --mode mouse")
    if not args.input.exists():
        return emit_error(ToolkitError(f"输入文件不存在: {args.input}", "file_not_found", EXIT_USAGE_ERROR), debug=args.debug)
    if args.input.is_dir():
        return emit_error(ToolkitError(f"输入路径是目录而非文件: {args.input}", "usage_error", EXIT_USAGE_ERROR), debug=args.debug)
    if args.column is not None and args.column < 0:
        return emit_error(ToolkitError("--column 必须 >= 0", "usage_error", EXIT_USAGE_ERROR), debug=args.debug)

    try:
        raw_text = args.input.read_text(encoding="utf-8", errors="replace")
        if args.mode == "keyboard":
            result = decode_keyboard_text(raw_text, dedupe_hold=not args.no_dedupe, column=args.column, has_report_id=args.report_id)
        else:
            result = decode_mouse_text(raw_text, csv_out=args.csv_out, input_path=args.input, overwrite=args.overwrite, column=args.column, has_report_id=args.report_id)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return EXIT_OK
    except ToolkitError as exc:
        return emit_error(exc, debug=args.debug)


if __name__ == "__main__":
    raise SystemExit(main())
