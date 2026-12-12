#!/usr/bin/env python3
"""CTF USB HID 键鼠流量还原工具（纯标准库）：支持标准 8 字节键盘报告（含 Shift/CapsLock/退格）与鼠标位移轨迹导出。"""
import argparse
import json
import re
from pathlib import Path
from typing import Dict, List, Tuple

# USB HID Keyboard Usage Table (Page 0x07): code -> (normal, shifted)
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
    # 小键盘数字与运算符
    0x54: ("/", "/"), 0x55: ("*", "*"), 0x56: ("-", "-"), 0x57: ("+", "+"),
    0x58: ("\n", "\n"),
    0x59: ("1", "1"), 0x5A: ("2", "2"), 0x5B: ("3", "3"), 0x5C: ("4", "4"),
    0x5D: ("5", "5"), 0x5E: ("6", "6"), 0x5F: ("7", "7"), 0x60: ("8", "8"),
    0x61: ("9", "9"), 0x62: ("0", "0"), 0x63: (".", "."),
}


def parse_hex_lines(raw_text: str) -> List[bytes]:
    """清洗 tshark 导出的 usb.capdata / usbhid.data（兼容冒号分隔或连续十六进制）。"""
    packets: List[bytes] = []
    for line in raw_text.splitlines():
        clean = re.sub(r"[^0-9a-fA-F]", "", line)
        if len(clean) >= 8 and len(clean) % 2 == 0:
            packets.append(bytes.fromhex(clean))
    return packets


def decode_keyboard(packets: List[bytes], dedupe_hold: bool = True) -> Dict[str, object]:
    """还原 USB HID 键盘输入序列（同时输出原始键序与处理退格后的最终文本）。"""
    caps_lock = False
    prev_state = set()
    raw_stream: List[str] = []
    edited_buf: List[str] = []

    for pkt in packets:
        if len(pkt) < 8:
            continue
        # 某些抓包在 8 字节前带 1 字节 Report ID，按最后 8 字节或前 8 字节处理
        report = pkt[-8:] if len(pkt) == 9 else pkt[:8]
        modifier = report[0]
        shift = bool(modifier & 0x22)  # Left Shift (0x02) or Right Shift (0x20)
        cur_keys = [k for k in report[2:8] if k != 0]
        cur_state = {(shift, k) for k in cur_keys}

        # 默认仅跳过“同一 Shift 状态 + 同一键码”的连续按住重复帧；若数据已过滤零帧可用 --no-dedupe
        new_keys = [k for k in cur_keys if (not dedupe_hold) or ((shift, k) not in prev_state)]
        prev_state = cur_state

        for code in new_keys:
            if code == 0x39:  # Caps Lock
                caps_lock = not caps_lock
                raw_stream.append("<CAPSLOCK>")
                continue
            if code == 0x2A:  # Backspace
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
        "mode": "keyboard",
        "packets_parsed": len(packets),
        "raw_keystrokes": "".join(raw_stream),
        "final_text": "".join(edited_buf),
    }


def decode_mouse(packets: List[bytes], csv_out: Path = None) -> Dict[str, object]:
    """还原 4 字节 USB HID 鼠标相对位移，累加为 (x, y, button) 轨迹坐标。"""
    x, y = 0, 0
    points: List[Tuple[int, int, int]] = []
    for pkt in packets:
        if len(pkt) < 4:
            continue
        btn = pkt[0]
        dx = pkt[1] - 256 if pkt[1] >= 128 else pkt[1]
        dy = pkt[2] - 256 if pkt[2] >= 128 else pkt[2]
        x += dx
        y += dy
        points.append((x, y, btn))

    if csv_out is not None:
        csv_out.parent.mkdir(parents=True, exist_ok=True)
        lines = ["x,y,button"] + [f"{px},{py},{b}" for px, py, b in points]
        csv_out.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return {
        "mode": "mouse",
        "packets_parsed": len(packets),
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


def main() -> None:
    parser = argparse.ArgumentParser(description="CTF USB HID 键盘/鼠标流量还原工具")
    parser.add_argument("input", type=Path, help="由 tshark 导出的十六进制 HID 数据文本文件")
    parser.add_argument("--mode", choices=["keyboard", "mouse"], default="keyboard", help="解析模式（默认 keyboard）")
    parser.add_argument("--no-dedupe", action="store_true", help="关闭连续同键去重（适用于已过滤全零释放帧的数据）")
    parser.add_argument("--csv-out", type=Path, default=None, help="mouse 模式下导出轨迹坐标 CSV 路径")
    args = parser.parse_args()

    packets = parse_hex_lines(args.input.read_text(encoding="utf-8", errors="ignore"))
    result = decode_keyboard(packets, dedupe_hold=not args.no_dedupe) if args.mode == "keyboard" else decode_mouse(packets, csv_out=args.csv_out)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
