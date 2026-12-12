#!/usr/bin/env python3
"""CTF 工具箱统一调度入口（ctf_cli.py）：无视当前工作目录（CWD），统一调度全部 7 个零依赖本地工具。

用法示例：
  python ctf_cli.py search "原型链污染" --skill ctf-web
  python ctf_cli.py file ./mystery.png --extract-tail ./work/tail.zip
  python ctf_cli.py png ./broken.png --fix-out ./work/fixed.png --bitplanes
  python ctf_cli.py codec ./cipher.txt --prefix flag
  python ctf_cli.py rsa --n <N> --e <E> --c <C>
  python ctf_cli.py elf ./chall
  python ctf_cli.py hid ./usb_hex.txt --mode keyboard
"""
import importlib
import sys
from pathlib import Path

TOOLKIT_DIR = Path(__file__).resolve().parent
if str(TOOLKIT_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLKIT_DIR))

SUBCOMMANDS = {
    "search": ("kb_search", "精准检索弹药库章节与行号（支持中英双语自动扩展）"),
    "file": ("file_triage", "文件魔数/熵/内嵌签名/PNG尾部切分/ZIP伪加密诊断修复"),
    "png": ("png_doctor", "PNG 全 Chunk/文本块/IHDR宽高CRC自动修复/RGB位平面扫描"),
    "codec": ("codec_hunter", "多层编码/仿射模逆/凯撒/单字节XOR/Unicode隐写解析"),
    "rsa": ("rsa_triage", "RSA 常规一键体检（低指数/Wiener/Fermat/Pollard/共模/p^2+q^2）"),
    "elf": ("binary_triage", "ELF32/64 零依赖离线静态体检（架构/保护/高危符号/全量线索串）"),
    "hid": ("usb_hid_decode", "USB HID 键盘击键与鼠标轨迹一键还原"),
}


def print_help() -> None:
    print("CTF Toolkit 统一命令行入口（零外部依赖，可在任意工作目录调用）\n")
    print("可用子命令：")
    for name, (_, desc) in SUBCOMMANDS.items():
        print(f"  {name:8s}  {desc}")
    print("\n查看某子命令参数：python ctf_cli.py <subcommand> --help")


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help", "help"):
        print_help()
        return 0
    cmd = sys.argv[1].lower()
    if cmd not in SUBCOMMANDS:
        print(f"未知子命令: {cmd}\n", file=sys.stderr)
        print_help()
        return 2
    mod_name = SUBCOMMANDS[cmd][0]
    module = importlib.import_module(mod_name)
    # 将剩余参数原样透传给对应子模块
    sys.argv = [f"ctf_cli.py {cmd}"] + sys.argv[2:]
    module.main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
