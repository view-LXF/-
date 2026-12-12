#!/usr/bin/env python3
"""CTF 工具箱统一调度入口（ctf_cli.py）：无视当前工作目录（CWD），透传真实退出码与机器可读错误。"""
import importlib
import sys
from pathlib import Path

TOOLKIT_DIR = Path(__file__).resolve().parent
if str(TOOLKIT_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLKIT_DIR))

from _common import EXIT_RUNTIME_ERROR, EXIT_USAGE_ERROR, ToolkitError, emit_error  # noqa: E402

SUBCOMMANDS = {
    "search": ("kb_search", "精准检索弹药库章节与行号（CommonMark 围栏感知 + 中英双语扩展）"),
    "file": ("file_triage", "文件魔数/熵/内嵌签名/PNG严格尾部切分/ZIP真实目录伪加密诊断修复"),
    "png": ("png_doctor", "PNG 结构体检/全文本块(含压缩iTXt)/IHDR宽高CRC修复/预算内位平面扫描"),
    "codec": ("codec_hunter", "原文优先+多层编码+仿射模逆+单字节XOR+Unicode隐写全量提取"),
    "rsa": ("rsa_triage", "RSA 常规一键体检（独立代回原约束验算，拒绝假阳性）"),
    "elf": ("binary_triage", "ELF32/64 离线静态体检（证据分层、分页线索串、流式扫描）"),
    "hid": ("usb_hid_decode", "USB HID 键盘击键与鼠标轨迹还原（严格帧宽校验与行级统计）"),
}


def print_help() -> None:
    print("CTF Toolkit 统一命令行入口（跨平台，无视当前工作目录 CWD）\n")
    print("可用子命令：")
    for name, (_, desc) in SUBCOMMANDS.items():
        print(f"  {name:8s}  {desc}")
    print("\n查看子命令参数与可选依赖：python ctf_cli.py <subcommand> --help")


def main() -> int:
    debug = "--debug" in sys.argv
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help", "help"):
        print_help()
        return 0
    cmd = sys.argv[1].lower()
    if cmd not in SUBCOMMANDS:
        return emit_error(
            ToolkitError(
                f"未知子命令: {cmd}（可选: {', '.join(SUBCOMMANDS.keys())}）",
                error_type="usage_error",
                exit_code=EXIT_USAGE_ERROR,
            ),
            debug=debug,
        )
    mod_name = SUBCOMMANDS[cmd][0]
    module = importlib.import_module(mod_name)
    sys.argv = [f"ctf_cli.py {cmd}"] + sys.argv[2:]
    try:
        rc = module.main()
        return int(rc) if isinstance(rc, int) else 0
    except ToolkitError as exc:
        return emit_error(exc, debug=debug)
    except SystemExit as exc:
        if exc.code is None:
            return 0
        return exc.code if isinstance(exc.code, int) else 1
    except Exception as exc:
        return emit_error(
            ToolkitError(f"执行子命令 {cmd} 时发生未预期异常: {exc}", error_type="runtime_error", exit_code=EXIT_RUNTIME_ERROR),
            debug=debug,
        )


if __name__ == "__main__":
    raise SystemExit(main())
