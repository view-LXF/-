#!/usr/bin/env python3
"""CTF-Agent-skills 离线回归验收基准（v5.0，落实 Q01 / Q02 / Q03 / Q04）：
- Q01: 生成带真实可解码 RGB 像素 IDAT 块与文本块的完整 PNG 样本，串联实际中间产物；
- Q02: 检索用例严格核对章节标题、代码块围栏完整性（0 异常起点）、真实行号与负例；
- Q03: 跨无关工作目录覆盖全部 7 个子命令，单用例独立超时与异常隔离（一处失败不中断后续），输出结构化 JSON 报告；
- Q04: 明确仅度量离线工具与检索回归质量，不推算真实比赛解题率（模型对比见 agent_eval_protocol.md）。
"""
import argparse
import base64
import importlib.util
import io
import json
import os
import platform
import re
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
import zlib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLKIT_DIR = REPO_ROOT / "ctf-toolkit"
CLI_PATH = TOOLKIT_DIR / "ctf_cli.py"
sys.path.insert(0, str(TOOLKIT_DIR))

import binary_triage  # noqa: E402
import codec_hunter  # noqa: E402
import file_triage  # noqa: E402
import kb_search  # noqa: E402
import png_doctor  # noqa: E402
import rsa_triage  # noqa: E402
import usb_hid_decode  # noqa: E402


@dataclass
class CaseResult:
    detail: str
    optional_checks: Dict[str, str] = field(default_factory=dict)


def check(condition: bool, message: str) -> None:
    """Keep acceptance checks active under python -O and PYTHONOPTIMIZE."""
    if not condition:
        raise AssertionError(message)


def _make_chunk(ctype: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


def _build_real_png(width: int, height: int, r_payload: bytes, fake_h: int, extra: bytes) -> bytes:
    real_ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    real_crc = zlib.crc32(b"IHDR" + real_ihdr) & 0xFFFFFFFF
    stored_ihdr = struct.pack(">IIBBBBB", width, fake_h, 8, 2, 0, 0, 0)
    ihdr = struct.pack(">I", 13) + b"IHDR" + stored_ihdr + struct.pack(">I", real_crc)

    bits = [(b >> s) & 1 for b in r_payload for s in range(7, -1, -1)]
    scan = bytearray()
    bi = 0
    for _ in range(height):
        scan.append(0)
        for _ in range(width):
            rv = 0x80 | (bits[bi] if bi < len(bits) else 0)
            bi += 1
            scan.extend((rv, 0x30, 0x10))
    idat = _make_chunk(b"IDAT", zlib.compress(bytes(scan)))
    return b"\x89PNG\r\n\x1a\n" + ihdr + extra + idat + _make_chunk(b"IEND", b"")


def case_1_real_png_chain_and_pseudo_zip(work: Path) -> CaseResult:
    """C1（Q01）：带真实 RGB 像素 IDAT + 含 IEND 文本注释 + 高度破坏 + 尾部伪加密 ZIP，全链路读取上一步实际产物。"""
    expected_zip_flag = "flag{bench_real_png_chain}"
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("flag.txt", expected_zip_flag.encode())
    zraw = bytearray(zbuf.getvalue())
    cd_idx = zraw.find(b"PK\x01\x02")
    flag_bits = struct.unpack("<H", zraw[cd_idx + 8 : cd_idx + 10])[0]
    zraw[cd_idx + 8 : cd_idx + 10] = struct.pack("<H", flag_bits | 1)

    comment = _make_chunk(b"tEXt", b"Comment\x00decoy IEND inside comment")
    png_bytes = _build_real_png(64, 2, b"flag{lsb_ok}", fake_h=1, extra=comment) + bytes(zraw)
    chall = work / "c1_real.png"
    chall.write_bytes(png_bytes)

    # 步骤 1：png_doctor 修复高度并同时扫描修复副本的位平面
    repaired = work / "c1_repaired.png"
    d_rep = png_doctor.diagnose_png(chall, fix_out=repaired, max_dim=256, scan_planes=True)
    check(d_rep["repaired_dimensions"] == [64, 2], "incorrect repaired dimensions")
    check(repaired.exists(), "repaired PNG not written")
    bp = d_rep["bitplane_scan"]
    if bp["status"] == "dependency_missing":
        check(importlib.util.find_spec("PIL") is None, "Pillow present but unavailable")
    else:
        check(bp["status"] == "hits_found", "bitplane scan failed")
        check(any("flag{lsb_ok}" in f["flag_hits"] for f in bp["findings"]), "missing expected bitplane marker")

    # 步骤 2：在修复后的真实中间产物上（而非原损坏图）切出尾部伪加密 ZIP 并修复、独立校验解压
    tail_zip = work / "c1_tail.zip"
    fixed_zip = work / "c1_fixed.zip"
    f_rep = file_triage.triage_file(repaired, extract_tail_to=tail_zip)
    check(f_rep["png_info"]["iend_trusted"] and tail_zip.exists(), "PNG tail export failed")
    z_rep = file_triage.triage_file(tail_zip, fix_zip_to=fixed_zip)
    check(z_rep["zip_info"]["crc_verified"], "ZIP CRC not verified")
    with zipfile.ZipFile(fixed_zip, "r") as zf:
        check(zf.testzip() is None, "repaired ZIP failed independent CRC check")
        got = zf.read("flag.txt").decode()
    check(got == expected_zip_flag, "ZIP contents differ")
    return CaseResult(f"dims=[64,2], zip={got}", {"png_bitplanes": bp["status"]})


def case_2_crypto_rsa_verified_and_rejected(work: Path) -> CaseResult:
    """C2：验证 Wiener 独立验算成功 + 不同明文共模反例必须被拒绝。"""
    p, q = 18446744073709551557, 18446744073709551533
    n, phi, d = p * q, (p - 1) * (q - 1), 29
    e = pow(d, -1, phi)
    expected = "flag{bench_rsa}"
    c = pow(int.from_bytes(expected.encode(), "big"), e, n)
    res = rsa_triage.triage_rsa(n, e, c)
    check(res["solved"] and res["plaintext_text"] == expected, "numeric result did not match")
    bad = rsa_triage.triage_rsa(3233, 7, 240, e2=17, c2=706)
    check(not bad["solved"], "inconsistent inputs accepted")
    return CaseResult(f"wiener={res['plaintext_text']}, false_common_mod_rejected={not bad['solved']}")


def case_3_codec_full_match_and_original_priority(work: Path) -> CaseResult:
    """C3：跨 500 字符边界解码 + 原文优先 + 单行多标记 + 中文 UTF-8。"""
    text = ("x" * 510) + "中文说明 flag{m1} and flag{m2}"
    b64 = base64.b64encode(text.encode("utf-8")).decode()
    r = codec_hunter.analyze_text(b64)
    vals = {h["value"] for h in r["flag_hits"]}
    check({"flag{m1}", "flag{m2}"}.issubset(vals), "missing boundary matches")
    r_orig = codec_hunter.analyze_text("flag{alpha}")
    check(r_orig["flag_hits"][0]["value"] == "flag{alpha}" and r_orig["flag_hits"][0]["in_original"], "original match lost priority")
    return CaseResult("boundary_510=OK, multi_hit=OK, orig_priority=OK")


def case_4_usb_hid_strict_width(work: Path) -> CaseResult:
    """C4：USB HID 严格帧宽校验（忽略列头与 4B 短帧）+ Shift/退格还原。"""
    lines = [
        "usb.capdata",
        "00000400",
        "02:00:06:00:00:00:00:00",  # C
        "02:00:17:00:00:00:00:00",  # T
        "02:00:09:00:00:00:00:00",  # F
        "02:00:2f:00:00:00:00:00",  # {
        "00:00:1e:00:00:00:00:00",  # 1
        "02:00:1e:00:00:00:00:00",  # !
        "02:00:30:00:00:00:00:00",  # }
        "00:00:00:00:00:00:00:00",
    ]
    res = usb_hid_decode.decode_keyboard_text("\n".join(lines))
    check(res["final_text"] == "CTF{1!}" and res["skipped_frames"] == 2 and res["valid_frames"] == 8, "unexpected decoded text or frame counts")
    return CaseResult(f"text={res['final_text']}, skipped={res['skipped_frames']}")


def case_5_elf_layered_evidence(work: Path) -> CaseResult:
    """C5：ELF32 52B 最小头 + 普通文本不误报符号。"""
    e32 = work / "c5_32.elf"
    e32.write_bytes(b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8 + struct.pack("<HHIIIIIHHHHHH", 2, 0x03, 1, 0x08048000, 0, 0, 0, 52, 32, 0, 40, 0, 0))
    r32 = binary_triage.triage_binary(e32)
    check(r32["is_elf"] and r32["elf"]["bits"] == 32, "ELF32 not recognized")
    txt = work / "plain.txt"
    txt.write_text("plain text printf gets", encoding="utf-8")
    rt = binary_triage.triage_binary(txt)
    check((not rt["is_elf"]) and rt["interesting_symbols"] == [], "plain text produced a false symbol")
    return CaseResult("elf32_52B=OK, plain_text_no_false_symbol=OK")


def case_6_kb_section_quality_and_zero_fence_bugs(work: Path) -> CaseResult:
    """C6：以各专项入口的本地链接为清单，核对专题、围栏与检索。"""
    skills = ["ctf-ai-osint", "ctf-crypto", "ctf-forensics", "ctf-misc", "ctf-pwn", "ctf-reverse", "ctf-web"]
    bad_starts = 0
    doc_cnt = 0
    for s in skills:
        folder = REPO_ROOT / s
        index = (folder / "SKILL.md").read_text(encoding="utf-8")
        # Only sibling topics belong to this skill. Cross-skill links are references.
        expected = set(re.findall(r"\]\((?:\./)?([^/()\s#]+\.md)(?:#[^)]*)?\)", index))
        actual = {p.name for p in folder.glob("*.md") if p.is_file() and p.name != "SKILL.md"}
        check(bool(expected), f"{s}: empty topic index")
        check(expected == actual, f"{s}: missing={sorted(expected - actual)}, unlisted={sorted(actual - expected)}")
        for name in sorted(actual):
            md = folder / name
            doc_cnt += 1
            with md.open(encoding="utf-8-sig") as stream:
                lines = [line.rstrip("\n") for line in stream]
            fence_lines = set()
            in_f, fc, fl = False, "", 0
            for ln_no, ln in enumerate(lines, 1):
                if in_f:
                    fence_lines.add(ln_no)
                    if re.match(rf"^ {{0,3}}{re.escape(fc)}{{{fl},}}[ \t]*$", ln):
                        in_f = False
                else:
                    m = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", ln)
                    if m and not (m.group(1)[0] == "`" and "`" in m.group(2)):
                        in_f, fc, fl = True, m.group(1)[0], len(m.group(1))
                        fence_lines.add(ln_no)
            secs, _ = kb_search.split_markdown_sections(md)
            for sec in secs:
                if sec["start_line"] in fence_lines:
                    bad_starts += 1
    check(bad_starts == 0, f"sections starting in fenced blocks: {bad_starts}")

    # 严格核对首条具体章节标题 + 行号 + 负例为空
    expectations = [
        ("键盘流量", "ctf-forensics", "ctf-forensics/peripheral-capture.md", "Keyboard"),
        ("鼠标流量", "ctf-forensics", "ctf-forensics/peripheral-capture.md", "Mouse"),
        ("摩尔斯电码", "ctf-misc", "ctf-misc/audio.md", "Morse"),
        ("原型链污染", "ctf-web", "ctf-web/node-and-prototype.md", "Prototype Pollution"),
        ("格密码", "ctf-crypto", "ctf-crypto/lattice-and-lwe.md", "Lattice"),
        ("最大余额法", "ctf-web", "ctf-web/business-logic-and-state.md", "Coupon Allocation"),
        ("结构体自然对齐", "ctf-pwn", "ctf-pwn/binary-layout-and-debug-diffing.md", "Struct Alignment"),
        ("函数指针表", "ctf-reverse", "ctf-reverse/large-native-binaries.md", "Indirect Dispatch"),
    ]
    matched = 0
    for q, sk, exp_file, exp_title_sub in expectations:
        hits = kb_search.search_kb(q, root=REPO_ROOT, skill=sk, top_k=3)
        combined = f"{hits[0]['title']} {hits[0].get('parent_title', '')}".lower() if hits else ""
        check(hits and hits[0]["file"] == exp_file and exp_title_sub.lower() in combined, f"failed on {q}: {hits[:1]}")
        matched += 1
    negative = kb_search.search_kb("nonexistent_alien_query_000", root=REPO_ROOT)
    check(not negative, "unexpected result for unknown query")
    return CaseResult(f"docs={doc_cnt}, fence_bad_starts={bad_starts}, precision_checks={matched}/{len(expectations)}, negative_hits={len(negative)}")


def case_7_all_7_cli_subcommands_unrelated_cwd(work: Path) -> CaseResult:
    """C7（Q03）：在完全无关工作目录用带超时的子进程实跑全部 7 个子命令及错误退出码契约。"""
    sample_png = work / "cli_sample.png"
    sample_png.write_bytes(_build_real_png(8, 2, b"", fake_h=2, extra=b""))
    sample_elf = work / "cli_sample.elf"
    sample_elf.write_bytes(b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8 + struct.pack("<HHIIIIIHHHHHH", 2, 0x03, 1, 0x08048000, 0, 0, 0, 52, 32, 0, 40, 0, 0))
    sample_hid = work / "cli_hid.txt"
    sample_hid.write_text("00:00:04:00:00:00:00:00\n00:00:00:00:00:00:00:00\n", encoding="utf-8")

    commands: List[Tuple[str, List[str], int]] = [
        ("search", ["search", "摩尔斯电码", "--skill", "ctf-misc", "--top", "1"], 0),
        ("file", ["file", str(sample_png)], 0),
        ("png", ["png", str(sample_png)], 0),
        ("codec", ["codec", "--text", "ZmxhZ3tjbGlfN30="], 0),
        ("rsa", ["rsa", "--n", "3233", "--e", "7", "--c", "240", "--e2", "17", "--c2", "2557"], 0),
        ("elf", ["elf", str(sample_elf)], 0),
        ("hid", ["hid", str(sample_hid), "--mode", "keyboard"], 0),
        ("bad_top", ["search", "test", "--top", "-1"], 2),
        ("bad_skill", ["search", "test", "--skill", "missing_dir"], 2),
    ]
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    for label, args, expect_rc in commands:
        p = subprocess.run(
            [sys.executable, str(CLI_PATH)] + args,
            cwd=str(work),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            env=env,
        )
        check(p.returncode == expect_rc, f"{label} expected rc={expect_rc}, got {p.returncode}: {p.stderr}")
        payload = json.loads(p.stderr if expect_rc else p.stdout)
        check(payload["ok"] is (expect_rc == 0), f"{label}: invalid success flag")
        if expect_rc:
            check(payload["error"]["exit_code"] == expect_rc, f"{label}: inconsistent error")
        elif label == "search":
            check(payload["results"][0]["file"] == "ctf-misc/audio.md", "missing audio.md search hit")
        elif label == "rsa":
            check(payload["solved"] and payload["plaintext_int"] == "42", "unexpected numeric result")
    return CaseResult(f"all {len(commands)} CLI subprocess checks OK")


REGISTRY: List[Tuple[str, Callable[[Path], CaseResult]]] = [
    ("C1 Real PNG Chain + Pseudo-ZIP", case_1_real_png_chain_and_pseudo_zip),
    ("C2 RSA Verified + Rejection", case_2_crypto_rsa_verified_and_rejected),
    ("C3 Codec Full-Match + Original", case_3_codec_full_match_and_original_priority),
    ("C4 USB HID Strict Width", case_4_usb_hid_strict_width),
    ("C5 ELF32 + Layered Evidence", case_5_elf_layered_evidence),
    ("C6 KB Fence Integrity + Ranking", case_6_kb_section_quality_and_zero_fence_bugs),
    ("C7 All 7 CLI Subcommands (CWD)", case_7_all_7_cli_subcommands_unrelated_cwd),
]


def run_case(index: int, work: Path, timeout: int) -> CaseResult:
    # Isolate each group so one stalled case cannot block the rest.
    result = subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), "--worker", str(index)],
        cwd=work, capture_output=True, encoding="utf-8", timeout=timeout,
        env={**os.environ, "PYTHONUTF8": "1", "PYTHONDONTWRITEBYTECODE": "1",
             "PYTHONOPTIMIZE": str(sys.flags.optimize)},
    )
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or f"worker exited {result.returncode}")
    return CaseResult(**json.loads(result.stdout))


def main() -> int:
    parser = argparse.ArgumentParser(description="CTF-Agent-skills 离线回归验收基准（不推算比赛解题率）")
    parser.add_argument("--json-out", type=Path, default=None, help="可选：保存结构化 JSON 回归报告路径")
    parser.add_argument("--case-timeout", type=int, default=60, help="每组回归的超时秒数，默认 60")
    parser.add_argument("--worker", type=int, choices=range(1, len(REGISTRY) + 1), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.case_timeout <= 0:
        parser.error("--case-timeout must be positive")
    if not REGISTRY:
        parser.error("no benchmark cases registered")
    if args.worker is not None:
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as folder:
            result = REGISTRY[args.worker - 1][1](Path(folder))
        print(json.dumps(asdict(result)))
        return 0

    t_all = time.perf_counter()
    results: List[Dict[str, Any]] = []
    counts = {"PASS": 0, "FAIL": 0, "SKIP": 0}

    with tempfile.TemporaryDirectory() as tmp:
        root_work = Path(tmp)
        for idx, (name, _) in enumerate(REGISTRY, 1):
            case_dir = root_work / f"case_{idx:02d}"
            case_dir.mkdir(parents=True, exist_ok=True)
            t0 = time.perf_counter()
            try:
                result = run_case(idx, case_dir, args.case_timeout)
                status = "PASS"
            except subprocess.TimeoutExpired:
                status, result = "FAIL", CaseResult(f"timeout after {args.case_timeout}s")
            except Exception as exc:
                status, result = "FAIL", CaseResult(f"{type(exc).__name__}: {exc}")
            dt = round(time.perf_counter() - t0, 4)
            counts[status] += 1
            results.append({"id": f"C{idx}", "name": name, "status": status, "elapsed_sec": dt, **asdict(result)})
            print(f"[{status}] {name} ({dt:.3f}s) -> {result.detail}")
            for feature, value in result.optional_checks.items():
                print(f"  [optional] {feature}={value}")

    summary = {
        "suite_version": "5.0",
        "scope_note": "仅度量离线工具正确性、安全边界与检索切片质量，不可换算为比赛解题率。",
        "environment": {"python": platform.python_version(), "os": platform.platform()},
        "total": len(REGISTRY),
        "counts": counts,
        "elapsed_sec": round(time.perf_counter() - t_all, 4),
        "results": results,
    }
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"\nBenchmark Summary: PASS={counts['PASS']} FAIL={counts['FAIL']} SKIP={counts['SKIP']} / {len(REGISTRY)} in {summary['elapsed_sec']:.3f}s")
    return 0 if counts["FAIL"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
