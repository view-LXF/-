#!/usr/bin/env python3
"""CTF-Agent-skills 离线微型回归考场（Benchmark v1.0）。

动态生成 6 道覆盖取证/密码/逆向/Pwn/杂项/知识库检索的真实微型 CTF 赛题，
调用 ctf-toolkit 工具链端到端自动求解并核对 Flag，用于每次版本更新后的确定性回归验证。
"""
import base64
import io
import struct
import sys
import tempfile
import time
import zipfile
import zlib
from pathlib import Path
from typing import Callable, List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "ctf-toolkit"))

import binary_triage  # noqa: E402
import codec_hunter  # noqa: E402
import file_triage  # noqa: E402
import kb_search  # noqa: E402
import png_doctor  # noqa: E402
import rsa_triage  # noqa: E402
import usb_hid_decode  # noqa: E402


def case_1_forensics_png_and_pseudo_zip(work: Path) -> Tuple[bool, str]:
    """考题 1（取证复合）：篡改高度的 PNG + tEXt 干扰 + IEND 尾部伪加密 ZIP 藏真实 Flag。"""
    expected = "flag{bench_png_tail_pseudo_zip}"
    # 造伪加密 ZIP
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("flag.txt", expected.encode())
    zraw = bytearray(zbuf.getvalue())
    cd_idx = zraw.find(b"PK\x01\x02")
    flag = struct.unpack("<H", zraw[cd_idx + 8 : cd_idx + 10])[0]
    zraw[cd_idx + 8 : cd_idx + 10] = struct.pack("<H", flag | 1)

    # 造篡改高度的 PNG（真实 400x300，存成 400x100）
    real_ihdr = struct.pack(">IIBBBBB", 400, 300, 8, 2, 0, 0, 0)
    real_crc = zlib.crc32(b"IHDR" + real_ihdr) & 0xFFFFFFFF
    fake_ihdr = struct.pack(">IIBBBBB", 400, 100, 8, 2, 0, 0, 0)
    png = (
        b"\x89PNG\r\n\x1a\n"
        + struct.pack(">I", len(fake_ihdr)) + b"IHDR" + fake_ihdr + struct.pack(">I", real_crc)
        + struct.pack(">I", 0) + b"IEND" + struct.pack(">I", zlib.crc32(b"IEND") & 0xFFFFFFFF)
        + bytes(zraw)
    )
    chall = work / "c1_stego.png"
    chall.write_bytes(png)

    # 端到端求解链：png_doctor 修宽高 -> file_triage 切尾部 ZIP -> 修复伪加密 -> 解压读 Flag
    repaired_png = work / "c1_repaired.png"
    d_rep = png_doctor.diagnose_png(chall, fix_out=repaired_png, max_dim=1024)
    tail_zip = work / "c1_tail.zip"
    fixed_zip = work / "c1_fixed.zip"
    file_triage.triage_file(chall, extract_tail_to=tail_zip)
    file_triage.triage_file(tail_zip, fix_zip_to=fixed_zip)
    with zipfile.ZipFile(fixed_zip, "r") as zf:
        got = zf.read("flag.txt").decode()
    ok = (d_rep["repaired_dimensions"] == [400, 300]) and (got == expected)
    return ok, f"dims={d_rep['repaired_dimensions']}, got={got}"


def case_2_crypto_rsa_wiener(work: Path) -> Tuple[bool, str]:
    """考题 2（密码学）：大 e 小 d 的 RSA Wiener 挑战。"""
    expected = "flag{bench_rsa}"
    p, q = 18446744073709551557, 18446744073709551533
    n = p * q
    phi = (p - 1) * (q - 1)
    d = 29
    e = pow(d, -1, phi)
    c = pow(int.from_bytes(expected.encode(), "big"), e, n)
    res = rsa_triage.triage_rsa(n, e, c)
    ok = bool(res["solved"]) and res["plaintext_text"] == expected
    return ok, f"attack={res['attack']}, got={res['plaintext_text']}"


def case_3_misc_multilayer_and_affine(work: Path) -> Tuple[bool, str]:
    """考题 3（杂项编码）：Hex -> Base64 -> Base32 嵌套，外加一道仿射密码题。"""
    exp1 = "flag{bench_nested_codec}"
    layered = base64.b32encode(base64.b64encode(exp1.encode().hex().encode())).decode()
    r1 = codec_hunter.analyze_text(layered)
    hit1 = any(h["value"] == exp1 for h in r1["flag_hits"])

    exp2 = "flag{affine_mod_inv}"
    aff = "".join(chr((7 * (ord(c) - 97) + 11) % 26 + 97) if "a" <= c <= "z" else c for c in exp2)
    r2 = codec_hunter.analyze_text(aff)
    hit2 = any(h["value"] == exp2 for h in r2["flag_hits"])
    return (hit1 and hit2), f"nested={hit1}, affine={hit2}"


def case_4_forensics_usb_hid(work: Path) -> Tuple[bool, str]:
    """考题 4（外设流量）：含 Shift 符号、大小写与退格修正的 USB HID 键盘流量还原。"""
    expected = "CTF{Usb_1!}"
    # C T F { U s b _ x <BS> 1 ! }
    frames = [
        "02:00:06:00:00:00:00:00",  # C
        "02:00:17:00:00:00:00:00",  # T
        "02:00:09:00:00:00:00:00",  # F
        "02:00:2f:00:00:00:00:00",  # {
        "02:00:18:00:00:00:00:00",  # U
        "00:00:16:00:00:00:00:00",  # s
        "00:00:05:00:00:00:00:00",  # b
        "02:00:2d:00:00:00:00:00",  # _
        "00:00:1b:00:00:00:00:00",  # x (误敲)
        "00:00:2a:00:00:00:00:00",  # Backspace
        "00:00:1e:00:00:00:00:00",  # 1
        "02:00:1e:00:00:00:00:00",  # !
        "02:00:30:00:00:00:00:00",  # }
        "00:00:00:00:00:00:00:00",
    ]
    res = usb_hid_decode.decode_keyboard(usb_hid_decode.parse_hex_lines("\n".join(frames)))
    ok = res["final_text"] == expected
    return ok, f"got={res['final_text']}"


def case_5_pwn_reverse_elf_triage(work: Path) -> Tuple[bool, str]:
    """考题 5（逆向/Pwn 体检）：离线解析 ELF64 架构、保护位（No PIE + NX Disabled + Partial RELRO）与隐藏线索。"""
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ph_count = 3
    interp_off = 64 + ph_count * 56
    interp = b"/lib64/ld-linux-x86-64.so.2\x00"
    ehdr = e_ident + struct.pack("<HHIQQQIHHHHHH", 2, 0x3E, 1, 0x401000, 64, 0, 0, 64, 56, ph_count, 0, 0, 0)
    ph1 = struct.pack("<IIQQQQQQ", binary_triage.PT_INTERP, 4, interp_off, 0, 0, len(interp), len(interp), 1)
    ph2 = struct.pack("<IIQQQQQQ", binary_triage.PT_GNU_STACK, 7, 0, 0, 0, 0, 0, 16)  # PF_X=1 -> NX 关闭
    ph3 = struct.pack("<IIQQQQQQ", binary_triage.PT_GNU_RELRO, 4, 0, 0, 0, 0, 0, 1)
    sample = work / "c5_vuln.elf"
    sample.write_bytes(ehdr + ph1 + ph2 + ph3 + interp + b"\x00gets\x00system\x00flag{bench_elf_triage}\x00")

    rep = binary_triage.triage_binary(sample)
    mit = rep["elf"]["mitigations"]
    ok = (
        rep["elf"]["arch"] == "x86-64"
        and mit["PIE"] is False
        and mit["NX"] is False
        and mit["RELRO"] == "Partial RELRO"
        and "gets" in rep["interesting_symbols"]
        and any("flag{bench_elf_triage}" in s for s in rep["signal_strings"])
    )
    return ok, f"mitigations={mit}, symbols={rep['interesting_symbols']}"


def case_6_kb_cross_domain_retrieval(work: Path) -> Tuple[bool, str]:
    """考题 6（弹药库检索精度）：验证国内专题、高阶 Pwn 与 AI 新赛道均可在 Top-3 精准命中行号切片。"""
    checks = [
        ("SM2 Nonce", "ctf-crypto", "domestic-sm.md"),
        ("bkcrack ZipCrypto", "ctf-forensics", "domestic-forensics.md"),
        ("_IO_FILE vtable", "ctf-pwn", "advanced-topics.md"),
        ("Webman PHP 原生类", "ctf-web", "domestic-frameworks.md"),
        ("pickletools safetensors", "ctf-ai-osint", "ai-ml-ctf.md"),
    ]
    passed = 0
    details = []
    for query, skill, expect_file in checks:
        hits = kb_search.search_kb(query, root=REPO_ROOT, skill=skill, top_k=3)
        matched = any(h["file"].endswith(expect_file) for h in hits)
        if matched:
            passed += 1
        details.append(f"{skill}:{'OK' if matched else 'MISS'}")
    return passed == len(checks), f"{passed}/{len(checks)} ({', '.join(details)})"


def case_7_bilingual_cn_to_en_retrieval(work: Path) -> Tuple[bool, str]:
    """考题 7（中英双语检索）：用纯中文安全术语检索 2.1MB 英文核心弹药库，验证 100% 召回。"""
    checks = [
        ("原型链污染", "node-and-prototype.md"),
        ("位平面隐写", "stego"),
        ("盲注", "sql-injection.md"),
        ("格密码", "lattice-and-lwe.md"),
        ("反序列化", "deser"),
    ]
    passed = 0
    details = []
    for cn_query, expect_substr in checks:
        hits = kb_search.search_kb(cn_query, root=REPO_ROOT, top_k=6)
        matched = any(expect_substr in h["file"] for h in hits)
        if matched:
            passed += 1
        details.append(f"{cn_query}:{'OK' if matched else 'MISS'}")
    return passed == len(checks), f"{passed}/{len(checks)} ({', '.join(details)})"


def case_8_cwd_independent_cli(work: Path) -> Tuple[bool, str]:
    """考题 8（跨工作目录 CLI 实跑）：在完全无关目录调用 ctf_cli.py 子进程，验证零 CWD 依赖。"""
    import subprocess
    cli = REPO_ROOT / "ctf-toolkit" / "ctf_cli.py"
    p1 = subprocess.run([sys.executable, str(cli), "search", "原型链污染", "--top", "2"], cwd=str(work), capture_output=True, text=True, encoding="utf-8")
    p2 = subprocess.run([sys.executable, str(cli), "codec", "--text", "ZmxhZ3tjbGlfb2t9"], cwd=str(work), capture_output=True, text=True, encoding="utf-8")
    ok = (
        p1.returncode == 0 and "node-and-prototype.md" in p1.stdout
        and p2.returncode == 0 and "flag{cli_ok}" in p2.stdout
    )
    return ok, f"search_rc={p1.returncode}, codec_rc={p2.returncode}"


def main() -> int:
    cases: List[Tuple[str, Callable[[Path], Tuple[bool, str]]]] = [
        ("C1 Forensics (PNG CRC + Tail Pseudo-ZIP)", case_1_forensics_png_and_pseudo_zip),
        ("C2 Crypto    (RSA Wiener Small-d)", case_2_crypto_rsa_wiener),
        ("C3 Misc      (Nested Codec + Affine)", case_3_misc_multilayer_and_affine),
        ("C4 Forensics (USB HID Shift+Backspace)", case_4_forensics_usb_hid),
        ("C5 Reverse   (Offline ELF64 Triage)", case_5_pwn_reverse_elf_triage),
        ("C6 Knowledge (Cross-Domain KB Slicing)", case_6_kb_cross_domain_retrieval),
        ("C7 Bilingual (Chinese -> English KB)", case_7_bilingual_cn_to_en_retrieval),
        ("C8 CLI-CWD   (Unrelated CWD Subprocess)", case_8_cwd_independent_cli),
    ]
    t0 = time.perf_counter()
    passed = 0
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        for name, fn in cases:
            ok, info = fn(work)
            status = "PASS" if ok else "FAIL"
            if ok:
                passed += 1
            print(f"[{status}] {name} -> {info}")
    elapsed = time.perf_counter() - t0
    print(f"\nBenchmark Summary: {passed}/{len(cases)} passed in {elapsed:.3f}s")
    return 0 if passed == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
