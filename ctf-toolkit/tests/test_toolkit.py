#!/usr/bin/env python3
"""ctf-toolkit & 安全机制全量对抗单元测试（v5.0）：
直接覆盖全部 P0/P1/P2 审查反例（F01-F04, G01-G04, C01-C04, R01-R02, B01-B04, L01-L04, K01-K04, A02-A04, I01-I04, E01）。
"""
import base64
import hashlib
import io
import json
import os
import re
import shlex
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from typing import List, Optional, Tuple

TOOLKIT_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = TOOLKIT_DIR.parent
sys.path.insert(0, str(TOOLKIT_DIR))
sys.path.insert(0, str(REPO_ROOT / "awd-playbook" / "scripts"))

import awd_fimon  # noqa: E402
import binary_triage  # noqa: E402
import codec_hunter  # noqa: E402
import file_triage  # noqa: E402
import kb_search  # noqa: E402
import png_doctor  # noqa: E402
import rsa_triage  # noqa: E402
import usb_hid_decode  # noqa: E402
from _common import EXIT_PATH_CONFLICT, ToolkitError, atomic_write_bytes  # noqa: E402


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_chunk(ctype: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


def build_real_rgb_png(
    width: int = 64,
    height: int = 2,
    r_lsb_payload: Optional[bytes] = None,
    fake_height: Optional[int] = None,
    extra_chunks: Optional[List[bytes]] = None,
    omit_iend: bool = False,
) -> bytes:
    """用纯标准库生成带真实可解码 RGB 像素 IDAT 块的合法 PNG，可在 R 通道 bit0 嵌入字节流。"""
    sig = b"\x89PNG\r\n\x1a\n"
    real_ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    real_crc = zlib.crc32(b"IHDR" + real_ihdr_data) & 0xFFFFFFFF
    stored_h = fake_height if fake_height is not None else height
    stored_ihdr_data = struct.pack(">IIBBBBB", width, stored_h, 8, 2, 0, 0, 0)
    ihdr = struct.pack(">I", 13) + b"IHDR" + stored_ihdr_data + struct.pack(">I", real_crc)

    bits: List[int] = []
    if r_lsb_payload:
        for b in r_lsb_payload:
            for shift in range(7, -1, -1):
                bits.append((b >> shift) & 1)

    scanlines = bytearray()
    bit_idx = 0
    for _ in range(height):
        scanlines.append(0)  # Filter type 0 (None)
        for _ in range(width):
            r_val = 0x80 | (bits[bit_idx] if bit_idx < len(bits) else 0)
            bit_idx += 1
            scanlines.extend((r_val, 0x40, 0x20))

    idat = make_chunk(b"IDAT", zlib.compress(bytes(scanlines)))
    middle = b"".join(extra_chunks or [])
    iend = b"" if omit_iend else make_chunk(b"IEND", b"")
    return sig + ihdr + middle + idat + iend


def build_pseudo_encrypted_zip(filename: str, content: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr(filename, content)
    raw = bytearray(buf.getvalue())
    cd_idx = raw.find(b"PK\x01\x02")
    assert cd_idx != -1
    flag = struct.unpack("<H", raw[cd_idx + 8 : cd_idx + 10])[0]
    raw[cd_idx + 8 : cd_idx + 10] = struct.pack("<H", flag | 1)
    return bytes(raw)


def build_normal_zip_with_fake_cd_payload() -> bytes:
    """F02 反例：正常 ZIP 内含 notes.bin，正文恰好包含带加密标志位的伪造 PK\\x01\\x02 字节。"""
    fake_cd = b"PK\x01\x02" + b"\x14\x00\x14\x00" + struct.pack("<H", 0x0001) + b"\x00" * 36
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("notes.bin", b"prefix-" + fake_cd + b"-suffix")
    return buf.getvalue()


def build_minimal_elf32() -> bytes:
    """B03 反例：仅 52 字节的合法 ELF32 头。"""
    e_ident = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8
    return e_ident + struct.pack("<HHIIIIIHHHHHH", 2, 0x03, 1, 0x08048000, 0, 0, 0, 52, 32, 0, 40, 0, 0)


class TestCTFToolkitHardened(unittest.TestCase):
    """全面回归验证全部关键修复项与实测反例。"""

    def run_cli(self, *args, expected=0):
        proc = subprocess.run(
            [sys.executable, "-X", "utf8", str(TOOLKIT_DIR / "ctf_cli.py"), *args],
            capture_output=True, encoding="utf-8", timeout=20,
        )
        self.assertEqual(proc.returncode, expected, proc.stderr)
        payload = json.loads(proc.stderr if expected else proc.stdout)
        self.assertIs(payload["ok"], expected == 0)
        if expected:
            self.assertEqual(proc.stdout, "")
            self.assertEqual(payload["error"]["exit_code"], expected)
        return payload

    def test_cli_error_contract(self):
        for cmd in ("file", "png", "search", "codec", "rsa", "elf", "hid"):
            with self.subTest(cmd=cmd):
                result = self.run_cli(cmd, "--no-such-option", expected=2)
                self.assertEqual(result["error"]["type"], "usage_error")
        for top in ("abc", "-1"):
            with self.subTest(top=top):
                result = self.run_cli("search", "test", "--top", top, expected=2)
                self.assertEqual(result["error"]["type"], "usage_error")

    def test_readme_numeric_example(self):
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        examples = re.findall(r'^python3? "\$CLI" (rsa .+)$', readme, re.M)
        self.assertEqual(len(examples), 2)
        for example in examples:
            result = self.run_cli(*shlex.split(example))
            self.assertTrue(result["solved"])
            self.assertEqual(result["plaintext_int"], "42")

    def test_requested_export_requires_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp) / "test.png", Path(tmp) / "tail.bin"
            raw = build_real_rgb_png(8, 2)
            src.write_bytes(raw)
            args = ("file", str(src), "--extract-tail", str(dst))
            self.assertEqual(self.run_cli("file", str(src))["png_info"]["tail_bytes"], 0)
            self.assertEqual(self.run_cli(*args, expected=3)["error"]["type"], "no_tail_data")
            self.assertFalse(dst.exists())
            src.write_bytes(raw + b"extra")
            self.assertEqual(self.run_cli(*args)["png_info"]["extracted_tail_path"], str(dst))
            self.assertEqual(dst.read_bytes(), b"extra")

    def test_png_conflicting_outputs_never_replace_each_other(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "sample.png"
            raw = build_real_rgb_png(fake_height=1, extra_chunks=[
                make_chunk(b"tEXt", b"Title\x00first"), make_chunk(b"tEXt", b"Note\x00second"),
            ])
            src.write_bytes(raw)
            shared = root / "01_tEXt_Note.txt"
            first = root / "00_tEXt_Title.txt"
            for overwrite in (False, True):
                with self.subTest(overwrite=overwrite):
                    args = ["png", str(src), "--fix-out", str(shared), "--dump-texts-dir", str(root)]
                    if overwrite:
                        args.append("--overwrite")
                    result = self.run_cli(*args, expected=4)
                    self.assertEqual(result["error"]["type"], "path_conflict")
                    self.assertFalse(shared.exists())
                    self.assertFalse(first.exists())
                    self.assertEqual(src.read_bytes(), raw)

            # Do not create a file at a path also needed as an output directory.
            result = self.run_cli("png", str(src), "--fix-out", str(shared),
                                  "--dump-texts-dir", str(shared), expected=4)
            self.assertEqual(result["error"]["type"], "path_conflict")
            self.assertFalse(shared.exists())

            # A pre-existing later text file must also prevent earlier outputs.
            shared.write_bytes(b"keep")
            fixed = root / "fixed.png"
            args = ["png", str(src), "--fix-out", str(fixed), "--dump-texts-dir", str(root)]
            self.run_cli(*args, expected=4)
            self.assertFalse(fixed.exists())
            self.assertFalse(first.exists())
            self.assertEqual(shared.read_bytes(), b"keep")
            self.run_cli(*args, "--overwrite")
            self.assertTrue(png_doctor.parse_png_structure(fixed.read_bytes())["image_complete"])
            self.assertEqual(first.read_bytes(), b"first")
            self.assertEqual(shared.read_bytes(), b"second")

    def test_png_invalid_data_crc_is_not_complete(self):
        damaged = bytearray(build_real_rgb_png())
        damaged[-13] ^= 1  # last IDAT CRC byte, immediately before IEND
        info = png_doctor.parse_png_structure(damaged)
        self.assertTrue(info["iend_valid"])
        self.assertFalse(info["all_chunk_crc_valid"])
        self.assertFalse(info["image_complete"])

    def test_png_incomplete_compressed_text_is_not_exported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "text.png"
            stream = zlib.compress(b"hello")
            src.write_bytes(build_real_rgb_png(extra_chunks=[
                make_chunk(b"zTXt", b"Note\x00\x00" + stream[:-2]),
                make_chunk(b"iTXt", b"Note\x00\x01\x00\x00\x00" + stream[:-2]),
                make_chunk(b"zTXt", b"Full\x00\x00" + stream),
            ]))
            report = png_doctor.diagnose_png(src, dump_texts_dir=root)
            for item in report["text_chunks"][:2]:
                self.assertTrue(item["error"])
                self.assertNotIn("dumped_path", item)
            self.assertEqual(len(report["dumped_text_files"]), 1)
            self.assertEqual(Path(report["dumped_text_files"][0]).read_bytes(), b"hello")

    def test_csv_output_requires_mouse_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src, out = root / "data.txt", root / "out.csv"
            src.write_text("00:00:00:00\n", encoding="utf-8")
            args = ("hid", str(src), "--csv-out", str(out))
            result = self.run_cli(*args, expected=2)
            self.assertEqual(result["error"]["type"], "usage_error")
            self.assertFalse(out.exists())
            self.run_cli(*args, "--mode", "mouse")
            self.assertTrue(out.is_file())

    def test_late_output_conflict_preserves_first_writer(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.bin"

            def publish_other_result(staged):
                self.assertEqual(staged.read_bytes(), b"second")
                out.write_bytes(b"first")

            with self.assertRaises(ToolkitError) as conflict:
                atomic_write_bytes(out, b"second", validator=publish_other_result)
            self.assertEqual(conflict.exception.exit_code, EXIT_PATH_CONFLICT)
            self.assertEqual(conflict.exception.error_type, "output_exists")
            self.assertEqual(out.read_bytes(), b"first")
            self.assertEqual(list(out.parent.iterdir()), [out])
            atomic_write_bytes(out, b"replacement", overwrite=True)
            self.assertEqual(out.read_bytes(), b"replacement")

    def test_file_and_png_agree_on_incomplete_images(self):
        png = build_real_rgb_png()
        bad_crc = bytearray(png)
        bad_crc[-13] ^= 1
        for sample, expected in [(png, True), (png[:33] + png[-12:], False), (bytes(bad_crc), False)]:
            with self.subTest(length=len(sample), expected=expected):
                info = file_triage.inspect_png_strict(sample)
                self.assertEqual(info["valid_structure"], expected)
                self.assertEqual(info["valid_structure"], png_doctor.parse_png_structure(sample)["image_complete"])
                self.assertTrue(info["iend_trusted"])  # boundary and image integrity are separate

    def test_zip_names_use_per_entry_encoding(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            archive.writestr("cafe.txt", b"notes")
            archive.writestr("目录/说明.txt", b"info")
        raw = buf.getvalue().replace(b"cafe.txt", b"caf\x82.txt")
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            expected = archive.namelist()
        self.assertEqual(expected, ["café.txt", "目录/说明.txt"])
        info = file_triage.inspect_zip_strict(raw)
        self.assertEqual([entry["name"] for entry in info["entries"]], expected)

    def test_markdown_preserves_physical_lines_and_attached_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            md = Path(tmp) / "doc.md"
            md.write_bytes("\ufeff# Intro\r\nA\u2028B\r\n## C#\r\nBody\r\n### More ###\r\n".encode("utf-8"))
            sections, _ = kb_search.split_markdown_sections(md)
            self.assertEqual([(s["title"], s["start_line"], s["end_line"]) for s in sections],
                             [("Intro", 1, 2), ("C#", 3, 4), ("More", 5, 5)])
            self.assertEqual(sections[1]["parent_title"], "Intro")

    def test_markdown_dividers_and_frontmatter(self):
        with tempfile.TemporaryDirectory() as tmp:
            md = Path(tmp) / "doc.md"
            for prefix, title in [("# Intro\nText", "Intro"), ("name: demo\ndescription: sample", None)]:
                with self.subTest(prefix=prefix):
                    md.write_text(f"---\n{prefix}\n---\n## End\n", encoding="utf-8")
                    sections, _ = kb_search.split_markdown_sections(md)
                    headings = [s["title"] for s in sections if s["heading_level"]]
                    self.assertEqual(headings, [title, "End"] if title else ["End"])
                    self.assertEqual(sections[-1]["start_line"], 5)

    def test_search_ignores_directories_with_markdown_suffix(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "ctf-example" / "group.md"
            folder.mkdir(parents=True)
            (folder / "doc.md").write_text("# Needle\n", encoding="utf-8")
            hits = kb_search.search_kb("Needle", root=root)
            self.assertEqual([hit["file"] for hit in hits], ["ctf-example/group.md/doc.md"])

    def test_F01_path_conflict_and_existing_output_protection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            png_path = t / "orig.png"
            png_bytes = build_real_rgb_png(8, 2) + b"TAIL"
            png_path.write_bytes(png_bytes)
            orig_hash = sha256_bytes(png_bytes)

            # 同路径写回原件必须被拒绝且原件 SHA-256 不变
            with self.assertRaises(ToolkitError) as ctx:
                file_triage.triage_file(png_path, extract_tail_to=png_path)
            self.assertEqual(ctx.exception.exit_code, EXIT_PATH_CONFLICT)
            self.assertEqual(sha256_bytes(png_path.read_bytes()), orig_hash)

            # 已有非输入文件默认拒绝覆盖
            existing = t / "keep.bin"
            existing.write_bytes(b"precious")
            with self.assertRaises(ToolkitError) as ctx2:
                file_triage.triage_file(png_path, extract_tail_to=existing)
            self.assertEqual(ctx2.exception.exit_code, EXIT_PATH_CONFLICT)
            self.assertEqual(existing.read_bytes(), b"precious")

            # png_doctor 与 usb_hid_decode 同样拒绝覆盖自身
            with self.assertRaises(ToolkitError):
                png_doctor.diagnose_png(png_path, fix_out=png_path)
            hid_path = t / "mouse.txt"
            hid_path.write_text("00:01:02:00\n", encoding="utf-8")
            with self.assertRaises(ToolkitError):
                usb_hid_decode.decode_mouse_text(hid_path.read_text(encoding="utf-8"), csv_out=hid_path, input_path=hid_path)

    def test_F02_normal_zip_with_cd_bytes_in_body_not_corrupted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            normal_zip = t / "normal.zip"
            normal_zip.write_bytes(build_normal_zip_with_fake_cd_payload())

            rep = file_triage.triage_file(normal_zip)
            self.assertEqual(rep["zip_info"]["total_entries"], 1)
            self.assertFalse(rep["zip_info"]["suspected_pseudo_encryption"])
            with self.assertRaises(ToolkitError):
                file_triage.triage_file(normal_zip, fix_zip_to=t / "should_not_create.zip")
            self.assertFalse((t / "should_not_create.zip").exists())

            # 真伪加密样本仍能成功修复并验证 CRC
            pseudo = t / "pseudo.zip"
            fixed = t / "fixed.zip"
            pseudo.write_bytes(build_pseudo_encrypted_zip("flag.txt", b"flag{pseudo_ok}"))
            rep2 = file_triage.triage_file(pseudo, fix_zip_to=fixed)
            self.assertTrue(rep2["zip_info"]["crc_verified"])
            with zipfile.ZipFile(fixed, "r") as zf:
                self.assertIsNone(zf.testzip())
                self.assertEqual(zf.read("flag.txt"), b"flag{pseudo_ok}")

    def test_F03_png_comment_containing_IEND_not_misread_as_tail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            comment = make_chunk(b"tEXt", b"Comment\x00This text mentions IEND inside metadata!")
            png_no_tail = t / "clean.png"
            png_no_tail.write_bytes(build_real_rgb_png(8, 2, extra_chunks=[comment]))
            rep = file_triage.triage_file(png_no_tail)
            self.assertTrue(rep["png_info"]["iend_trusted"])
            self.assertEqual(rep["png_info"]["tail_bytes"], 0)

            # 真实追加尾部时逐字节准确导出
            real_tail = b"PK\x03\x04REAL_TAIL_12345"
            png_with_tail = t / "tailed.png"
            out_tail = t / "tail.out"
            png_with_tail.write_bytes(png_no_tail.read_bytes() + real_tail)
            rep2 = file_triage.triage_file(png_with_tail, extract_tail_to=out_tail)
            self.assertEqual(rep2["png_info"]["tail_bytes"], len(real_tail))
            self.assertEqual(out_tail.read_bytes(), real_tail)

    def test_F04_embedded_global_offset_ordering_and_extension_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # 偏移 1 放 ZIP 标记，后面放 30 个 PNG 标记
            blob = b"X" + b"PK\x03\x04" + (b"\x89PNG\r\n\x1a\n" * 30)
            p = t / "mixed.bin"
            p.write_bytes(blob)
            rep = file_triage.triage_file(p, max_hits=30)
            self.assertEqual(rep["embedded_signatures"][0]["offset"], 1)
            self.assertEqual(rep["embedded_signatures"][0]["type"], "ZIP")
            self.assertEqual(rep["embedded_total"], 31)
            self.assertTrue(rep["embedded_truncated"])

            # 已知 ZIP 改名为 .png 必须给出 known_type_mismatch
            fake_png = t / "disguised.png"
            fake_png.write_bytes(build_normal_zip_with_fake_cd_payload())
            rep2 = file_triage.triage_file(fake_png)
            self.assertEqual(rep2["extension_check"]["status"], "known_type_mismatch")

    def test_G01_G02_G03_G04_png_real_pixels_itxt_and_broken_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # G04: 压缩中文 iTXt 块
            zh_text = "你好世界：PNG 压缩国际文本完整测试"
            itxt_payload = b"Title\x00\x01\x00zh-CN\x00\x00" + zlib.compress(zh_text.encode("utf-8"))
            itxt_chunk = make_chunk(b"iTXt", itxt_payload)

            # G01 + G02: 真实 64x2 RGB 像素在 R_bit0 藏 flag{review}，且故意破坏高度为 1
            damaged = t / "damaged.png"
            fixed = t / "fixed.png"
            damaged.write_bytes(
                build_real_rgb_png(64, 2, r_lsb_payload=b"flag{review}", fake_height=1, extra_chunks=[itxt_chunk])
            )
            rep = png_doctor.diagnose_png(damaged, fix_out=fixed, max_dim=256, scan_planes=True)
            self.assertEqual(rep["repaired_dimensions"], [64, 2])
            self.assertTrue(fixed.exists())
            # 验证 G04 压缩中文完整还原
            self.assertEqual(rep["text_chunks"][0]["value"], zh_text)
            # 若安装了 Pillow，验证 G01/G02 不崩溃且在修复副本上准确命中 flag{review}
            bp = rep["bitplane_scan"]
            if bp["status"] != "dependency_missing":
                self.assertEqual(bp["status"], "hits_found")
                self.assertTrue(bp["source"].startswith("repaired:"))
                r0 = [f for f in bp["findings"] if f["plane"] == "R_bit0"][0]
                self.assertIn("flag{review}", r0["flag_hits"])

            # G03: 空文件、仅签名、缺 IEND 均不崩溃且给出明确状态
            for name, raw in [
                ("empty.png", b""),
                ("sig_only.png", b"\x89PNG\r\n\x1a\n"),
                ("no_iend.png", build_real_rgb_png(8, 2, omit_iend=True)),
            ]:
                p = t / name
                p.write_bytes(raw)
                r = png_doctor.diagnose_png(p)
                self.assertFalse(r["image_complete"])
                self.assertFalse(r["iend_found"])

    def test_C01_C02_C03_C04_codec_hunter_boundaries(self) -> None:
        # C01: 跨越 500 字符边界仍可命中并给出正确位置
        long_plain = ("a" * 520) + "flag{after_500_chars}"
        r1 = codec_hunter.analyze_text(base64.b64encode(long_plain.encode()).decode())
        self.assertTrue(any(h["value"] == "flag{after_500_chars}" for h in r1["flag_hits"]))

        # C02: 原文 flag{alpha} 排首条且标记 in_original=True
        r2 = codec_hunter.analyze_text("flag{alpha}")
        self.assertEqual(r2["flag_hits"][0]["value"], "flag{alpha}")
        self.assertTrue(r2["flag_hits"][0]["in_original"])

        # C03: 单行双匹配全部提取
        r3 = codec_hunter.analyze_text(base64.b64encode(b"flag{one} and flag{two}").decode())
        vals3 = {h["value"] for h in r3["flag_hits"]}
        self.assertTrue({"flag{one}", "flag{two}"}.issubset(vals3))

        # C04: 含中文 UTF-8 与单字符 flag{A} + 大小写敏感控制
        zh_b64 = base64.b64encode("中文说明。flag{A}".encode("utf-8")).decode()
        r4 = codec_hunter.analyze_text(zh_b64)
        self.assertTrue(any(h["value"] == "flag{A}" for h in r4["flag_hits"]))
        r4_strict = codec_hunter.analyze_text("FLAG{A}", custom_prefix="flag", case_sensitive=True)
        self.assertEqual(len(r4_strict["flag_hits"]), 0)

    def test_R01_R02_rsa_independent_verification_and_invalid_inputs(self) -> None:
        # R01 核心反例：n=3233, e1=7, c1=240 (m=42), e2=17, c2=706 (m=43) -> 绝不能标记 solved=True！
        bad = rsa_triage.triage_rsa(3233, 7, 240, e2=17, c2=706)
        self.assertFalse(bad["solved"])
        self.assertTrue(any(rc["candidate_m"] == "1369" for rc in bad["rejected_candidates"]))

        # 对照：把 c2 改为 pow(42, 17, 3233) == 2557 -> 独立验算确认 42
        good = rsa_triage.triage_rsa(3233, 7, 240, e2=17, c2=2557)
        self.assertTrue(good["solved"])
        self.assertEqual(good["attack"], "common_modulus")
        self.assertEqual(good["plaintext_int"], "42")

        # R02：不可逆 c=0 不崩溃且不误报成功；成对参数缺一直接报 ToolkitError
        r_zero_a = rsa_triage.triage_rsa(3233, 7, 12, e2=17, c2=0)
        self.assertFalse(r_zero_a["solved"])
        r_zero_b = rsa_triage.triage_rsa(3233, 7, 0, e2=17, c2=12)
        self.assertFalse(r_zero_b["solved"])
        with self.assertRaises(ToolkitError):
            rsa_triage.triage_rsa(3233, 7, 240, e2=17, c2=None)

    def test_B01_B02_B03_B04_binary_and_hid_contracts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # B01: 80 条普通线索 + 第 81 条目标，验证截断标记与分页续读
            p81 = t / "many_strings.bin"
            payload81 = b"\x00".join(f"hint_win_{i:02d}".encode() for i in range(80)) + b"\x00flag{item_81}\x00"
            p81.write_bytes(payload81)
            r_p1 = binary_triage.triage_binary(p81, offset=0, limit=80)
            self.assertEqual(r_p1["signal_strings_total"], 81)
            self.assertTrue(r_p1["signal_strings_truncated"])
            self.assertEqual(r_p1["next_offset"], 80)
            r_p2 = binary_triage.triage_binary(p81, offset=80, limit=80)
            self.assertEqual(r_p2["signal_strings"][0]["text"], "flag{item_81}")

            # B02: 普通文本不得把 printf 当已核实导入符号
            plain = t / "plain.txt"
            plain.write_text("ordinary text printf nothing else\n", encoding="utf-8")
            rp = binary_triage.triage_binary(plain)
            self.assertFalse(rp["is_elf"])
            self.assertEqual(rp["interesting_symbols"], [])
            self.assertIn("printf", rp["string_keyword_hints"])

            # B03: 52 字节合法 ELF32 头必须能解析
            e32 = t / "tiny32.elf"
            e32.write_bytes(build_minimal_elf32())
            r32 = binary_triage.triage_binary(e32)
            self.assertTrue(r32["is_elf"])
            self.assertEqual(r32["elf"]["bits"], 32)

        # B04: 短帧 00000400 与列头 usb.capdata 不得计入键盘有效帧
        hid_txt = "usb.capdata\n\n00000400\n00:00:04:00:00:00:00:00\n00:00:00:00:00:00:00:00\n"
        rh = usb_hid_decode.decode_keyboard_text(hid_txt)
        self.assertEqual(rh["valid_frames"], 2)
        self.assertEqual(rh["skipped_frames"], 2)
        self.assertEqual(rh["empty_lines"], 1)
        self.assertEqual(rh["final_text"], "a")

    def test_K01_K02_K03_K04_kb_search_fences_ranking_and_validation(self) -> None:
        # K01: 含反引号、波浪号与缩进围栏的合成样本，内部 # 注释绝不切标题
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            sample = t / "sample.md"
            sample.write_text(
                "# Top\n\n## Real Section\n```python\n# fake heading 1\n```\n~~~bash\n## fake heading 2\n~~~\n### Second Real\nok\n",
                encoding="utf-8",
            )
            secs, _ = kb_search.split_markdown_sections(sample)
            titles = [s["title"] for s in secs]
            self.assertEqual(titles, ["Top", "Real Section", "Second Real"])

        # K02 / K03: 键盘、鼠标、摩尔斯电码精确命中预期章节；无关词为空
        kb_k = kb_search.search_kb("键盘流量", root=REPO_ROOT, skill="ctf-forensics", top_k=2)
        kb_m = kb_search.search_kb("鼠标流量", root=REPO_ROOT, skill="ctf-forensics", top_k=2)
        kb_morse = kb_search.search_kb("摩尔斯电码", root=REPO_ROOT, skill="ctf-misc", top_k=2)
        self.assertEqual(kb_k[0]["file"], "ctf-forensics/peripheral-capture.md")
        self.assertEqual(kb_k[0]["start_line"], 109)
        self.assertEqual(kb_m[0]["file"], "ctf-forensics/peripheral-capture.md")
        self.assertEqual(kb_m[0]["start_line"], 15)
        self.assertEqual(kb_morse[0]["file"], "ctf-misc/audio.md")
        hit = kb_morse[0]
        self.assertEqual(hit["start_line"], 70)
        lines = (REPO_ROOT / hit["file"]).read_text(encoding="utf-8").splitlines()
        section = lines[hit["start_line"] - 1:hit["end_line"]]
        self.assertIn(hit["title"], section[0])
        self.assertTrue(0 < len(hit["preview"]) <= 2)
        for snippet in hit["preview"]:
            self.assertLessEqual(len(snippet), 140)
            self.assertIn(snippet, "\n".join(section))
        self.assertEqual(kb_search.search_kb("totally_unrelated_xyz_987654", root=REPO_ROOT), [])

        # K04: 越界目录、不存在技能、负数 top 必须抛出 ToolkitError
        with self.assertRaises(ToolkitError):
            kb_search.search_kb("test", root=REPO_ROOT, skill="no_such_skill")
        with self.assertRaises(ToolkitError):
            kb_search.search_kb("test", root=REPO_ROOT, skill="../outside")
        with self.assertRaises(ToolkitError):
            kb_search.search_kb("test", root=REPO_ROOT, top_k=-1)

    def test_A02_A03_A04_awd_fimon_baseline_observe_and_enforce(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            web = t / "web"
            state = t / "state"
            (web / "app").mkdir(parents=True)
            (web / "uploads").mkdir(parents=True)
            (web / "app" / "index.php").write_text("<?php echo 'v1'; ?>", encoding="utf-8")
            (web / "uploads" / "u1.jpg").write_bytes(b"img1")

            # 创建基线但未批准 -> 扫描必须拒绝（A02）
            awd_fimon.init_baseline(web, state, "v1", ["uploads", "cache"])
            with self.assertRaises(PermissionError):
                awd_fimon.scan_once(web, state, "v1")
            # 重复同版本号必须拒绝覆盖历史基线（A02）
            with self.assertRaises(FileExistsError):
                awd_fimon.init_baseline(web, state, "v1", ["uploads"])

            awd_fimon.approve_baseline(state, "v1")

            # 模拟攻击修改 app/index.php + 合法上传 uploads/u2.jpg
            (web / "app" / "index.php").write_text("<?php echo 'tampered'; ?>", encoding="utf-8")
            (web / "uploads" / "u2.jpg").write_bytes(b"legit_upload")

            # A03: 默认 observe 模式零写入
            obs = awd_fimon.scan_once(web, state, "v1", mode="observe")
            self.assertEqual(obs["effective_mode"], "observe")
            self.assertEqual((web / "app" / "index.php").read_text(encoding="utf-8"), "<?php echo 'tampered'; ?>")
            self.assertTrue((web / "uploads" / "u2.jpg").exists())

            # A03 + A04: enforce 限定 --immutable app，恢复 index.php、保留合法上传、隔离不同目录两个同名新文件不冲突
            (web / "app" / "sub1").mkdir()
            (web / "app" / "sub2").mkdir()
            (web / "app" / "sub1" / "x.php").write_text("bad1", encoding="utf-8")
            (web / "app" / "sub2" / "x.php").write_text("bad2", encoding="utf-8")
            enf = awd_fimon.scan_once(web, state, "v1", mode="enforce", immutable_prefixes=["app"], exclude_prefixes=["uploads"])
            self.assertEqual((web / "app" / "index.php").read_text(encoding="utf-8"), "<?php echo 'v1'; ?>")
            self.assertTrue((web / "uploads" / "u2.jpg").exists())
            q_files = list((state / "quarantine").glob("*"))
            self.assertEqual(len(q_files), 2)

    @unittest.skipUnless(os.name == "nt", "Windows PowerShell 安装测试")
    def test_I01_I02_I03_installer_conflict_and_rollback_sandbox(self) -> None:
        installer = REPO_ROOT / "install.ps1"
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # 1. I01: 目标与源目录相同必须拒绝退出非零
            r_same = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(installer), "-TargetDir", str(REPO_ROOT), "-NoUserEnv"],
                capture_output=True, text=True, encoding="utf-8", timeout=30,
            )
            self.assertNotEqual(r_same.returncode, 0)

            # 2. I01 + I02 + I03: 含空格与中文路径，内置旧版本地改动 + 无关技能，模拟中途失败必须完整回滚
            target = t / "custom 中文 dir"
            (target / "ctf-web").mkdir(parents=True)
            (target / "ctf-web" / "LOCAL_EDIT.txt").write_text("keep_me_safe", encoding="utf-8")
            (target / "unrelated-skill").mkdir(parents=True)
            (target / "unrelated-skill" / "SKILL.md").write_text("unrelated", encoding="utf-8")

            r_fail = subprocess.run(
                [
                    "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(installer),
                    "-TargetDir", str(target), "-NoUserEnv", "-SimulateFailAt", "swap:ctf-crypto",
                ],
                capture_output=True, text=True, encoding="utf-8", timeout=60,
            )
            self.assertNotEqual(r_fail.returncode, 0)
            self.assertEqual((target / "ctf-web" / "LOCAL_EDIT.txt").read_text(encoding="utf-8"), "keep_me_safe")
            self.assertEqual((target / "unrelated-skill" / "SKILL.md").read_text(encoding="utf-8"), "unrelated")

            # 3. 正常升级：生成备份保留旧本地改动，新版本生效且无关技能不受影响
            r_ok = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(installer), "-TargetDir", str(target), "-NoUserEnv"],
                capture_output=True, text=True, encoding="utf-8", timeout=60,
            )
            self.assertEqual(r_ok.returncode, 0, msg=r_ok.stdout + r_ok.stderr)
            for rel in ("SKILL.md", "references/formats.md", "agents/openai.yaml", "scripts/check_publication.py"):
                self.assertEqual((target / "ctf-writeup" / rel).read_bytes(),
                                 (REPO_ROOT / "ctf-writeup" / rel).read_bytes())
            self.assertEqual((target / "unrelated-skill" / "SKILL.md").read_text(encoding="utf-8"), "unrelated")
            backups = list(target.glob(".ctf_skills_backup_*"))
            self.assertEqual(len(backups), 1)
            self.assertEqual((backups[0] / "ctf-web" / "LOCAL_EDIT.txt").read_text(encoding="utf-8"), "keep_me_safe")

    def test_writeup_discovery_and_template(self) -> None:
        entry_file = "ctf-writeup/SKILL.md"
        formats = "ctf-writeup/references/formats.md"
        for query, expected, content in (
            ("比赛 WP", entry_file, "已有材料"),
            ("比赛WP", entry_file, "已有材料"),
            ("写ctf比赛wp", entry_file, "已有材料"),
            ("写比赛WP", entry_file, "已有材料"),
            ("写WP", entry_file, "已有材料"),
            ("write-up", entry_file, "已有材料"),
            ("题解模板", formats, "核验与结果"),
            ("WP模板", formats, "核验与结果"),
            ("CTF比赛WP模板", formats, "核验与结果"),
            ("整场复盘", formats, "赛中状态"),
            ("单题成稿示例", formats, "0x42 XOR 0x45 = 0x07"),
        ):
            with self.subTest(query=query):
                hits = kb_search.search_kb(query, root=REPO_ROOT, top_k=1)
                self.assertEqual([hit["file"] for hit in hits], [expected])
                hit = hits[0]
                lines = (REPO_ROOT / expected).read_text(encoding="utf-8").splitlines()
                section = "\n".join(lines[hit["start_line"] - 1:hit["end_line"]])
                self.assertIn(content, section)
                if "模板" in query or query == "整场复盘":
                    self.assertEqual(section.count("```"), 2)
                    self.assertTrue(section.rstrip().endswith("```"))
        for query in ("CTF不存在的主题", "123不存在的主题"):
            self.assertEqual(kb_search.search_kb(query, root=REPO_ROOT), [])
        for skill in ("ctf-playbook", "ctf-writeup"):
            entry = REPO_ROOT / skill / "SKILL.md"
            links = re.findall(r"\]\(([^)]+[.]md)\)", entry.read_text(encoding="utf-8"))
            destination = ("../ctf-writeup/SKILL.md" if skill == "ctf-playbook"
                           else "references/formats.md")
            self.assertIn(destination, links)
            self.assertTrue((entry.parent / destination).is_file())

    def test_E01_all_skills_frontmatter_strict_keys(self) -> None:
        allowed = {"name", "description", "license", "metadata"}
        skills = ["ctf-playbook", "awd-playbook", "ctf-web", "ctf-crypto", "ctf-reverse", "ctf-forensics", "ctf-misc", "ctf-pwn", "ctf-ai-osint", "ctf-writeup"]
        for s in skills:
            txt = (REPO_ROOT / s / "SKILL.md").read_text(encoding="utf-8")
            m = re.match(r"^---\r?\n(.*?)\r?\n---", txt, re.S)
            self.assertIsNotNone(m, f"{s} missing frontmatter")
            top_keys = set(re.findall(r"^([a-zA-Z0-9_-]+):", m.group(1), re.M))
            self.assertTrue(top_keys.issubset(allowed), f"{s} has disallowed frontmatter keys: {top_keys - allowed}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
