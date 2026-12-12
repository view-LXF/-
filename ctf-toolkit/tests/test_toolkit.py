#!/usr/bin/env python3
"""ctf-toolkit 自动化单元测试：覆盖 file_triage、codec_hunter 与 binary_triage 核心功能。"""
import base64
import io
import struct
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

TOOLKIT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOOLKIT_DIR))

import binary_triage  # noqa: E402
import codec_hunter  # noqa: E402
import file_triage  # noqa: E402


def build_minimal_png(width: int = 1, height: int = 1, bad_crc: bool = False) -> bytes:
    """构造最小合法（或篡改 CRC）的 PNG 字节流。"""
    sig = b"\x89PNG\r\n\x1a\n"
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    ihdr_crc = zlib.crc32(b"IHDR" + ihdr_data) & 0xFFFFFFFF
    if bad_crc:
        ihdr_crc ^= 1
    ihdr = struct.pack(">I", len(ihdr_data)) + b"IHDR" + ihdr_data + struct.pack(">I", ihdr_crc)
    iend_crc = zlib.crc32(b"IEND") & 0xFFFFFFFF
    iend = struct.pack(">I", 0) + b"IEND" + struct.pack(">I", iend_crc)
    return sig + ihdr + iend


def build_pseudo_encrypted_zip(filename: str, content: bytes) -> bytes:
    """构造标准 ZIP 后仅置位中央目录加密标志（形成伪加密）。"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr(filename, content)
    raw = bytearray(buf.getvalue())
    cd_idx = raw.find(b"PK\x01\x02")
    assert cd_idx != -1
    flag = struct.unpack("<H", raw[cd_idx + 8 : cd_idx + 10])[0]
    raw[cd_idx + 8 : cd_idx + 10] = struct.pack("<H", flag | 1)
    return bytes(raw)


def build_minimal_elf64(pie: bool = True, nx: bool = True, full_relro: bool = True) -> bytes:
    """构造带 Program Headers 和 Dynamic 段的最小 ELF64 测试样本。"""
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    e_type = 3 if pie else 2
    e_machine = 0x3E  # x86-64
    e_phoff = 64
    e_phentsize = 56
    e_phnum = 4

    # 放 4 个 Program Headers：INTERP, GNU_STACK, GNU_RELRO, DYNAMIC
    interp_off = 64 + e_phnum * e_phentsize
    interp_bytes = b"/lib64/ld-linux-x86-64.so.2\x00"
    dyn_off = interp_off + len(interp_bytes)
    dyn_entries = b""
    if full_relro:
        dyn_entries += struct.pack("<qQ", binary_triage.DT_BIND_NOW, 0)
    dyn_entries += struct.pack("<qQ", 0, 0)

    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        e_type,
        e_machine,
        1,
        0x1000,
        e_phoff,
        0,
        0,
        64,
        e_phentsize,
        e_phnum,
        0,
        0,
        0,
    )
    ph_interp = struct.pack("<IIQQQQQQ", binary_triage.PT_INTERP, 4, interp_off, 0, 0, len(interp_bytes), len(interp_bytes), 1)
    ph_stack = struct.pack("<IIQQQQQQ", binary_triage.PT_GNU_STACK, 6 if nx else 7, 0, 0, 0, 0, 0, 16)
    ph_relro = struct.pack("<IIQQQQQQ", binary_triage.PT_GNU_RELRO, 4, 0, 0, 0, 0, 0, 1)
    ph_dyn = struct.pack("<IIQQQQQQ", binary_triage.PT_DYNAMIC, 6, dyn_off, 0, 0, len(dyn_entries), len(dyn_entries), 8)
    tail = b"\x00__stack_chk_fail\x00printf\x00gets\x00flag{sample_elf_hint}\x00"
    return ehdr + ph_interp + ph_stack + ph_relro + ph_dyn + interp_bytes + dyn_entries + tail


class TestCTFToolkit(unittest.TestCase):
    """验证 file_triage、codec_hunter 与 binary_triage 的端到端正确性。"""

    def test_png_tail_zip_and_pseudo_encryption_fix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            pseudo_zip = build_pseudo_encrypted_zip("secret.txt", b"flag{zip_pseudo_fixed}")
            png_with_zip = build_minimal_png(bad_crc=True) + pseudo_zip

            sample = tmp_dir / "challenge.png"
            tail_zip = tmp_dir / "tail.zip"
            fixed_zip = tmp_dir / "fixed.zip"
            sample.write_bytes(png_with_zip)

            rep1 = file_triage.triage_file(sample, extract_tail_to=tail_zip)
            self.assertEqual(rep1["magic"], "PNG")
            self.assertFalse(rep1["png_info"]["ihdr_crc_valid"])
            self.assertEqual(rep1["png_info"]["tail_magic"], "ZIP")
            self.assertTrue(tail_zip.exists())

            rep2 = file_triage.triage_file(tail_zip, fix_zip_to=fixed_zip)
            self.assertTrue(rep2["zip_info"]["suspected_pseudo_encryption"])
            self.assertEqual(rep2["zip_info"]["fixed_headers"], 1)

            with zipfile.ZipFile(fixed_zip, "r") as zf:
                self.assertEqual(zf.read("secret.txt"), b"flag{zip_pseudo_fixed}")

    def test_codec_hunter_multilayer_affine_xor_unicode(self) -> None:
        # 1. 多层编码：hex -> base64 -> base32
        secret = "flag{multilayer_codec_ok}"
        layered = base64.b32encode(base64.b64encode(secret.encode().hex().encode())).decode()
        r1 = codec_hunter.analyze_text(layered)
        self.assertTrue(any(h["value"] == secret for h in r1["flag_hits"]))

        # 2. 仿射密码 (a=5, b=8，a 的模逆为 21)
        plain = "flag{affine_inverse_test}"
        enc_affine = "".join(
            chr((5 * (ord(c) - 97) + 8) % 26 + 97) if "a" <= c <= "z" else c for c in plain
        )
        r2 = codec_hunter.analyze_text(enc_affine)
        self.assertTrue(any(h["value"] == plain for h in r2["flag_hits"]))

        # 3. 单字节 XOR (hex 形式)
        xor_plain = "flag{single_byte_xor}"
        xor_hex = bytes(b ^ 0x42 for b in xor_plain.encode()).hex()
        r3 = codec_hunter.analyze_text(xor_hex)
        self.assertTrue(any(h["value"] == xor_plain for h in r3["flag_hits"]))

        # 4. Unicode Tags 隐写 (U+E0000 偏移)
        tag_plain = "CTF{unicode_tags_hidden}"
        tagged = "NormalTitle" + "".join(chr(0xE0000 + ord(c)) for c in tag_plain)
        r4 = codec_hunter.analyze_text(tagged)
        self.assertTrue(any(h["value"] == tag_plain for h in r4["flag_hits"]))

    def test_binary_triage_elf64(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            elf_path = Path(tmp) / "sample.elf"
            elf_path.write_bytes(build_minimal_elf64(pie=True, nx=True, full_relro=True))
            rep = binary_triage.triage_binary(elf_path)
            self.assertTrue(rep["is_elf"])
            self.assertEqual(rep["elf"]["arch"], "x86-64")
            self.assertEqual(rep["elf"]["bits"], 64)
            self.assertTrue(rep["elf"]["mitigations"]["PIE"])
            self.assertTrue(rep["elf"]["mitigations"]["NX"])
            self.assertEqual(rep["elf"]["mitigations"]["RELRO"], "Full RELRO")
            self.assertTrue(rep["elf"]["mitigations"]["Canary_symbol_found"])
            self.assertIn("gets", rep["interesting_symbols"])
            self.assertIn("printf", rep["interesting_symbols"])
            self.assertTrue(any("flag{sample_elf_hint}" in s for s in rep["signal_strings"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
