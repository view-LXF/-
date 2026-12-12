#!/usr/bin/env python3
"""ctf-toolkit 全量自动化单元测试：覆盖全部 7 个核心离线诊断与求解工具。"""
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
import kb_search  # noqa: E402
import png_doctor  # noqa: E402
import rsa_triage  # noqa: E402
import usb_hid_decode  # noqa: E402


def build_minimal_png(width: int = 100, height: int = 200, fake_height: int = None, text_note: bytes = None) -> bytes:
    """构造标准 PNG，并可选在计算完 IHDR CRC 后篡改高度（模拟典型宽高隐藏题）或附加 tEXt 块。"""
    sig = b"\x89PNG\r\n\x1a\n"
    real_ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    real_crc = zlib.crc32(b"IHDR" + real_ihdr_data) & 0xFFFFFFFF
    stored_h = fake_height if fake_height is not None else height
    stored_ihdr_data = struct.pack(">IIBBBBB", width, stored_h, 8, 2, 0, 0, 0)
    ihdr = struct.pack(">I", len(stored_ihdr_data)) + b"IHDR" + stored_ihdr_data + struct.pack(">I", real_crc)

    extra = b""
    if text_note is not None:
        tdata = b"Comment\x00" + text_note
        tcrc = zlib.crc32(b"tEXt" + tdata) & 0xFFFFFFFF
        extra = struct.pack(">I", len(tdata)) + b"tEXt" + tdata + struct.pack(">I", tcrc)

    iend_crc = zlib.crc32(b"IEND") & 0xFFFFFFFF
    iend = struct.pack(">I", 0) + b"IEND" + struct.pack(">I", iend_crc)
    return sig + ihdr + extra + iend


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
    e_machine = 0x3E
    e_phoff = 64
    e_phentsize = 56
    e_phnum = 4

    interp_off = 64 + e_phnum * e_phentsize
    interp_bytes = b"/lib64/ld-linux-x86-64.so.2\x00"
    dyn_off = interp_off + len(interp_bytes)
    dyn_entries = (struct.pack("<qQ", binary_triage.DT_BIND_NOW, 0) if full_relro else b"") + struct.pack("<qQ", 0, 0)

    ehdr = e_ident + struct.pack("<HHIQQQIHHHHHH", e_type, e_machine, 1, 0x1000, e_phoff, 0, 0, 64, e_phentsize, e_phnum, 0, 0, 0)
    ph_interp = struct.pack("<IIQQQQQQ", binary_triage.PT_INTERP, 4, interp_off, 0, 0, len(interp_bytes), len(interp_bytes), 1)
    ph_stack = struct.pack("<IIQQQQQQ", binary_triage.PT_GNU_STACK, 6 if nx else 7, 0, 0, 0, 0, 0, 16)
    ph_relro = struct.pack("<IIQQQQQQ", binary_triage.PT_GNU_RELRO, 4, 0, 0, 0, 0, 0, 1)
    ph_dyn = struct.pack("<IIQQQQQQ", binary_triage.PT_DYNAMIC, 6, dyn_off, 0, 0, len(dyn_entries), len(dyn_entries), 8)
    tail = b"\x00__stack_chk_fail\x00printf\x00gets\x00flag{sample_elf_hint}\x00"
    return ehdr + ph_interp + ph_stack + ph_relro + ph_dyn + interp_bytes + dyn_entries + tail


class TestCTFToolkit(unittest.TestCase):
    """验证全部 7 个 CTF 本地工具的端到端正确性。"""

    def test_1_file_triage_png_tail_and_zip_fix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            pseudo_zip = build_pseudo_encrypted_zip("secret.txt", b"flag{zip_pseudo_fixed}")
            png_with_zip = build_minimal_png(120, 240, fake_height=100) + pseudo_zip

            sample = tmp_dir / "challenge.png"
            tail_zip = tmp_dir / "tail.zip"
            fixed_zip = tmp_dir / "fixed.zip"
            sample.write_bytes(png_with_zip)

            rep1 = file_triage.triage_file(sample, extract_tail_to=tail_zip)
            self.assertEqual(rep1["magic"], "PNG")
            self.assertFalse(rep1["png_info"]["ihdr_crc_valid"])
            self.assertEqual(rep1["png_info"]["tail_magic"], "ZIP")

            rep2 = file_triage.triage_file(tail_zip, fix_zip_to=fixed_zip)
            self.assertTrue(rep2["zip_info"]["suspected_pseudo_encryption"])
            with zipfile.ZipFile(fixed_zip, "r") as zf:
                self.assertEqual(zf.read("secret.txt"), b"flag{zip_pseudo_fixed}")

    def test_2_codec_hunter(self) -> None:
        secret = "flag{multilayer_codec_ok}"
        layered = base64.b32encode(base64.b64encode(secret.encode().hex().encode())).decode()
        self.assertTrue(any(h["value"] == secret for h in codec_hunter.analyze_text(layered)["flag_hits"]))

        plain = "flag{affine_inverse_test}"
        enc_affine = "".join(chr((5 * (ord(c) - 97) + 8) % 26 + 97) if "a" <= c <= "z" else c for c in plain)
        self.assertTrue(any(h["value"] == plain for h in codec_hunter.analyze_text(enc_affine)["flag_hits"]))

        xor_plain = "flag{single_byte_xor}"
        xor_hex = bytes(b ^ 0x42 for b in xor_plain.encode()).hex()
        self.assertTrue(any(h["value"] == xor_plain for h in codec_hunter.analyze_text(xor_hex)["flag_hits"]))

        tag_plain = "CTF{unicode_tags_hidden}"
        tagged = "NormalTitle" + "".join(chr(0xE0000 + ord(c)) for c in tag_plain)
        self.assertTrue(any(h["value"] == tag_plain for h in codec_hunter.analyze_text(tagged)["flag_hits"]))

    def test_3_binary_triage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            elf_path = Path(tmp) / "sample.elf"
            elf_path.write_bytes(build_minimal_elf64(pie=True, nx=True, full_relro=True))
            rep = binary_triage.triage_binary(elf_path)
            self.assertTrue(rep["is_elf"])
            self.assertEqual(rep["elf"]["arch"], "x86-64")
            self.assertEqual(rep["elf"]["mitigations"]["RELRO"], "Full RELRO")
            self.assertIn("gets", rep["interesting_symbols"])

    def test_4_png_doctor_crc_repair_and_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "broken.png"
            fixed = Path(tmp) / "fixed.png"
            p.write_bytes(build_minimal_png(320, 480, fake_height=120, text_note=b"flag{png_text_chunk}"))
            rep = png_doctor.diagnose_png(p, fix_out=fixed, max_dim=1024)
            self.assertFalse(rep["ihdr_crc_valid"])
            self.assertEqual(rep["repaired_dimensions"], [320, 480])
            self.assertTrue(fixed.exists())
            self.assertTrue(any("flag{png_text_chunk}" in t["value"] for t in rep["text_chunks"]))
            # 验证修复后的 PNG IHDR CRC 合法
            rep_fixed = png_doctor.diagnose_png(fixed)
            self.assertTrue(rep_fixed["ihdr_crc_valid"])

    def test_5_rsa_triage_multiple_attacks(self) -> None:
        # 1. 低指数 e=3（构造大模数保证 m^3 < n）
        p1 = 10**60 + 7
        q1 = 10**60 + 9
        n1 = p1 * q1
        msg = int.from_bytes(b"flag{rsa_ok}", "big")
        r1 = rsa_triage.triage_rsa(n1, 3, pow(msg, 3, n1))
        self.assertTrue(r1["solved"])
        self.assertEqual(r1["attack"], "small_e_root")
        self.assertEqual(r1["plaintext_text"], "flag{rsa_ok}")

        # 2. Wiener 攻击（选用 64-bit 真素数保证 n2 > m2 且满足 d < (1/3)*n^(1/4)）
        p2, q2 = 18446744073709551557, 18446744073709551533
        n2 = p2 * q2
        phi2 = (p2 - 1) * (q2 - 1)
        d2 = 23
        e2 = pow(d2, -1, phi2)
        m2 = int.from_bytes(b"flag{wiener}", "big")
        r2 = rsa_triage.triage_rsa(n2, e2, pow(m2, e2, n2))
        self.assertTrue(r2["solved"])
        self.assertEqual(r2["attack"], "wiener")
        self.assertEqual(r2["plaintext_text"], "flag{wiener}")

        # 3. 已知 z = p^2 + q^2
        z = p2 * p2 + q2 * q2
        r3 = rsa_triage.triage_rsa(n2, 65537, pow(m2, 65537, n2), z_p2q2=z)
        self.assertTrue(r3["solved"])
        self.assertEqual(r3["attack"], "p2_plus_q2")
        self.assertEqual(r3["plaintext_text"], "flag{wiener}")

        # 4. 共模攻击
        c_a = pow(m2, 23, n2)
        c_b = pow(m2, 65537, n2)
        r4 = rsa_triage.triage_rsa(n2, 23, c_a, e2=65537, c2=c_b)
        self.assertTrue(r4["solved"])
        self.assertEqual(r4["attack"], "common_modulus")
        self.assertEqual(r4["plaintext_text"], "flag{wiener}")

    def test_6_usb_hid_decode(self) -> None:
        # 编码 "flag{Hi!}"（含 Shift+'['='{'、Shift+'h'='H'、错按 'x'+退格、Shift+'1'='!'、Shift+']'='}'）
        seq = [
            "00:00:09:00:00:00:00:00",  # f
            "00:00:0f:00:00:00:00:00",  # l
            "00:00:04:00:00:00:00:00",  # a
            "00:00:0a:00:00:00:00:00",  # g
            "02:00:2f:00:00:00:00:00",  # {
            "02:00:0b:00:00:00:00:00",  # H
            "00:00:0c:00:00:00:00:00",  # i
            "00:00:1b:00:00:00:00:00",  # x (误按)
            "00:00:2a:00:00:00:00:00",  # Backspace
            "02:00:1e:00:00:00:00:00",  # !
            "02:00:30:00:00:00:00:00",  # }
            "00:00:00:00:00:00:00:00",  # release
        ]
        packets = usb_hid_decode.parse_hex_lines("\n".join(seq))
        res = usb_hid_decode.decode_keyboard(packets)
        self.assertEqual(res["final_text"], "flag{Hi!}")

    def test_7_kb_search_precision_and_bilingual(self) -> None:
        hits = kb_search.search_kb("WeasyPrint SSRF", skill="ctf-web", top_k=5)
        self.assertGreater(len(hits), 0)
        self.assertTrue(any("server-side-advanced-4.md" in h["file"] for h in hits))
        self.assertLess(hits[0]["end_line"] - hits[0]["start_line"], 120)

        # 验证中文安全术语可自动展开并命中英文核心弹药库
        cn_hits = kb_search.search_kb("原型链污染", top_k=3)
        self.assertTrue(any("node-and-prototype.md" in h["file"] for h in cn_hits))
        cn_hits2 = kb_search.search_kb("格密码", top_k=3)
        self.assertTrue(any("lattice-and-lwe.md" in h["file"] for h in cn_hits2))


if __name__ == "__main__":
    unittest.main(verbosity=2)
