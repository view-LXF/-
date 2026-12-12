#!/usr/bin/env python3
"""真实赛场原型离线靶标自动化验收：
1. Web 多接口服务端源码审计与漏洞/修复对照验证（web_service.py）；
2. Pwn 真实 GCC 编译 ELF 的保护矩阵（PIE / NX / RELRO / Canary / 符号表）与 binary_triage.py 实测；
3. 自定义字节码虚拟机（Custom VM）+ MBA 混淆原生 ELF 静态提取字节码并逆推验证。
"""
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

LABS_DIR = Path(__file__).resolve().parent
REALISTIC_DIR = LABS_DIR / "realistic"
REPO_ROOT = LABS_DIR.parent.parent
TOOLKIT_DIR = REPO_ROOT / "ctf-toolkit"

sys.path.insert(0, str(REALISTIC_DIR))
sys.path.insert(0, str(TOOLKIT_DIR))

import binary_triage  # noqa: E402
import web_service  # noqa: E402

VM_PROGRAM_BYTES = bytes(
    [
        0x02, 0x00, 0x35,
        0x03, 0x01, 0x5A,
        0x04, 0x00, 0x03,
        0x05, 0x01, 0x00,
        0x06, 0x02, 0x01,
        0x02, 0x02, 0x71,
        0x04, 0x02, 0x05,
        0x05, 0x03, 0x02,
        0x03, 0x03, 0xA3,
        0x06, 0x00, 0x03,
        0xFF, 0x00, 0x00,
    ]
)


def _invert_mba_vm(bytecode: bytes, target_out: bytes) -> bytes:
    """对 MBA 化简后的自定义 8 位 4 寄存器 VM 字节码做完整逆向还原。"""
    instructions = []
    for pc in range(0, len(bytecode), 3):
        op, a, b = bytecode[pc], bytecode[pc + 1] & 3, bytecode[pc + 2]
        if op == 0xFF:
            break
        instructions.append((op, a, b))

    r = list(target_out)
    for op, a, b in reversed(instructions):
        if op == 0x02:
            # mba_add(x, b) == (x + b) mod 256 -> 逆变换减 b
            r[a] = (r[a] - b) & 0xFF
        elif op == 0x03:
            # mba_xor(x, b) == x ^ b -> 逆变换异或 b
            r[a] = (r[a] ^ b) & 0xFF
        elif op == 0x04:
            # ROL8(x, s) -> 逆变换 ROR8(x, s)
            s = b & 7
            if s:
                r[a] = ((r[a] >> s) | ((r[a] << (8 - s)) & 0xFF)) & 0xFF
        elif op == 0x05:
            # r[a] = (r[a] + r[b]) mod 256 (此处 a != b) -> 逆变换减 r[b]
            r[a] = (r[a] - r[b & 3]) & 0xFF
        elif op == 0x06:
            # r[a] = r[a] ^ r[b] (此处 a != b) -> 逆变换异或 r[b]
            r[a] = (r[a] ^ r[b & 3]) & 0xFF
        else:
            raise ValueError(f"non-invertible or unknown opcode: {op:#x}")
    return bytes(r)


class TestRealisticBenchmarks(unittest.TestCase):
    """覆盖 Web 真实多接口靶标、Pwn 真编译 ELF 保护矩阵与 VM+MBA 原生逆向靶标。"""

    def test_web_service_vulnerabilities_and_fixed_invariants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "exports"
            (root / "t_alpha").mkdir(parents=True)
            (root / "t_beta").mkdir(parents=True)

            # 1. 验证漏洞版三类复合业务缺陷均可稳定复现
            vuln = web_service.VulnerableOrderService("demo-secret", root)
            vuln.create_order("t_alpha", "o1", [("itemA", 800, 1)], coupon_code="VIP500")
            sig1 = vuln.sign_callback("o1", "paid")
            # 漏洞 3a：篡改 paid_cents=1 仍通过验签
            vuln.pay_callback("o1", "paid", 1, sig1)
            self.assertEqual(vuln.orders["o1"].status, "paid")
            self.assertEqual(vuln.wallet["t_alpha"], 999)
            # 漏洞 1：已支付订单被取消且一次性券 VIP500 重新变为可用
            vuln.cancel_order("t_alpha", "o1")
            self.assertFalse(vuln.coupons["VIP500"]["used"])
            # 漏洞 2a（IDOR）与 2b（路径穿越）
            leaked = vuln.get_invoice("t_beta", "t_alpha", "o1")
            self.assertEqual(leaked["tenant_id"], "t_alpha")
            trav = vuln.export_receipt_path("t_beta", "../t_alpha/secret.csv").resolve()
            self.assertTrue(str(trav).startswith(str((root / "t_alpha").resolve())))
            # 漏洞 3b：负数量拉低总价
            o_neg = vuln.create_order("t_beta", "o2", [("high", 500, 1), ("neg", 499, -1)])
            self.assertEqual(o_neg["payable"], 1)

            # 2. 验证修复版全部拦截并保持正常交易流顺畅
            fixed = web_service.FixedOrderService("demo-secret", root)
            with self.assertRaises(ValueError):
                fixed.create_order("t_beta", "o_bad", [("high", 500, 1), ("neg", 499, -1)])

            res = fixed.create_order("t_alpha", "o1", [("itemA", 800, 1)], coupon_code="VIP500")
            self.assertEqual(res["payable"], 300)
            bad_sig = fixed.sign_callback("o1", "paid", 1)
            with self.assertRaises(ValueError):
                fixed.pay_callback("o1", "paid", 1, bad_sig)
            good_sig = fixed.sign_callback("o1", "paid", 300)
            fixed.pay_callback("o1", "paid", 300, good_sig)
            self.assertEqual(fixed.wallet["t_alpha"], 700)
            # 终态已支付订单禁止取消
            with self.assertRaises(ValueError):
                fixed.cancel_order("t_alpha", "o1")
            self.assertTrue(fixed.coupons["VIP500"]["used"])
            # 禁止跨租户 IDOR 与路径穿越
            with self.assertRaises(PermissionError):
                fixed.get_invoice("t_beta", "t_alpha", "o1")
            with self.assertRaises(PermissionError):
                fixed.export_receipt_path("t_beta", "../t_alpha/secret.csv")
            ok_path = fixed.export_receipt_path("t_alpha", "o1.csv")
            self.assertEqual(ok_path.parent, (root / "t_alpha").resolve())

    @unittest.skipUnless(
        sys.platform.startswith("linux") and shutil.which("cc") and shutil.which("objdump"),
        "需要 Linux 环境及 cc + objdump 工具链以实测真实 ELF 编译与静态体检",
    )
    def test_pwn_compiled_elfs_and_binary_triage_verification(self) -> None:
        """在 Linux 上实际编译两套不同保护配置的 Pwn 审计 ELF，验证 binary_triage 精准识别保护位与真实符号。"""
        cc = shutil.which("cc")
        pwn_dir = REALISTIC_DIR / "pwn_targets"
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # 1. 全保护配置（PIE + Canary + NX + Full RELRO），显式关闭 FORTIFY 保证跨发行版符号名确定
            hardened_bin = t / "stack_audit"
            subprocess.run(
                [
                    cc, "-std=c11", "-O1", "-U_FORTIFY_SOURCE", "-Wall", "-Wextra", "-Werror",
                    "-fstack-protector-all", "-fPIE", "-pie",
                    "-Wl,-z,relro,-z,now", "-Wl,-z,noexecstack",
                    str(pwn_dir / "stack_audit.c"), "-o", str(hardened_bin),
                ],
                check=True, timeout=60,
            )
            run1 = subprocess.check_output([str(hardened_bin)], text=True, timeout=10)
            self.assertIn("audit-stack-sample", run1)

            rep1 = binary_triage.triage_binary(hardened_bin)
            self.assertTrue(rep1["is_elf"])
            self.assertEqual(rep1["elf"]["bits"], 64)
            self.assertTrue(rep1["elf"]["mitigations"]["PIE"])
            self.assertTrue(rep1["elf"]["mitigations"]["NX"])
            self.assertEqual(rep1["elf"]["mitigations"]["RELRO"], "Full RELRO")
            self.assertTrue(rep1["elf"]["mitigations"]["Canary_verified_symbol"])
            self.assertIn("__stack_chk_fail", rep1["interesting_symbols"])
            self.assertIn("printf", rep1["interesting_symbols"])

            # 1b. 开启 _FORTIFY_SOURCE=2 对照：即使 printf 替换为 __printf_chk，保护位与 Canary 符号仍精准识别
            fortified_bin = t / "stack_audit_fortified"
            subprocess.run(
                [
                    cc, "-std=c11", "-O1", "-D_FORTIFY_SOURCE=2", "-Wall", "-Wextra", "-Werror",
                    "-fstack-protector-all", "-fPIE", "-pie",
                    "-Wl,-z,relro,-z,now", "-Wl,-z,noexecstack",
                    str(pwn_dir / "stack_audit.c"), "-o", str(fortified_bin),
                ],
                check=True, timeout=60,
            )
            rep1f = binary_triage.triage_binary(fortified_bin)
            self.assertTrue(rep1f["elf"]["mitigations"]["PIE"])
            self.assertEqual(rep1f["elf"]["mitigations"]["RELRO"], "Full RELRO")
            self.assertTrue(rep1f["elf"]["mitigations"]["Canary_verified_symbol"])
            self.assertIn("__stack_chk_fail", rep1f["interesting_symbols"])

            # 2. 弱保护对照配置（No-PIE + Partial RELRO + 堆符号 malloc/free）
            heap_bin = t / "heap_menu_audit"
            subprocess.run(
                [
                    cc, "-std=c11", "-O1", "-U_FORTIFY_SOURCE", "-Wall", "-Wextra", "-Werror",
                    "-fno-stack-protector", "-fno-pie", "-no-pie",
                    "-Wl,-z,relro,-z,lazy", "-Wl,-z,noexecstack",
                    str(pwn_dir / "heap_menu_audit.c"), "-o", str(heap_bin),
                ],
                check=True, timeout=60,
            )
            run2 = subprocess.check_output([str(heap_bin)], text=True, timeout=10)
            self.assertIn("heap-lifecycle-ok", run2)

            rep2 = binary_triage.triage_binary(heap_bin)
            self.assertTrue(rep2["is_elf"])
            self.assertFalse(rep2["elf"]["mitigations"]["PIE"])
            self.assertTrue(rep2["elf"]["mitigations"]["NX"])
            self.assertEqual(rep2["elf"]["mitigations"]["RELRO"], "Partial RELRO")
            self.assertIn("malloc", rep2["interesting_symbols"])
            self.assertIn("free", rep2["interesting_symbols"])

    @unittest.skipUnless(
        sys.platform.startswith("linux") and shutil.which("cc") and shutil.which("objdump"),
        "需要 Linux 环境及 cc + objdump 工具链以实测自定义 VM+MBA 原生逆向靶标",
    )
    def test_re_custom_vm_mba_compiled_elf_static_inversion(self) -> None:
        """在 Linux 上编译自定义字节码 VM + MBA 混淆 ELF，从二进制定位字节码、静态逆推输入并正向验算。"""
        cc = shutil.which("cc")
        vm_src = REALISTIC_DIR / "re_vm" / "mba_vm.c"
        with tempfile.TemporaryDirectory() as tmp:
            vm_bin = Path(tmp) / "mba_vm"
            subprocess.run(
                [cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", str(vm_src), "-o", str(vm_bin)],
                check=True, timeout=60,
            )
            raw_elf = vm_bin.read_bytes()
            self.assertTrue(raw_elf.startswith(b"\x7fELF"))
            # 确认 VM 字节码完整落盘在 ELF 只读段内，可静态提取
            idx = raw_elf.find(VM_PROGRAM_BYTES)
            self.assertNotEqual(idx, -1, "VM bytecode not found in compiled ELF")
            extracted = raw_elf[idx : idx + len(VM_PROGRAM_BYTES)]

            # 对默认输入 "CTF!" 与一组随机测试输入做双方向验算
            for sample in (b"CTF!", b"\x00\xff\x13\x37", b"PWN!"):
                out_hex = subprocess.check_output(
                    [str(vm_bin)] + [str(b) for b in sample],
                    text=True, timeout=10,
                ).strip()
                recovered = _invert_mba_vm(extracted, bytes.fromhex(out_hex))
                self.assertEqual(recovered, sample)


if __name__ == "__main__":
    unittest.main(verbosity=2)
