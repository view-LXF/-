#!/usr/bin/env python3
"""三轨离线专项实验（Web / Pwn / 原生逆向）与新增知识库专题的端到端自动化测试。"""
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

LABS_DIR = Path(__file__).resolve().parent
REPO_ROOT = LABS_DIR.parent.parent
TOOLKIT_DIR = REPO_ROOT / "ctf-toolkit"
LAB_CLI = LABS_DIR / "lab.py"

sys.path.insert(0, str(LABS_DIR))
sys.path.insert(0, str(TOOLKIT_DIR))

import business  # noqa: E402
import kb_search  # noqa: E402
import lab  # noqa: E402
import weave  # noqa: E402

MASK32 = 0xFFFFFFFF


def _solve_w1(q: dict) -> dict:
    """独立求解 W1：按 seq 重放库存状态机并记住失败的 operation_id。"""
    stock = q["stock"]
    seen, held, paid = set(), {}, {}
    for seq, op_id, action, order, qty in sorted(q["events"], key=lambda row: row[0]):
        if op_id in seen:
            continue
        seen.add(op_id)
        if action == "hold" and qty <= stock and order not in held and order not in paid:
            held[order] = qty
            stock -= qty
        elif action == "pay" and order in held:
            paid[order] = held.pop(order)
        elif action == "expire" and order in held:
            stock += held.pop(order)
    return {"free": stock, "held": held, "paid": paid}


def _solve_w2(q: dict) -> dict:
    """独立求解 W2：最大余额法分摊整单券并按请求 ID 与订单行双重防重退款。"""
    prices = q["prices"]
    coupon = q["coupon"]
    total = sum(prices)
    shares = [(p * coupon) // total for p in prices]
    remainders = [(-(p * coupon % total), i) for i, p in enumerate(prices)]
    for _, idx in sorted(remainders)[: coupon - sum(shares)]:
        shares[idx] += 1
    net = [p - s for p, s in zip(prices, shares)]
    seen_req, refunded_lines, refunds = set(), set(), []
    for req_id, line in q["requests_id_and_zero_based_line"]:
        if req_id in seen_req or line in refunded_lines:
            refunds.append(0)
        else:
            refunds.append(net[line])
            refunded_lines.add(line)
        seen_req.add(req_id)
    return {"net": net, "refunds": refunds, "kept": sum(net) - sum(refunds)}


def _solve_w3(q: dict) -> dict:
    """独立求解 W3：严格更新版本快照投影（null 删除值但保留版本）。"""
    versions, values, history = {}, {}, []
    for key, ver, val in q["events"]:
        if key not in versions or ver > versions[key]:
            versions[key] = ver
            if val is None:
                values.pop(key, None)
            else:
                values[key] = val
        history.append(sum(values.values()))
    return {"values": values, "versions": versions, "history": history}


def _solve_w4(q: dict) -> dict:
    """独立求解 W4：按提交原子性计算读模型、主库及按提交顺序排列的待追平事务。"""
    staged = {}
    cache = list(q["initial"])
    primary = list(q["initial"])
    replay = []
    for seq, tx, kind, delta in sorted(q["log"], key=lambda row: row[0]):
        if kind == "A":
            staged.setdefault(tx, [0, 0])[0] += delta
        elif kind == "B":
            staged.setdefault(tx, [0, 0])[1] += delta
        elif kind == "abort":
            staged.pop(tx, None)
        elif kind == "commit":
            da, db = staged.pop(tx, [0, 0])
            primary[0] += da
            primary[1] += db
            if seq <= q["cache_seq"]:
                cache[0] += da
                cache[1] += db
            else:
                replay.append(tx)
    return {"cache": cache, "primary": primary, "replay": replay}


def _solve_p1(header_bytes: bytes) -> dict:
    """独立只读解析 header.bin，严格区分 ELF 符号表与末尾纯文本。"""
    if header_bytes[:4] != b"\x7fELF":
        raise ValueError("header.bin is not an ELF file")
    bits = 32 if header_bytes[4] == 1 else 64
    endian = "little" if header_bytes[5] == 1 else "big"
    order = "<" if endian == "little" else ">"
    e_type, e_machine = struct.unpack_from(order + "HH", header_bytes, 16)
    e_shoff = struct.unpack_from(order + "Q", header_bytes, 40)[0]
    e_shnum = struct.unpack_from(order + "H", header_bytes, 60)[0]
    type_map = {1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}
    arch_map = {8: "MIPS", 183: "AArch64"}
    return {
        "bits": bits,
        "endian": endian,
        "arch": arch_map[e_machine],
        "type": type_map[e_type],
        "confirmed": bool(e_shoff and e_shnum),
    }


def _solve_p2(q: dict, rec_bytes: bytes) -> dict:
    """独立按自然对齐解析 records.bin。"""
    order = ">" if q["endian"] == "big" else "<"
    offsets = [0, 2, 4]
    stride = 8
    count = len(rec_bytes) // stride
    total = 0
    for i in range(count):
        base = i * stride
        kind = rec_bytes[base + offsets[0]]
        delta = struct.unpack_from(order + "h", rec_bytes, base + offsets[1])[0]
        if kind == 1:
            total += delta
    return {"offsets": offsets, "stride": stride, "count": count, "total": total}


def _solve_p3(q: dict, rec_bytes: bytes) -> dict:
    """独立逐字节（含填充）做有符号 8 位累加与 32 位循环右移 5 位。"""
    r = q["r"] & MASK32
    first = None
    for idx, b in enumerate(rec_bytes, 1):
        signed_b = b - 256 if b >= 128 else b
        r = (r + signed_b) & MASK32
        r = ((r >> 5) | ((r & 31) << 27)) & MASK32
        if idx == 8:
            first = r
    return {"first": first, "last": r}


def _solve_p4(q: dict) -> dict:
    """独立对齐两组调试快照并定位首次偏离规格的 run 与 stage。"""
    grouped = {}
    for run, stage, val in q["snapshots"]:
        grouped.setdefault(run, {})[stage] = val
    for run, stages in sorted(grouped.items()):
        u8 = stages[0]
        i8 = u8 - 256 if u8 >= 128 else u8
        spec = [u8, i8, i8 * 3, i8 * 3 + 17]
        for idx, exp in enumerate(spec):
            if stages[idx] != exp:
                return {
                    "run": run,
                    "stage": idx,
                    "observed": stages[idx],
                    "expected": exp,
                    "final": spec[-1],
                }
    raise AssertionError("no divergence found")


def _solve_r1(q: dict) -> dict:
    """独立逆推 R1 的 5 轮字节变换，返回初始 input 与第 1 轮后 first。"""
    cur = list(bytes.fromhex(q["output"]))
    after_round_0 = None
    for r in range(4, -1, -1):
        if r == 0:
            after_round_0 = bytes(cur).hex()
        prev_t = 29 + r
        old = [0] * 8
        for i in range(8):
            t_i = cur[(5 * i + r) % 8]
            old[i] = (t_i - 7 * prev_t - i) % 256
            prev_t = t_i
        cur = old
    return {"input": bytes(cur).hex(), "first": after_round_0}


def _norm_reg(token: str) -> str:
    """将常见 x86-64 8/16/32/64 位通用寄存器名归一化到 32 位槽名。"""
    t = token.strip().lstrip("%").lower()
    short_map = {
        "al": "eax", "ax": "eax", "bl": "ebx", "bx": "ebx",
        "cl": "ecx", "cx": "ecx", "dl": "edx", "dx": "edx",
        "sil": "esi", "si": "esi", "dil": "edi", "di": "edi",
        "bpl": "ebp", "bp": "ebp", "spl": "esp", "sp": "esp",
    }
    if t in short_map:
        return short_map[t]
    if t.startswith("r") and len(t) == 3 and t[1:] in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp"):
        return "e" + t[1:]
    if t.startswith("r") and t[-1:] in ("d", "w", "b") and t[1:-1].isdigit():
        return t[:-1]
    return t


def _parse_int(token: str) -> int:
    s = token.strip().lstrip("$")
    return int(s, 0) & MASK32


_X86_PREFIXES = {
    "rep", "repz", "repe", "repne", "repnz", "bnd", "notrack",
    "data16", "addr32", "lock", "cs", "ds", "es", "fs", "gs", "ss",
}


def _eval_x86_32_func(asm_lines: list, arg0: int) -> int:
    """稳健 x86-64 32 位纯算术反汇编求值器，兼容 GCC/Clang 各优化档位与 BMI2 指令。"""
    regs = {
        "eax": 0, "ebx": 0, "ecx": 0, "edx": 0,
        "esi": 0, "edi": arg0 & MASK32, "ebp": 0, "esp": 0,
        "r8": 0, "r9": 0, "r10": 0, "r11": 0,
        "r12": 0, "r13": 0, "r14": 0, "r15": 0,
    }

    def read_op(op: str) -> int:
        op = op.strip()
        if op.startswith("$"):
            return _parse_int(op)
        return regs[_norm_reg(op)]

    for raw in asm_lines:
        parts = raw.split("\t")
        if len(parts) < 3:
            continue
        inst = re.sub(r"\s*<[^>]+>\s*$", "", parts[2].split("#", 1)[0]).strip()
        while inst:
            head = inst.split(None, 1)
            if head[0] in _X86_PREFIXES or head[0].startswith("rex"):
                inst = head[1].strip() if len(head) > 1 else ""
            else:
                break
        if not inst or inst.startswith(("nop", "endbr")) or re.match(r"^xchg\s+%ax,\s*%ax$", inst):
            continue
        if inst.startswith("ret"):
            break
        m = re.match(r"^([a-z0-9]+)(?:\s+(.*))?$", inst)
        if not m:
            raise ValueError(f"unparsed asm line: {inst}\n" + "\n".join(asm_lines[:12]))
        mnem, ops_str = m.group(1), (m.group(2) or "").strip()

        if mnem in ("lea", "leal", "leaq"):
            # 处理如 lea 0x10(%rax,%rdi,2),%eax、lea -0x123(%rax),%eax、lea (,%rdi,4),%edx
            m_lea = re.match(r"^([^,(]*)\(([^)]+)\)\s*,\s*(%\w+)$", ops_str)
            if not m_lea:
                raise ValueError(f"unsupported lea: {inst}\n" + "\n".join(asm_lines[:12]))
            disp = int(m_lea.group(1), 0) if m_lea.group(1).strip() else 0
            mem_parts = [p.strip() for p in m_lea.group(2).split(",")]
            val = disp
            if len(mem_parts) >= 1 and mem_parts[0]:
                val += regs[_norm_reg(mem_parts[0])]
            if len(mem_parts) >= 2 and mem_parts[1]:
                scale = int(mem_parts[2], 0) if len(mem_parts) >= 3 and mem_parts[2] else 1
                val += regs[_norm_reg(mem_parts[1])] * scale
            regs[_norm_reg(m_lea.group(3))] = val & MASK32
            continue

        ops = [o.strip() for o in ops_str.split(",")] if ops_str else []
        if mnem in ("mov", "movl", "movq", "movabs", "movslq"):
            regs[_norm_reg(ops[1])] = read_op(ops[0]) & MASK32
        elif mnem in ("movzbl", "movzbq"):
            regs[_norm_reg(ops[1])] = read_op(ops[0]) & 0xFF
        elif mnem in ("movzwl", "movzwq"):
            regs[_norm_reg(ops[1])] = read_op(ops[0]) & 0xFFFF
        elif mnem in ("movsbl", "movsbq"):
            v = read_op(ops[0]) & 0xFF
            regs[_norm_reg(ops[1])] = (v - 256 if v >= 128 else v) & MASK32
        elif mnem in ("movswl", "movswq"):
            v = read_op(ops[0]) & 0xFFFF
            regs[_norm_reg(ops[1])] = (v - 65536 if v >= 32768 else v) & MASK32
        elif mnem in ("cltq", "cdqe"):
            continue
        elif mnem in ("xchg", "xchgl", "xchgq"):
            r1, r2 = _norm_reg(ops[0]), _norm_reg(ops[1])
            regs[r1], regs[r2] = regs[r2], regs[r1]
        elif mnem in ("add", "addl", "addq"):
            dst = _norm_reg(ops[1])
            regs[dst] = (regs[dst] + read_op(ops[0])) & MASK32
        elif mnem in ("sub", "subl", "subq"):
            dst = _norm_reg(ops[1])
            regs[dst] = (regs[dst] - read_op(ops[0])) & MASK32
        elif mnem in ("inc", "incl", "incq"):
            dst = _norm_reg(ops[0])
            regs[dst] = (regs[dst] + 1) & MASK32
        elif mnem in ("dec", "decl", "decq"):
            dst = _norm_reg(ops[0])
            regs[dst] = (regs[dst] - 1) & MASK32
        elif mnem in ("xor", "xorl", "xorq"):
            dst = _norm_reg(ops[1])
            regs[dst] = (regs[dst] ^ read_op(ops[0])) & MASK32
        elif mnem in ("and", "andl", "andq"):
            dst = _norm_reg(ops[1])
            regs[dst] = (regs[dst] & read_op(ops[0])) & MASK32
        elif mnem in ("or", "orl", "orq"):
            dst = _norm_reg(ops[1])
            regs[dst] = (regs[dst] | read_op(ops[0])) & MASK32
        elif mnem in ("not", "notl", "notq"):
            dst = _norm_reg(ops[0])
            regs[dst] = (~regs[dst]) & MASK32
        elif mnem in ("neg", "negl", "negq"):
            dst = _norm_reg(ops[0])
            regs[dst] = (-regs[dst]) & MASK32
        elif mnem in ("bswap", "bswapl"):
            dst = _norm_reg(ops[0])
            regs[dst] = int.from_bytes(regs[dst].to_bytes(4, "big"), "little")
        elif mnem in ("imul", "imull", "imulq"):
            if len(ops) == 3:
                regs[_norm_reg(ops[2])] = (read_op(ops[1]) * read_op(ops[0])) & MASK32
            elif len(ops) == 2:
                dst = _norm_reg(ops[1])
                regs[dst] = (regs[dst] * read_op(ops[0])) & MASK32
            else:
                raise ValueError(f"unsupported imul: {inst}\n" + "\n".join(asm_lines[:12]))
        elif mnem in ("shl", "shll", "sal", "sall"):
            shift = (read_op(ops[0]) if len(ops) == 2 else 1) & 31
            dst = _norm_reg(ops[-1])
            regs[dst] = (regs[dst] << shift) & MASK32
        elif mnem in ("shr", "shrl"):
            shift = (read_op(ops[0]) if len(ops) == 2 else 1) & 31
            dst = _norm_reg(ops[-1])
            regs[dst] = (regs[dst] >> shift) & MASK32
        elif mnem in ("sar", "sarl"):
            shift = (read_op(ops[0]) if len(ops) == 2 else 1) & 31
            dst = _norm_reg(ops[-1])
            v = regs[dst]
            sv = v - (1 << 32) if v >= (1 << 31) else v
            regs[dst] = (sv >> shift) & MASK32
        elif mnem in ("rol", "roll"):
            shift = (read_op(ops[0]) if len(ops) == 2 else 1) & 31
            dst = _norm_reg(ops[-1])
            v = regs[dst]
            regs[dst] = ((v << shift) | (v >> (32 - shift))) & MASK32 if shift else v
        elif mnem in ("ror", "rorl"):
            shift = (read_op(ops[0]) if len(ops) == 2 else 1) & 31
            dst = _norm_reg(ops[-1])
            v = regs[dst]
            regs[dst] = ((v >> shift) | (v << (32 - shift))) & MASK32 if shift else v
        elif mnem in ("rorx", "rorxl"):
            shift = read_op(ops[0]) & 31
            v = read_op(ops[1]) & MASK32
            regs[_norm_reg(ops[2])] = ((v >> shift) | (v << (32 - shift))) & MASK32 if shift else v
        elif mnem in ("shlx", "shlxl"):
            shift = read_op(ops[0]) & 31
            regs[_norm_reg(ops[2])] = (read_op(ops[1]) << shift) & MASK32
        elif mnem in ("shrx", "shrxl"):
            shift = read_op(ops[0]) & 31
            regs[_norm_reg(ops[2])] = (read_op(ops[1]) >> shift) & MASK32
        elif mnem in ("shld", "shldl"):
            shift = read_op(ops[0]) & 31
            src = read_op(ops[1]) & MASK32
            dst = _norm_reg(ops[2])
            regs[dst] = (((regs[dst] << shift) | (src >> (32 - shift))) & MASK32) if shift else regs[dst]
        elif mnem in ("shrd", "shrdl"):
            shift = read_op(ops[0]) & 31
            src = read_op(ops[1]) & MASK32
            dst = _norm_reg(ops[2])
            regs[dst] = (((regs[dst] >> shift) | (src << (32 - shift))) & MASK32) if shift else regs[dst]
        else:
            raise ValueError(f"unsupported instruction in static evaluator: {inst}\n" + "\n".join(asm_lines[:12]))
    return regs["eax"]


def _solve_r2_from_listing(q: dict, listing_text: str) -> list:
    """完全离线从 objdump 输出 loom.txt 静态还原全部 1024 个阶段并核对示例检查点，不运行 ELF。"""
    funcs = {}
    cur_name = None
    cur_lines = []
    for line in listing_text.splitlines():
        m_hdr = re.match(r"^[0-9a-f]+\s+<([^>]+)>:$", line)
        if m_hdr:
            if cur_name is not None:
                funcs[cur_name] = cur_lines
            cur_name = m_hdr.group(1)
            cur_lines = []
        elif cur_name is not None:
            if not line.strip():
                funcs[cur_name] = cur_lines
                cur_name = None
                cur_lines = []
            else:
                cur_lines.append(line)
    if cur_name is not None:
        funcs[cur_name] = cur_lines

    if not ("start" in funcs and "finish" in funcs and "stage_1023" in funcs):
        raise ValueError("missing expected symbols in loom.txt")

    def run_pipeline(inp: int) -> list:
        x = _eval_x86_32_func(funcs["start"], inp)
        out = [x]
        for blk in range(4):
            for j in range(256):
                k = 256 * blk + ((j * 73 + 11) % 256)
                x = _eval_x86_32_func(funcs[f"stage_{k}"], x)
            out.append(x)
        out.append(_eval_x86_32_func(funcs["finish"], x))
        return out

    # 先对示例输入 42 的全部 6 个检查点做独立核验
    if run_pipeline(42) != q["sample"]:
        raise ValueError("static disassembly model disagreed with sample=42 checkpoints")
    return run_pipeline(q["input"])


class TestThreeTrackLabs(unittest.TestCase):
    """覆盖三轨盲测生成、独立求解、严格判分契约、Linux 原生样本编译与新增文档验收。"""

    def test_portable_blind_build_independent_solve_and_grade_multi_seed(self) -> None:
        """对奇数（大端 MIPS）和偶数（小端 AArch64）多组种子做端到端盲测求解与判分。"""
        for seed in (0, 1, 2026, 2027, 987654321):
            with self.subTest(seed=seed), tempfile.TemporaryDirectory() as tmp:
                out_dir = Path(tmp) / f"blind_{seed}"
                p_build = subprocess.run(
                    [sys.executable, str(LAB_CLI), "build", str(out_dir), "--seed", str(seed)],
                    capture_output=True, text=True, encoding="utf-8", timeout=30,
                )
                self.assertEqual(p_build.returncode, 0, p_build.stderr)
                questions = json.loads((out_dir / "questions.json").read_text(encoding="utf-8"))
                template = json.loads((out_dir / "response.json").read_text(encoding="utf-8"))
                self.assertEqual(set(questions.keys()), {"W1", "W2", "W3", "W4", "P1", "P2", "P3", "P4", "R1"})
                self.assertEqual(set(template.keys()), set(questions.keys()))
                self.assertTrue(all(v is None for v in template.values()))

                header_bytes = (out_dir / "header.bin").read_bytes()
                rec_bytes = (out_dir / "records.bin").read_bytes()
                answers = {
                    "W1": _solve_w1(questions["W1"]),
                    "W2": _solve_w2(questions["W2"]),
                    "W3": _solve_w3(questions["W3"]),
                    "W4": _solve_w4(questions["W4"]),
                    "P1": _solve_p1(header_bytes),
                    "P2": _solve_p2(questions["P2"], rec_bytes),
                    "P3": _solve_p3(questions["P3"], rec_bytes),
                    "P4": _solve_p4(questions["P4"]),
                    "R1": _solve_r1(questions["R1"]),
                }
                # 库存总量守恒核查
                w1 = answers["W1"]
                self.assertEqual(
                    w1["free"] + sum(w1["held"].values()) + sum(w1["paid"].values()),
                    questions["W1"]["stock"],
                )
                # 优惠分摊守恒核查
                w2 = answers["W2"]
                self.assertEqual(sum(questions["W2"]["prices"]) - sum(w2["net"]), questions["W2"]["coupon"])

                ans_path = Path(tmp) / "answers.json"
                ans_path.write_text(json.dumps(answers, ensure_ascii=False, indent=2), encoding="utf-8")
                p_grade = subprocess.run(
                    [sys.executable, str(LAB_CLI), "grade", str(ans_path), "--seed", str(seed)],
                    capture_output=True, text=True, encoding="utf-8", timeout=30,
                )
                self.assertEqual(p_grade.returncode, 0, p_grade.stdout + p_grade.stderr)
                report = json.loads(p_grade.stdout)
                self.assertEqual(report["correct"], 9)
                self.assertEqual(report["total"], 9)
                self.assertTrue(all(report["cases"].values()))

    def test_w4_read_model_matches_direct_formula(self) -> None:
        """核对 read_model 通用重放函数与直接公式对任意 seed 的 W4 结果一致。"""
        for seed in (0, 1, 2, 5, 2026):
            n = 2 + seed % 6
            _, expected = business.web_cases(seed)["W4"]
            self.assertEqual(expected, {"cache": [20 - n, 10 + n], "primary": [22 - n, 8 + n], "replay": ["t3"]})

    def test_grade_strict_json_types_and_error_contracts(self) -> None:
        """验证判分器严格区分 1/1.0/true，并拒绝重复键、未知题号、越界 seed 和目录覆盖。"""
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # 1. 不允许覆盖已有输出目录
            existing = t / "already_exists"
            existing.mkdir()
            r_dup_dir = subprocess.run(
                [sys.executable, str(LAB_CLI), "build", str(existing)],
                capture_output=True, text=True, encoding="utf-8", timeout=15,
            )
            self.assertEqual(r_dup_dir.returncode, 2)

            # 2. seed 越界拒绝
            r_bad_seed = subprocess.run(
                [sys.executable, str(LAB_CLI), "build", str(t / "x"), "--seed", "-1"],
                capture_output=True, text=True, encoding="utf-8", timeout=15,
            )
            self.assertEqual(r_bad_seed.returncode, 2)

            # 3. 构造正确答案后测试类型区分（1 vs 1.0 vs true）
            tasks, _ = lab.cases(2026, native=False)
            good = {k: exp for k, (_, exp) in tasks.items()}

            float_tampered = json.loads(json.dumps(good))
            float_tampered["P2"]["count"] = float(float_tampered["P2"]["count"])
            p_float = t / "float.json"
            p_float.write_text(json.dumps(float_tampered), encoding="utf-8")
            r_float = subprocess.run(
                [sys.executable, str(LAB_CLI), "grade", str(p_float), "--seed", "2026"],
                capture_output=True, text=True, encoding="utf-8", timeout=15,
            )
            self.assertEqual(r_float.returncode, 1)
            self.assertFalse(json.loads(r_float.stdout)["cases"]["P2"])

            bool_tampered = json.loads(json.dumps(good))
            bool_tampered["P1"]["confirmed"] = 0  # False != 0
            p_bool = t / "bool.json"
            p_bool.write_text(json.dumps(bool_tampered), encoding="utf-8")
            r_bool = subprocess.run(
                [sys.executable, str(LAB_CLI), "grade", str(p_bool), "--seed", "2026"],
                capture_output=True, text=True, encoding="utf-8", timeout=15,
            )
            self.assertEqual(r_bool.returncode, 1)
            self.assertFalse(json.loads(r_bool.stdout)["cases"]["P1"])

            # 4. 重复 JSON 键必须拒绝（退出码 2）
            p_dup_key = t / "dup.json"
            p_dup_key.write_text('{"W1": 1, "W1": 2}', encoding="utf-8")
            r_dup_key = subprocess.run(
                [sys.executable, str(LAB_CLI), "grade", str(p_dup_key), "--seed", "2026"],
                capture_output=True, text=True, encoding="utf-8", timeout=15,
            )
            self.assertEqual(r_dup_key.returncode, 2)

            # 5. 未知题号必须拒绝（退出码 2）
            p_unknown = t / "unknown.json"
            p_unknown.write_text(json.dumps({**good, "Z99": {}}), encoding="utf-8")
            r_unknown = subprocess.run(
                [sys.executable, str(LAB_CLI), "grade", str(p_unknown), "--seed", "2026"],
                capture_output=True, text=True, encoding="utf-8", timeout=15,
            )
            self.assertEqual(r_unknown.returncode, 2)

    @unittest.skipIf(sys.platform.startswith("linux"), "非 Linux 平台明确拒绝 --native 模式")
    def test_native_mode_rejected_on_non_linux(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            r = subprocess.run(
                [sys.executable, str(LAB_CLI), "build", str(Path(tmp) / "nat"), "--native"],
                capture_output=True, text=True, encoding="utf-8", timeout=15,
            )
            self.assertEqual(r.returncode, 2)
            self.assertIn("Linux", r.stderr)

    @unittest.skipUnless(
        sys.platform.startswith("linux") and shutil.which("cc") and shutil.which("objdump"),
        "需要 Linux 环境及 cc + objdump 工具链以实测多模块原生 ELF 构建与静态还原",
    )
    def test_linux_native_build_and_static_disassembly_solve(self) -> None:
        """在 Linux 上实时编译 1024 函数多模块 ELF，验证双构建运行核对并从 loom.txt 纯静态求解拿 10/10。"""
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "native_2026"
            p_build = subprocess.run(
                [sys.executable, str(LAB_CLI), "build", str(out_dir), "--native", "--seed", "2026"],
                capture_output=True, text=True, encoding="utf-8", timeout=120,
            )
            self.assertEqual(p_build.returncode, 0, p_build.stderr)
            self.assertTrue((out_dir / "loom").read_bytes().startswith(b"\x7fELF"))
            listing = (out_dir / "loom.txt").read_text(encoding="utf-8", errors="replace")
            self.assertIn("<stage_0>:", listing)
            self.assertIn("<stage_1023>:", listing)

            questions = json.loads((out_dir / "questions.json").read_text(encoding="utf-8"))
            self.assertIn("R2", questions)
            self.assertEqual(len(questions["R2"]["sample"]), 6)

            # 构建全部 10 题盲测答案（x86_64 上直接通过纯静态反汇编求解 R2，其他架构核对参考实现）
            answers = {
                "W1": _solve_w1(questions["W1"]),
                "W2": _solve_w2(questions["W2"]),
                "W3": _solve_w3(questions["W3"]),
                "W4": _solve_w4(questions["W4"]),
                "P1": _solve_p1((out_dir / "header.bin").read_bytes()),
                "P2": _solve_p2(questions["P2"], (out_dir / "records.bin").read_bytes()),
                "P3": _solve_p3(questions["P3"], (out_dir / "records.bin").read_bytes()),
                "P4": _solve_p4(questions["P4"]),
                "R1": _solve_r1(questions["R1"]),
            }
            if "elf64-x86-64" in listing:
                answers["R2"] = _solve_r2_from_listing(questions["R2"], listing)
            else:
                answers["R2"] = weave.reference(2026, questions["R2"]["input"])

            ans_path = Path(tmp) / "answers_native.json"
            ans_path.write_text(json.dumps(answers, ensure_ascii=False, indent=2), encoding="utf-8")
            p_grade = subprocess.run(
                [sys.executable, str(LAB_CLI), "grade", str(ans_path), "--native", "--seed", "2026"],
                capture_output=True, text=True, encoding="utf-8", timeout=30,
            )
            self.assertEqual(p_grade.returncode, 0, p_grade.stdout + p_grade.stderr)
            report = json.loads(p_grade.stdout)
            self.assertEqual(report["correct"], 10)
            self.assertEqual(report["total"], 10)
            self.assertTrue(all(report["cases"].values()))

    def test_three_track_skill_docs_linked_clean_and_searchable(self) -> None:
        """核对新增 6 篇专题已全部注册进 SKILL.md、无围栏切分异常且可被 kb_search 首条检索命中。"""
        skills = ["ctf-ai-osint", "ctf-crypto", "ctf-forensics", "ctf-misc", "ctf-pwn", "ctf-reverse", "ctf-web"]
        total_docs = 0
        for sk in skills:
            folder = REPO_ROOT / sk
            skill_md = (folder / "SKILL.md").read_text(encoding="utf-8")
            linked = set(re.findall(r"\]\(([A-Za-z0-9._-]+\.md)\)", skill_md))
            actual = {p.name for p in folder.glob("*.md") if p.name != "SKILL.md"}
            self.assertEqual(linked, actual, f"{sk}/SKILL.md 路由链接与实际专题文件不一致")
            total_docs += len(actual)
        self.assertEqual(total_docs, 106)

        expectations = [
            ("幂等键", "ctf-web", "ctf-web/business-logic-and-state.md"),
            ("最大余额法", "ctf-web", "ctf-web/business-logic-and-state.md"),
            ("事务原子可见性", "ctf-web", "ctf-web/business-logic-and-state.md"),
            ("结构体自然对齐", "ctf-pwn", "ctf-pwn/binary-layout-and-debug-diffing.md"),
            ("调试快照差分", "ctf-pwn", "ctf-pwn/binary-layout-and-debug-diffing.md"),
            ("栈帧布局", "ctf-pwn", "ctf-pwn/stack-and-calling-conventions.md"),
            ("格式化字符串", "ctf-pwn", "ctf-pwn/format-string-and-got-audit.md"),
            ("ptmalloc2", "ctf-pwn", "ctf-pwn/glibc-heap-internals.md"),
            ("函数指针表", "ctf-reverse", "ctf-reverse/large-native-binaries.md"),
            ("多检查点交叉验证", "ctf-reverse", "ctf-reverse/large-native-binaries.md"),
        ]
        for query, sk, exp_file in expectations:
            with self.subTest(query=query, skill=sk):
                hits = kb_search.search_kb(query, root=REPO_ROOT, skill=sk, top_k=3)
                self.assertTrue(hits, f"no hits for {query}")
                self.assertEqual(hits[0]["file"], exp_file)


if __name__ == "__main__":
    unittest.main(verbosity=2)
