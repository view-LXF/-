"""Build a fixed-input native exercise from our own C sources, never from submissions."""
from pathlib import Path
import shutil
import subprocess
import tempfile

SOURCE = Path(__file__).resolve().parent / "native"
MASK = 0xffffffff


def parameters(seed, k):
    a = ((seed ^ 0x32cfa81) + k * 0x9e3779b9) & MASK
    b = ((k + 17) * 107 + (seed & 255)) | 1
    return a, b, 1 + (k * 7 + seed) % 31


def reference(seed, value):
    x = ((value ^ 0x13baf21d) * 7919) & MASK
    states = [x]
    for i in range(4):
        for j in range(256):
            k = 256 * i + (73 * j + 11) % 256
            a, b, r = parameters(seed, k)
            y = ((x + a) * b) & MASK
            x = ((y << r) | (y >> (32 - r))) & MASK
        states.append(x)
    y = ((x ^ (x >> 13)) * 65537) & MASK
    return states + [y ^ (y >> 9)]


def translation_unit(seed):
    lines = ['#include "loom.h"']
    for k in range(1024):
        a, b, r = parameters(seed, k)
        lines += [
            f"static uint32_t stage_{k}(uint32_t x) {{",
            f"    x = (x + {a}u) * {b}u;",
            f"    return (x << {r}) | (x >> {32-r});",
            "}",
        ]
    lines.append("const step_fn stages[1024] = {")
    lines.extend(f"    stage_{i}," for i in range(1024))
    lines.append("};")
    return "\n".join(lines) + "\n"


def native_case(seed):
    value = seed ^ 0xb06d7a2f
    return (
        {"task": "分析 loom（Linux ELF）或 loom.txt。示例输入 42，按 main 的调用顺序，"
                 "换为 input 后给出 start、连续四次 block、finish 的 6 个无符号十进制值组成的数组。"
                 "无需运行附件，注意表项的实际访问顺序。",
         "sample": reference(seed, 42), "input": value},
        reference(seed, value))


def build_native(seed):
    compiler, dumper = shutil.which("cc"), shutil.which("objdump")
    if not compiler or not dumper:
        raise RuntimeError("native mode needs a Linux C compiler (cc) and objdump")
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / "stages.c").write_text(translation_unit(seed), encoding="ascii")
        command = [compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                   "-fno-pie", "-no-pie", "-I", str(SOURCE), str(SOURCE / "main.c"),
                   str(SOURCE / "pipeline.c"), "stages.c"]
        for name, value in (("loom", 42), ("check", native_case(seed)[0]["input"])):
            subprocess.run(command + [f"-DSAMPLE={value}u", "-o", name],
                           cwd=tmp, check=True, timeout=120)
            out = subprocess.check_output([str(folder / name)], timeout=10, cwd=tmp)
            if list(map(int, out.split())) != reference(seed, value):
                raise ValueError("C and Python disagree at a native checkpoint")
        data = (folder / "loom").read_bytes()
        listing = subprocess.check_output([dumper, "-d", "-s", "loom"], cwd=tmp, timeout=30)
        if not data.startswith(b"\x7fELF") or b"<stage_1023>:" not in listing:
            raise ValueError("expected a Linux ELF and a full symbol listing")
        return {"loom": data, "loom.txt": listing}
