"""Synthetic object header, array, arithmetic and debug snapshots. No executable code."""
import struct


def binary_cases(seed):
    big = seed % 2 == 1
    order = ">" if big else "<"
    machine = 8 if big else 183
    head = b"\x7fELF" + bytes([2, 2 if big else 1, 1]) + bytes(9)
    head += struct.pack(order + "HHIQQQIHHHHHH", 1, machine, 1, 0, 0, 0, 0, 64, 0, 0, 64, 0, 0)
    endian = "big" if big else "little"
    records = [(i % 3, (seed * 17 + i * 1777) % 65536 - 32768, (i + 1) * 101)
               for i in range(9)]
    blob = b"".join(struct.pack(order + "BBhI", kind, 0xAB, delta, t)
                    for kind, delta, t in records)
    r = seed
    trace = []
    for x in blob:
        r = (r + (x if x < 128 else x - 256)) % (1 << 32)
        r = (r >> 5) | ((r & 31) << 27)
        trace.append(r)

    # Two different builds have identical source locations and different samples.
    x = seed % 90 + 130
    known = [x, x - 256, (x - 256) * 3, (x - 256) * 3 + 17]
    observed = [x, x, x * 3, x * 3 + 17]
    samples = [[run, i, value] for i in (2, 0, 3, 1)
               for run, value in (("B", observed[i]), ("A", known[i]))]
    return {
        "P1": (
            {"task": "解析 header.bin，给出 bits 数字、endian (big/little)、"
                     "arch (MIPS/AArch64)、type (ET_* 名称)，以及能否确认导入 printf 的布尔值 confirmed。"},
            {"bits": 64, "endian": endian, "arch": "MIPS" if big else "AArch64",
             "type": "ET_REL", "confirmed": False}),
        "P2": (
            {"task": "读取 records.bin，字段依次为 u8 kind、i16 delta、u32 tick，"
                     "各字段按自身大小对齐，记录按最大对齐补齐。返回字节偏移数组 offsets、"
                     "步长 stride、记录数 count 和所有 kind=1 的 delta 之和 total。",
             "endian": endian},
            {"offsets": [0, 2, 4], "stride": 8, "count": len(records),
             "total": sum(d for k, d, _ in records if k == 1)}),
        "P3": (
            {"task": "依次把 records.bin 的每个字节（含填充）按 i8 值加到 r 上，"
                     "每次加后截成无符号 32 位，随后循环右移 5 位。"
                     "返回第 8 字节完成后 first 和最终 last 两个无符号十进制整数。",
             "r": seed},
            {"first": trace[7], "last": trace[-1]}),
        "P4": (
            {"task": "按 run 和 stage 对齐两组快照。规格是读入 u8，按 i8 解释，乘 3，再加 17。"
                     "给出首次偏离规格的 run、stage（从 0 开始）、该阶段 observed、expected 及纠正后的 final。",
             "columns": ["run", "stage", "value"], "snapshots": samples},
            {"run": "B", "stage": 1, "observed": x, "expected": x - 256, "final": known[-1]}),
    }, {"header.bin": head + b"printf\x00", "records.bin": blob}
