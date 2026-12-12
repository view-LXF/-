# CTF Reverse — 大型多模块原生程序分析与批量还原（Large Native Binaries）

面对由多个编译单元链接、包含数百上千个阶段函数或大型函数指针表/跳转表的原生 ELF/PE 二进制，手工逐个函数点击反编译既低效又容易漏掉调用顺序细节。正确策略是：**先画顶层调用图与分派器，再把重复结构抽象成脚本批量解析，最后用样本输入做多检查点正向核验**。

---

## 1. 顶层边界定位与静态库去噪（Call-Graph Triage & Noise Reduction）

拿到数十 KB 至数 MB 的原生二进制后，避免陷入 libc / C++ STL / runtime 样板代码：

1. **只读结构盘点**：先运行 `ctf_cli.py elf <bin>` 或 `readelf -h -S -s <bin>`，区分真实符号表（`.symtab`/`.dynsym`）、只读数据段（`.rodata`）、数据段（`.data`）和代码段（`.text`）。
2. **从入口定位主驱动链**：从 `main`（或 `__libc_start_main` 的第一个参数）出发，先只读顶层 3～5 个核心控制函数（初始化 `start`、主循环/分派器 `block`、收尾 `finish`），不要第一时间钻进叶子函数。
3. **识别大型只读分派表**：在 `.rodata` / `.data.rel.ro` 中留意连续的函数指针数组（如 `call *0x406020(,%rax,8)` 或 PIE 下的 `lea table(%rip), %rbx; call *(%rbx,%rax,8)`），这往往意味着程序由少量骨架代码驱动大批同构阶段函数。
4. **静态链接与 Strip 去噪**：
   - 未 strip 时可直接借助符号名筛选用户翻译单元区间；
   - 已 strip 时，在 Ghidra/IDA 中先匹配标准库函数（FLIRT / Function ID），再通过交叉引用（Xref）找到引用固定表地址或关键常量池的少量核心函数。

---

## 2. 非连续分派索引与函数指针表还原（Indirect Dispatch & Table Indexing）

多模块原生样本常见“表里有 1024 个函数，但调用顺序不是 `0, 1, 2, ...`”的设计，直接按表顺序执行会全部算错。还原分派器必须核对四件事：

1. **表基址与元素宽度**：确认索引缩放比例（64 位指针为 `*8`，32 位指针或相对偏移表为 `*4`）。
2. **索引变换公式**：核对循环变量如何映射到表下标——例如：
   - 步长同余：`k = base + ((j * 73 + 11) % 256)`；
   - 在编译优化（`-O2`）下，编译器常将 `(j * 73 + 11) % 256` 强度削减为从 `0x0b` 开始每次加 `0x49`、仅取低 8 位 `movzbl %bl, %eax` 直到 `0x490b`（256 次迭代）！阅读汇编时不要把步进寄存器当成原始计数 `j`。
3. **跨翻译单元边界**：检查循环外层是否按块偏移 `index << 8`（即 `256 * index`）切片访问同一张全局指针表。
4. **表项真实地址核对**：从 `.rodata`/`.data.rel.ro` 的原始字节中按端序解出全部指针条目，映射回对应函数地址，绝不凭符号名编号想当然假设 `stages[i] == stage_i`（因为链接器或初始化顺序可能重排）。

---

## 3. 编译器优化等价形式识别（Compiler Optimization Equivalences）

在 `-O2`/`-O3` 优化下，源码里统一的算术公式会被 GCC/Clang 按常量特征改写成多种等价汇编形态。编写批量解析脚本时，必须覆盖所有等价变换，而不能假设每条函数只有单一指令模板：

| 原始 C 运算 | 常见 `-O2` 等价汇编形态（x86-64） | 批量静态还原要点 |
| :--- | :--- | :--- |
| `(x + a) * b` | 先展开为 `x * b + (a * b mod 2^32)`，因此出现 `imul $b, %edi, %eax` 紧跟 `add $c, %eax` 或 `sub $(-c), %eax` | **乘法与加法顺序可被编译器重排！** 必须按实际指令顺序模拟，不要硬套源码 `(x + a) * b` 顺序 |
| `x * const` | 除 `imul` 外，特殊常量（如 `65537 = 2^16 + 1`）会被改写为 `shl $0x10` + `add` 或 `lea` 组合 | 针对通用批量提取，优先用指令级模拟或微仿真（如 Unicorn / 精简寄存器解释器）替代脆弱正则 |
| `add $c, %eax` | 当 `c` 高位为 1 且取负后更短或符号扩展更省字节时，编译器会改写为 `sub $d, %eax`（等价 `add (-d) mod 2^32`） | `add imm` 与 `sub imm` 统一按 32 位无符号模加处理 |
| `(x << r) \| (x >> (32-r))` | `r <= 16` 常编为 `rol $r, %eax`；`r > 16` 常编为 `ror $(32-r), %eax`；`r == 1` 可能省略立即数写作 `rol %eax` | 统一映射到 32 位循环左移 `rol32` / 右移 `ror32` |

---

## 4. 静态批处理提取与多检查点交叉验证（Batch Extraction & Checkpoint Verification）

面对几百上千个阶段函数，完整静态还原流程应遵循“**先拿已知样本对齐全部检查点，再代入目标输入求解**”的纪律：

1. **优先基于 `objdump -d -s` 或反编译脚本提取**：只读解析反汇编文本与段原始字节，无需直接执行未知二进制文件。
2. **用精简指令求值器代替手抄常数**：对每个同构函数块（如 `<stage_0>:` 到 `<stage_1023>:`）解析实际指令流，并结合 `.rodata` 表项地址建立 `index -> fn` 映射。
3. **多检查点逐段核对（Multi-Checkpoint Verification）**：
   - 若题目或样例给出示例输入（如 `sample = 42`）在 `start`、每个 `block` 后及 `finish` 的多个中间检查点值，**务必逐一比对全部检查点**；
   - 只要第 1 个检查点吻合而第 2 个检查点偏差，立刻说明问题在对应 `block` 的分派索引或该区间内某几个 `stage_k` 的指令解析（例如漏处理了 `sub` 或 `lea`），可立即二分定位到单个函数，而不是等到跑完最后一步一头雾水。
4. **独立复算与边界确认**：所有检查点 100% 与示例一致后，再代入真实目标 `input` 计算完整输出序列。

```python
import re

MASK32 = 0xFFFFFFFF

def eval_linear_stage(asm_lines, x: int) -> int:
    """示例：对单参数 32 位纯算术阶段函数做精简指令级求值（支持 imul/add/sub/rol/ror/shl/shr/xor）。"""
    regs = {"edi": x & MASK32, "eax": 0, "edx": 0}
    for line in asm_lines:
        # 去掉地址和机器码列，仅保留指令助记符与操作数
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        inst = parts[2].strip()
        if inst.startswith("ret"):
            break
        if inst.startswith(("nop", "endbr")):
            continue
        m = re.match(r"imul\s+\$0x([0-9a-f]+),%e(di|ax|dx),%e(di|ax|dx)", inst)
        if m:
            regs["e" + m.group(3)] = (regs["e" + m.group(2)] * int(m.group(1), 16)) & MASK32
            continue
        m = re.match(r"(add|sub|xor)\s+\$0x([0-9a-f]+),%e(di|ax|dx)", inst)
        if m:
            op, imm, dst = m.group(1), int(m.group(2), 16), "e" + m.group(3)
            if op == "add":
                regs[dst] = (regs[dst] + imm) & MASK32
            elif op == "sub":
                regs[dst] = (regs[dst] - imm) & MASK32
            else:
                regs[dst] = (regs[dst] ^ imm) & MASK32
            continue
        m = re.match(r"(rol|ror)\s+(?:\$0x([0-9a-f]+),)?%e(di|ax|dx)", inst)
        if m:
            op, shift, dst = m.group(1), int(m.group(2) or "1", 16) & 31, "e" + m.group(3)
            v = regs[dst]
            regs[dst] = (((v << shift) | (v >> (32 - shift))) if op == "rol" else ((v >> shift) | (v << (32 - shift)))) & MASK32
            continue
        raise ValueError(f"unsupported instruction in linear stage: {inst}")
    return regs["eax"]
```

> 若阶段函数中出现 `lea`、`mov`、复杂位运算或跨段查表，可进一步将求值器扩展为小型寄存器虚拟机，或在隔离离线环境中使用 Unicorn 按函数地址静态仿真单步代码片段，同样能避免直接运行完整未知可执行文件。
