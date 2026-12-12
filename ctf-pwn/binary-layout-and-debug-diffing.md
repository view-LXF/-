# CTF Pwn — 二进制结构布局、对齐计算与调试快照差分（Binary Layout & Debug Diffing）

在离线二进制分析、跨架构题目分诊以及“本地与远程行为不一致”排障中，准确还原 ELF 元信息、结构体内存对齐、有符号/无符号位宽语义和逐阶段调试快照，是比盲目尝试更可靠的基线方法。

---

## 1. ELF 头部解析与证据分层（ELF Header & Evidence Layering）

分析未知二进制或对象文件时，始终先解析 ELF 文件头（`Elf32_Ehdr` 52 字节 / `Elf64_Ehdr` 64 字节），不要仅靠文件名或可见字符串做判断：

| 偏移（ELF64） | 字段 | 含义与常见取值 |
| :--- | :--- | :--- |
| `0x00..0x03` | `e_ident[0..3]` | 魔数 `\x7fELF` |
| `0x04` | `EI_CLASS` | `1` = 32 位（ELF32），`2` = 64 位（ELF64） |
| `0x05` | `EI_DATA` | `1` = 小端（`little`），`2` = 大端（`big`） |
| `0x10..0x11` | `e_type` | `1` = `ET_REL`（可重定位目标文件），`2` = `ET_EXEC`，`3` = `ET_DYN`（PIE / 共享库），`4` = `ET_CORE` |
| `0x12..0x13` | `e_machine` | `0x03` = x86，`0x08` = MIPS，`0x28` = ARM，`0x3e` = x86-64，`0xb7`（183）= AArch64，`0xf3` = RISC-V |
| `0x28..0x2f` | `e_shoff` | 节表（Section Header Table）文件偏移；为 `0` 时说明不含节表信息 |
| `0x3c..0x3d` | `e_shnum` | 节表项数量；为 `0` 时不存在标准 `.symtab` / `.dynsym` 节 |

### 真实符号表 vs 纯文本字符串线索

- **已确认导入/符号（Confirmed Symbol）**：仅当文件中存在合法的 `.dynsym`/`.symtab` 节及对应 `.strtab`/`.dynstr`（或通过 `PT_DYNAMIC` 解析出 `DT_SYMTAB` 与 `DT_STRTAB`），且符号表项确实指向该名称时，才能确认二进制导入或定义了某个函数（例如 `printf`、`system`）。
- **纯文本线索（String Hint）**：文件末尾、注释段或只读数据里出现 `printf\x00` 并不等价于导入了 `printf`。无节表、无动态段、或重定位表缺失时，必须将导入结论标为“未确认”。

```python
import struct

def parse_elf_header(data: bytes) -> dict:
    """只读解析 ELF32/ELF64 基础头部，区分结构元信息与普通字符串。"""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    ei_class, ei_data = data[4], data[5]
    bits = 32 if ei_class == 1 else 64
    endian = "little" if ei_data == 1 else "big"
    order = "<" if ei_data == 1 else ">"
    e_type, e_machine = struct.unpack_from(order + "HH", data, 16)
    type_names = {1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}
    arch_names = {3: "x86", 8: "MIPS", 40: "ARM", 62: "x86-64", 183: "AArch64", 243: "RISC-V"}
    if bits == 64:
        if len(data) < 64:
            raise ValueError("truncated ELF64 header")
        e_shoff = struct.unpack_from(order + "Q", data, 40)[0]
        e_shnum = struct.unpack_from(order + "H", data, 60)[0]
    else:
        e_shoff = struct.unpack_from(order + "I", data, 32)[0]
        e_shnum = struct.unpack_from(order + "H", data, 48)[0]
    return {
        "bits": bits,
        "endian": endian,
        "type": type_names.get(e_type, f"UNKNOWN({e_type})"),
        "arch": arch_names.get(e_machine, f"UNKNOWN({e_machine})"),
        "has_section_table": bool(e_shoff and e_shnum),
    }
```

---

## 2. C 结构体自然对齐与填充字节计算（Struct Alignment & Padding）

在逆向数组遍历、解析二进制内存转储或核对栈/堆结构体偏移时，不能把字段宽度简单相加，必须按目标 ABI 的自然对齐规则计算每个字段偏移和整体步长（`stride`）：

1. **字段对齐**：除显式声明 `__attribute__((packed))` 或 `#pragma pack(n)` 外，每个标量成员的偏移必须是其自身对齐值（通常等于 `sizeof(member)`）的整数倍。
2. **内部填充（Internal Padding）**：若当前累计偏移 `off` 不满足 `off % align == 0`，则插入 `(align - off % align) % align` 个填充字节。
3. **尾部补齐（Trailing Padding）**：结构体总大小 `stride` 必须是所有成员最大对齐值 `max_align` 的整数倍，保证结构体数组中每个元素都满足对齐要求。
4. **未初始化填充字节**：内存中的填充字节不保证为 `0x00`；若程序按字节流做哈希、校验和或逐字节拷贝，填充字节（如栈残留或特定填充模式 `0xAB`）会直接参与计算。

### 示例：`(u8 kind, i16 delta, u32 tick)`

- `kind`（`u8`，对齐 1）：偏移 `0`，占用 `[0..1)`
- 填充 1 字节：偏移 `1`（使下一个 `i16` 对齐到 2 字节边界）
- `delta`（`i16`，对齐 2）：偏移 `2`，占用 `[2..4)`
- `tick`（`u32`，对齐 4）：偏移 `4`，占用 `[4..8)`
- 最大对齐为 4，当前总长 8 已是 4 的倍数，因此 `offsets = [0, 2, 4]`，`stride = 8`。

```python
def compute_struct_layout(fields):
    """按自然对齐计算字段偏移与总步长，fields 为 [(name, size, align), ...]。"""
    offset = 0
    max_align = 1
    offsets = []
    for _, size, align in fields:
        if offset % align:
            offset += align - (offset % align)
        offsets.append(offset)
        offset += size
        max_align = max(max_align, align)
    if offset % max_align:
        offset += max_align - (offset % max_align)
    return offsets, offset
```

> 在带调试符号的二进制中，直接用 GDB 的 `ptype /o struct <name>` 核对编译器实际生成的偏移与空洞（hole），防止不同 ABI（如 32 位 vs 64 位、ARM vs x86）产生偏差。

---

## 3. 整数符号扩展、截断与位运算陷阱（Signedness & Width Pitfalls）

二进制程序与参考脚本出现“仅在部分输入上不一致”时，高频根因集中在位宽截断与符号语义差异：

| 常见差异 | C / 汇编表现 | 审计与复现要点 |
| :--- | :--- | :--- |
| **`char` 默认有无符号** | x86-64 GCC 默认 `signed char`（`movsbl`），ARM/AArch64 默认常为 `unsigned char`（`movzbl` / `ldrb`） | 同一源码跨架构编译时，`byte >= 0x80` 会被分别解释为 `x - 256` 或 `x`，必须核对汇编指令是零扩展还是符号扩展 |
| **有符号比较绕过长度检查** | `int n = read_int(); if (n < 64) memcpy(dst, src, n);` | `n < 0` 通过有符号比较，传入 `size_t` 时转为极大无符号值 |
| **32 位/64 位回绕截断** | 32 位寄存器写入（如 `add eax, edx`）自动截断到 `mod 2^32` 并将高 32 位清零 | Python 整数无限精度，复现寄存器算术每一步都必须显式 `& 0xffffffff` 或 `& 0xffffffffffffffff` |
| **循环移位（ROL / ROR）** | 32 位循环右移 `k` 位为 `((r >> k) | (r << (32 - k))) & 0xffffffff` | 注意移位前必须已截断至目标位宽，且 `k = 0` 或 `k >= width` 时在 C 中属于未定义行为 |

```python
def u8_to_i8(b: int) -> int:
    """将无符号单字节 [0, 255] 转为有符号 8 位整数 [-128, 127]。"""
    return b - 256 if b >= 128 else b

def ror32(value: int, bits: int) -> int:
    """严格 32 位无符号循环右移。"""
    value &= 0xFFFFFFFF
    bits &= 31
    return ((value >> bits) | (value << (32 - bits))) & 0xFFFFFFFF
```

---

## 4. 跨构建调试快照差分定位（Cross-Build Snapshot Diffing）

当两份构建（如不同编译器选项、不同架构、本地副本 vs 远程环境）在同一源码位置产生不同最终输出时，最有效的排障方法是**按阶段对齐快照并找首次分歧点（First Divergence）**：

1. **统一索引维度**：先将无序采集的日志或 GDB 断点记录按 `(run_id, stage_index)` 排序对齐，避免因输出乱序误判先后因果。
2. **对照规格逐阶段比对**：从 `stage 0` 开始依次验证 `observed == expected`（或对照已知正常基线 `run A` 与异常运行 `run B`）。
3. **锁定首次偏离阶段**：只盯住第一个出现差异的 `stage`，检查该阶段前后的类型转换（`movzx` vs `movsx`）、寄存器位宽、栈对齐、端序或外部库版本差异。
4. **纠正后正向复算**：修复该阶段逻辑后，从头正向推导后续全部阶段直至 `final`，确认每一步中间值均与规格一致，而非仅拼凑最终结果。

### GDB 批处理采集阶段快照模板

```gdb
# 在关键检查点打印无噪音的阶段状态，便于脚本自动比对
set pagination off
b *($rebase(0x1240))
commands
  silent
  printf "stage=1 eax=0x%x edi=%d\n", $eax, (int)$edi
  continue
end
run < ./work/input.bin
```
