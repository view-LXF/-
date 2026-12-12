# CTF Pwn — 多架构（ARM / MIPS / RISC-V）规范与 QEMU 联合调试速查

现代 CTF 越来越多出现非 x86 架构的 ELF 题目（ARM64、ARM32、MIPS、RISC-V）。先用 `ctf_cli.py elf ./bin` 确认位宽、端序与架构，再按本手册建立本地跨架构调试环境。

---

## 1. 六大常见架构调用约定与系统调用总表

| 架构 | 返回值寄存器 | 前置函数参数寄存器 | 栈指针 / 帧指针 / 返回链接 | 系统调用号寄存器 | 系统调用指令 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **x86-64** | `rax` | `rdi, rsi, rdx, rcx, r8, r9`（syscall 第 4 参用 `r10`） | `rsp` / `rbp` / 栈顶 | `rax` | `syscall` |
| **i386** | `eax` | 栈传参（cdecl 从右至左） | `esp` / `ebp` / 栈顶 | `eax`（参 `ebx,ecx,edx,esi,edi,ebp`） | `int 0x80` |
| **AArch64 (ARM64)** | `x0` | `x0`–`x7`（前 8 参） | `sp` / `x29 (fp)` / `x30 (lr)` | `x8` | `svc #0` |
| **ARM32 (EABI)** | `r0` | `r0`–`r3`（前 4 参，其余入栈） | `sp (r13)` / `r11 (fp)` / `lr (r14)` | `r7` | `svc #0` / `swi 0` |
| **MIPS32 (O32)** | `$v0` | `$a0`–`$a3`（前 4 参，栈预留 16B） | `$sp` / `$fp` / `$ra` | `$v0`（基准偏移 4000） | `syscall` |
| **RISC-V (RV64)** | `a0` | `a0`–`a7`（前 8 参） | `sp` / `s0 (fp)` / `ra` | `a7` | `ecall` |

### 跨架构关键差异提醒
- **ARM / MIPS / RISC-V 叶子函数**：返回地址保存在链接寄存器（`x30/lr`、`$ra`、`ra`）而非直接压栈；非叶子函数会在序言（prologue）把 `lr`/`ra` 存入栈帧，在尾声（epilogue）恢复后跳转返回。
- **MIPS 延迟槽（Branch Delay Slot）**：跳转指令（`jr`/`jal`/`beq`）紧跟的**下一条指令会在跳转前执行**，读汇编和算偏移时必须留意。
- **ARM Thumb 模式**：指令地址最低位（LSB）为 `1` 时表示切换为 16/32 位混合 Thumb 指令集（2 字节对齐）。
- **端序（Endianness）**：MIPS 常见大端（`mips`）与小端（`mipsel`）两种变体，打包整数前务必以 `ctf_cli.py elf` 的 `endian` 字段为准。

---

## 2. 用户态 QEMU + `gdb-multiarch` 联合调试流程

在 x86-64 Linux 环境调试异构 ELF（如 `aarch64`、`mipsel`、`riscv64`）：

### 2.1 安装对应模拟器与多架构依赖库
```bash
sudo apt install qemu-user-static gdb-multiarch
# 若目标为动态链接，需提供对应架构的 sysroot / lib 目录（如 gcc-aarch64-linux-gnu）
sudo apt install libc6-arm64-cross libc6-mipsel-cross libc6-riscv64-cross
```

### 2.2 启动远程调试桩
```bash
# 静态链接示例（监听本地 1234 端口并挂起在入口点）
qemu-aarch64-static -g 1234 ./chall

# 动态链接示例（通过 -L 指定目标架构 sysroot）
qemu-aarch64-static -L /usr/aarch64-linux-gnu -g 1234 ./chall
# MIPS 小端同理：qemu-mipsel-static -L /usr/mipsel-linux-gnu -g 1234 ./chall
# RISC-V 64 位：qemu-riscv64-static -L /usr/riscv64-linux-gnu -g 1234 ./chall
```

### 2.3 使用 `gdb-multiarch` 连接并排查
```gdb
gdb-multiarch ./chall
set architecture aarch64
target remote 127.0.0.1:1234
info registers
x/20i $pc
x/20gx $sp
```

---

## 3. glibc 堆分配器 GDB 快速诊断命令对照

在 GDB（搭配 GEF 或 pwndbg）审计堆对象生命周期时，用以下固定命令核对内存真实布局，**绝不凭空心算 chunk 偏移**：

| 排查目标 | GEF 命令 | pwndbg 命令 | 纯 GDB 兜底命令 |
| :--- | :--- | :--- | :--- |
| 查看全部堆块与状态 | `heap chunks` | `heap` / `vis_heap_chunks` | `x/64gx <heap_base>` |
| 查看 tcache / fastbin / unsorted 链表 | `heap bins` | `bins` / `tcachebins` | `p main_arena` |
| 查看当前进程内存段权限 | `vmmap` | `vmmap` | `info proc mappings` |
| 查看结构体精确字段偏移 | `ptype /o struct _IO_FILE` | `dt _IO_FILE` | `ptype /o struct _IO_FILE` |
| 定位环境变量 `environ`（核对栈地址） | `p (void **)environ` | `p (void **)environ` | `x/gx &environ` |
| 反向解码 Safe-Linking 指针（glibc 2.32+） | Python 计算：`mangled ^ (chunk_fd_addr >> 12)` | 同左 | 同左 |

```python
# Safe-Linking 指针正反向转换与堆基址核对辅助函数
def demangle_safe_linking(mangled_fd: int, fd_slot_addr: int) -> int:
    """已知某空闲块 fd 槽位地址与混淆值，还原真实 next 指针。"""
    return mangled_fd ^ (fd_slot_addr >> 12)

def recover_self_mangled_ptr(mangled_fd: int) -> int:
    """当链表中仅知首个指向自身的同页混淆指针时，按 12 位迭代还原地址。"""
    mid = mangled_fd >> 12
    # 针对 48 位用户态地址做 3 次 12 位自异或迭代
    res = mangled_fd
    for _ in range(3):
        res = mangled_fd ^ (res >> 12)
    return res
```
