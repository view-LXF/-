# CTF Pwn — 栈帧布局、ABI 调用约定与控制流审计（Stack Frame & Calling Conventions）

栈内存安全审计的核心前提是彻底掌握目标架构的函数序言/尾声（Prologue / Epilogue）、调用约定、栈帧对齐规则以及编译期缓解机制（Canary / PIE / NX / CET）。任何偏移或控制流路径结论都应以反汇编和隔离环境中的 GDB 实测为准，绝不靠目测 C 源码估算栈布局。

---

## 1. x86-64 与 i386 栈帧布局对照（Stack Frame Anatomy）

栈向低地址增长。在经典帧指针保留（未省略 `-fomit-frame-pointer`）的函数中，调用 `call func` 并执行 `push rbp; mov rbp, rsp; sub rsp, N` 后，栈布局自低地址向高地址依次为：

```text
低地址 (RSP 指向这里)
+-----------------------------------------+
| 局部缓冲区与临时变量 (编译器可重排顺序) |
+-----------------------------------------+
| Stack Canary (若开启 -fstack-protector) |  <-- 通常紧邻 Saved RBP 下方 (rbp - 0x8)
+-----------------------------------------+
| Saved RBP (8 字节 / i386 为 Saved EBP)  |  <-- RBP 指向这里
+-----------------------------------------+
| Return Address (8 字节 / i386 为 4 字节)|  <-- call 指令压栈的返回地址 (rbp + 0x8)
+-----------------------------------------+
| 超出寄存器数量的第 7+ 参数 (仅栈传参时)  |
+-----------------------------------------+
高地址
```

### 审计时高频误判点

1. **局部变量重排与填充**：现代 GCC/Clang 会按对齐与防护策略重新排列局部变量（常把数组挪到靠近 Canary 的位置，标量移到低地址），**必须读汇编里的 `[rbp - 0x??]` 或 `[rsp + 0x??]` 偏移**，不要按 C 声明顺序相加。
2. **省略帧指针（`-fomit-frame-pointer`）**：开启 `-O2` 后函数常不再使用 `rbp` 寻址，直接以 `rsp + offset` 定位缓冲区和返回地址，需核对 `add rsp, N; pop ...; ret` 的总弹出字节数。
3. **16 字节栈对齐约束（System V AMD64 ABI）**：
   - 在 `call` 指令执行前，`RSP % 16 == 0`；
   - 进入被调函数第一条指令时，`call` 已压入 8 字节返回地址，因此此时 `RSP % 16 == 8`；
   - glibc 2.27+ 的许多库函数（如 `printf`、`system`、`do_system` 内部）使用 `movaps` 操作 16 字节对齐栈槽，若调用入口对齐偏差 8 字节会直接触发 `SIGSEGV`。

---

## 2. 常见栈边界缺陷类型与静态识别清单（Stack Boundary Audit）

| 缺陷类型 | 典型源码 / 反汇编特征 | 审计关注边界 |
| :--- | :--- | :--- |
| **无界/超长写入** | `gets(buf)`、`strcpy(buf, src)`、`scanf("%s", buf)`、`read(0, buf, N)` 且 `N > sizeof(buf)` | 核对目标缓冲起始偏移到 Canary / Saved RBP / Return Address 的精确字节差 |
| **单字节越界（Off-by-One / Off-by-Null）** | 循环 `for (i = 0; i <= len; i++)` 或 `buf[read(0, buf, len)] = '\0'` | 当 `buf` 紧邻 Saved RBP 时，多出的 1 字节 `\x00` 可能改写 Saved RBP 最低字节，在两次 `leave; ret` 后改变调用方栈帧位置 |
| **有符号长度校验绕过** | `int n = get_int(); if (n <= 64) read(0, buf, n);` | `n` 为负数时通过 `<= 64` 判断，转 `size_t` 后变成极大无符号数 |
| **未初始化栈变量读取** | 局部数组未 `memset` 且直接 `puts`/`write` 输出 | 上一次函数调用遗留在栈帧的指针或地址残留可能泄露 PIE/libc/栈基址 |
| **变长数组与 `alloca` 栈冲突** | `char buf[user_len];` 缺少上限校验 | 过大尺寸导致栈指针跨越保护页（Guard Page）或重叠相邻内存段 |

---

## 3. 代码复用、动态解析与栈迁移机制原理（Code Reuse & Stack Pivot Mechanics）

理解现代缓解机制如何约束控制流，需要先熟悉 ELF 与 glibc 的底层执行路径：

### 3.1 延迟绑定（PLT / GOT）与动态链接器解析（`_dl_runtime_resolve`）
- 在 **Partial RELRO** 下，外部库函数首次调用会经由 `.plt` 跳转到 `.got.plt` 中存放的解析桩，最终进入动态链接器 `_dl_runtime_resolve(link_map, reloc_index)`，查询 `.rela.plt`、`.dynsym` 与 `.dynstr` 完成符号地址回填。
- 在 **Full RELRO**（`-Wl,-z,relro,-z,now`）下，所有外部符号在程序启动阶段即完成解析并将 `.got` 映射为只读，延迟绑定桩不再可写。

### 3.2 栈迁移（Stack Pivoting）中的 `leave; ret` 语义
`leave` 指令严格等价于以下两条指令：
```text
mov rsp, rbp
pop rbp
```
随后 `ret` 执行 `pop rip`。因此当帧指针链（Saved RBP）被破坏并连续执行两次 `leave; ret` 时，第二次 `leave` 会把 `rsp` 切换至第一次 `pop rbp` 载入的新地址，从而使后续返回路径脱离原栈区。审计递归函数或存在单字节越界的子函数时，需重点检查其父函数是否也使用 `leave; ret` 返回。

### 3.3 部分地址覆盖（Partial Overwrite）与页对齐不变性
- 无论是否开启 PIE/ASLR，内存页大小为 `0x1000`（4096 字节），因此代码段符号地址的**最低 12 位（3 个十六进制数字）恒定不变**。
- 审计存在 1～2 字节可控越界写的函数时，必须核对目标函数与原返回点是否在同页（低 1 字节偏移内）或相邻 16 页（低 2 字节、高 4 位受随机化影响）范围内。

---

## 4. GDB 栈帧偏移实测规范（Empirical Verification in GDB）

在获准的隔离 Linux 环境中，使用以下固定步骤核实静态推断，避免偏移差 8 字节导致的反复试错：

```gdb
# 1. 在目标输入函数调用前及函数返回前下断点
b *main+0x42
b *vuln_func+0x7a
run

# 2. 打印缓冲区首地址、当前 RBP、Saved RIP 与 Canary 位置
p/x $rdi                  # 若为 read(0, buf, n) 则查看 $rsi
info frame                # 直接显示 Saved registers (rbp / rip) 的确切栈地址
canary                    # pwndbg: 显示当前帧 Canary 值与内存地址

# 3. 精确计算字节距离
p/d (long)$rbp - (long)<buf_addr>
p/d (long)($rbp + 8) - (long)<buf_addr>

# 4. 检查返回点及调用外部函数前的 16 字节对齐状态
p/x $rsp % 16
```

### 静态审计交付核对项
- [ ] 已给出架构、位宽、端序与完整保护位（NX / Canary / PIE / RELRO / CET）；
- [ ] 所有栈偏移均标明来源（反汇编指令地址或 GDB `info frame` 实测值）；
- [ ] 若函数存在长度检查，已同时核查有符号/无符号转换与 `\x00` 终止符边界。
