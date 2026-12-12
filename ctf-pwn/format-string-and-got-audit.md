# CTF Pwn — 格式化字符串缺陷、参数偏移与保护边界审计（Format String & GOT Audit）

格式化字符串（Format String）缺陷源于外部可控字符串直接作为格式模板传入 `printf` 族函数。由于 C 语言可变参数机制不会在运行期校验实际实参个数，缺失固定模板（如 `"%s"`）会让函数越界读取寄存器与栈内存，并在特定占位符下产生内存写入副作用。

---

## 1. 缺陷入口识别清单（Sink Identification）

静态审计源码或反汇编时，排查以下全族函数的**格式化模板参数**是否为只读常量字符串：

| 函数族 | 格式化模板所在参数位置 | 安全写法对照 |
| :--- | :--- | :--- |
| `printf(fmt, ...)` | 第 1 参（x86-64: `rdi`） | `printf("%s", buf)` 或 `fputs(buf, stdout)` |
| `fprintf(fp, fmt, ...)` / `dprintf(fd, fmt, ...)` | 第 2 参（x86-64: `rsi`） | `fprintf(fp, "%s", buf)` |
| `sprintf(dst, fmt, ...)` | 第 2 参（x86-64: `rsi`） | `snprintf(dst, size, "%s", buf)` |
| `snprintf(dst, n, fmt, ...)` | 第 3 参（x86-64: `rdx`） | `snprintf(dst, n, "%s", buf)` |
| `syslog(priority, fmt, ...)` / `err(eval, fmt, ...)` | 第 2 参（x86-64: `rsi`） | `syslog(prio, "%s", buf)` |

> **关键区分**：若 `printf(buf)` 改为 `puts(buf)` 做安全修补，注意 `puts` 会自动追加一个换行符 `\n`，在 AWD 或严格输出比对场景需评估对功能校验的影响；稳妥做法通常使用 `fputs(buf, stdout)` 或 `printf("%s", buf)`。

---

## 2. 可变参数编号与偏移定位（Parameter Indexing & Offset Calculation）

POSIX 扩展支持使用 `%k$p` 直接按 1-based 编号访问第 `k` 个格式实参。不同架构的寄存器传参规则决定了栈顶对应的起始编号：

### 2.1 x86-64（System V ABI）
- 格式化模板 `fmt` 本身占据 `rdi`（不计入可变参数序号）；
- 第 `1..5` 个可变参数依次来自寄存器：`rsi`（1）、`rdx`（2）、`rcx`（3）、`r8`（4）、`r9`（5）；
- **第 `6` 个参数起位于调用 `printf` 时的栈顶 `[rsp]`**，随后依次是 `[rsp+8]`（7）、`[rsp+16]`（8）……
- 若是 `fprintf(fp, fmt, ...)`，`rdi` 为 `fp`、`rsi` 为 `fmt`，因此寄存器可变参只有 4 个（`rdx, rcx, r8, r9`），栈顶对应第 `5` 个参数。

### 2.2 i386（cdecl 栈传参）
- 所有参数均在栈上，`fmt` 位于 `[esp + 4]`（返回地址在 `[esp]`）；
- 第 `1` 个可变参数即位于 `[esp + 8]`，步长 4 字节。

### 2.3 确定性偏移核对方法（避免心算出错）
审计确定缓冲区位于栈上时，在隔离调试环境下输入可辨识标记（如 8 字节特征值加连续 `%p.`），或在 GDB 中停在 `call printf` 处直接计算：
```gdb
# 在 call printf 处断下后，直接计算缓冲区到当前栈顶的参数偏移（x86-64）
# 若缓冲区在栈上且地址按 8 字节对齐：
p/d 6 + ((long)<buf_addr> - (long)$rsp) / 8
```
注意核对 `<buf_addr> - $rsp` 是否为 8 的整数倍；若未对齐 8 字节，分析时需考虑前缀填充字节数。

---

## 3. 关键格式说明符的语义与边界（Specifier Semantics）

| 说明符 | 行为语义 | 审计风险与注意事项 |
| :--- | :--- | :--- |
| `%p` / `%lx` | 以十六进制输出对应参数槽的字长值 | 可泄露栈上残留的 Stack Canary、PIE 代码地址、libc 地址与堆指针 |
| `%s` | 将参数槽的值解引用为 C 字符串指针并输出 | 若指向无效地址会触发 `SIGSEGV`；在只读审计中需评估任意地址信息泄露面 |
| `%n` / `%hn` / `%hhn` | 将**截至当前已输出的字符总数**写入参数指针指向的 `int`（4B）/ `short`（2B）/ `char`（1B） | 属于内存写副作用；若长度前缀过大，输出大量空格可能耗时或触发截断 |
| `%*c` / `%width$c` | 动态宽度输出 | 需检查与 `snprintf` 返回值混用时的截断逻辑（`snprintf` 返回“本应写入的长度”而非实际写入长度） |

### 常见限制与边界情形

1. **非栈格式化字符串（BSS / Heap Buffer）**：
   - 当输入缓冲区位于 `.bss` 或堆区而非栈区时，缓冲区自身字节不会直接出现在 `printf` 栈帧中；
   - 审计时需观察栈上是否已经存在可复用的二级指针链（如 `rbp -> saved_rbp -> ...` 或 `argv -> argv[0]`），评估是否存在间接写风险。
2. **`\x00` 截断问题（64 位地址高字节含零）**：
   - x86-64 用户态 48 位地址高 2 字节恒为 `\x00\x00`，`printf` 遇到 `\x00` 会停止解析格式串，因此指针位置与格式说明符的相对排布会受空字节截断约束。
3. **单次格式化与循环次数**：
   - 确认目标函数是仅执行一次 `printf(buf)` 还是位于循环体内；单次触发下需同时检查是否具备已知基址或额外信息泄露通道。

---

## 4. 编译期与链接期防御核对（Mitigations & Hardening）

在评估格式化字符串问题的实际危害等级或撰写修补建议时，必须同步核对以下四项保护：

1. **`_FORTIFY_SOURCE >= 2`**（编译选项 `-D_FORTIFY_SOURCE=2 -O1` 及以上）：
   - 编译器会将 `printf` 替换为 `__printf_chk`；
   - 运行时严格限制：**包含 `%n` 的格式字符串必须位于只读内存段**，且禁止跳号使用 `%k$`（必须连续消费前面参数），否则直接中止进程并报错 `*** %n in writable segment detected ***`。
2. **Full RELRO（`-Wl,-z,relro,-z,now`）**：
   - `.got` 与 `.got.plt` 全部只读，阻断对延迟绑定表项的改写路径；
   - Partial RELRO 时 `.got.plt` 仍可写，需通过 `checksec` 或 `readelf -l -d` 查看是否存在 `GNU_RELRO` 段与 `BIND_NOW` 标志。
3. **编译告警拦截（`-Wformat -Wformat-security -Werror=format-security`）**：
   - 在源码审计与加固中，启用 `-Werror=format-security` 能在编译阶段拦截绝大多数非常量格式模板写法。
4. **ASLR / PIE**：
   - 开启 PIE 与系统 ASLR 时，未知基址前提下无法静态预测目标段或栈地址。
