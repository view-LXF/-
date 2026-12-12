# CTF Pwn — 保护机制、内存布局与 glibc 内部结构参考

## 1. 编译保护机制审计矩阵

| 保护项 | 原理 | 审计与分析关注点 |
| :--- | :--- | :--- |
| **NX (DEP)** | 标记栈与堆内存不可执行 | 存在控制流问题时，程序流只能转向已有可执行代码段（代码复用 / 动态库函数） |
| **Stack Canary** | 在局部缓冲区与 Saved RBP 之间放置随机哨兵值（最低字节恒为 `\x00`），函数返回前对比 TLS 副本 | 重点审计信息泄露（格式化字符串、越界读、未初始化缓冲区）或可跳过哨兵的任意写缺陷 |
| **PIE (ASLR)** | 可执行文件代码段与数据段基址随机化（页对齐，低 12 位偏移固定） | 重点审计指针泄露（栈残留、格式化字符串、堆/BSS 指针），结合页内低 12 位固定偏移计算基址 |
| **Partial / Full RELRO** | Partial：`.got.plt` 延迟绑定仍可写；Full：启动时全部解析并置只读 | Full RELRO 下 GOT 表不可修改，审计重点转向返回地址、函数指针、结构体回调或标准库内部流对象 |
| **Seccomp (BPF)** | 内核级系统调用白名单/黑名单过滤 | 使用 `seccomp-tools dump` 明确允许的 syscall，重点检查 `open`/`openat`/`read`/`write`/`sendfile`/`mmap` 等 |
| **CET (IBT / SHSTK)** | 间接跳转需落点 `endbr64` + 硬件影子栈 | 在支持 CET 的现代平台上需关注合法跳转目标与影子栈约束 |

---

## 2. 常见内存安全缺陷审计清单

### 2.1 栈与整数边界缺陷
- **危险输入函数**：`gets`、`strcpy`、`sprintf`、`scanf("%s")`、`read` 长度参数大于局部缓冲尺寸。
- **单字节溢出（Off-by-One / Off-by-Null）**：循环边界 `<=` 误写或字符串终止符 `\x00` 覆盖相邻变量、Saved RBP 低字节或相邻堆块 size 的低字节（`PREV_INUSE` 位）。
- **整数溢出与符号截断**：有符号 `int` 参与长度校验（如 `len < 0x100` 未拦截负数），随后作为 `size_t` 无符号传入 `read`/`memcpy`/`malloc` 造成极大长度拷贝。

### 2.2 格式化字符串缺陷
- **识别信号**：用户可控字符串直接作为首参传入 `printf(buf)`、`fprintf(fp, buf)`、`snprintf(dst, n, buf)`。
- **审计要点**：
  - 确定参数偏移：在 x86-64 下前 5 个可变参依次来自 `rsi, rdx, rcx, r8, r9`，第 6 个起位于栈顶。
  - `%p` / `%s` 可触发栈与任意地址信息泄露；`%n` / `%hn` / `%hhn` 会向对应指针写入已输出字节数（注意部分加固环境开启 `_FORTIFY_SOURCE` 会限制 `%n` 仅能位于只读段）。

### 2.3 堆内存生命周期缺陷
审计堆菜单题（Add / Edit / Show / Delete）时重点画清**对象状态机**：
1. **Use-After-Free (UAF)**：释放指针后未置 `NULL`，且仍允许 Show（泄露堆/libc 地址）或 Edit（篡改空闲链表元数据）。
2. **Double Free**：同一块内存可被重复释放，需结合目标 glibc 版本的检查机制分析是否可触发。
3. **堆溢出（Heap Overflow）**：编辑或读入长度超过申请尺寸，覆盖下一相邻 chunk 的 `prev_size` 与 `size` 头部。
4. **未初始化内存（Uninitialized Read）**：`malloc` 不清零内存（不同于 `calloc`），重新分配曾进入 unsorted bin / tcache 的块后直接输出即可残留地址指针。

---

## 3. glibc 堆分配器与关键版本演进速查

做堆题**第一件事永远是查 glibc 版本**，不同版本的防护检查天差地别：

| glibc 版本里程碑 | 关键机制与校验变化 | 审计影响 |
| :--- | :--- | :--- |
| **2.23 (Ubuntu 16.04)** | 无 tcache；主要为 fastbin / unsorted / small / large bin；存在 `__malloc_hook`、`__free_hook` | 经典 fastbin 校验（检查顶部块防直接 double free、检查 size 归属）与 unsorted bin 地址残留 |
| **2.27 (Ubuntu 18.04)** | 引入 **tcache**（单链表，每 size 默认上限 7 块），初期对 tcache double free 几乎无校验 | 需先填满 7 块 tcache 才会进入 fastbin / unsorted bin；后续小补丁开始引入 tcache `key` 字段 |
| **2.29 – 2.31 (Ubuntu 20.04)** | tcache 强化 `key` double free 检测；unsorted bin 加强双向链表一致性校验；`tcache_perthread_struct` 计数检查 | 直接同块二次释放触发 `free(): double free detected in tcache 2`；需先核对 `counts[idx]` 非零 |
| **2.32+** | 引入 **Safe-Linking**（对 tcache 与 fastbin 的 `fd` 指针进行 `pos >> 12` 异或混淆）+ chunk 16 字节对齐校验 | 篡改或解读单链表 `fd` 前**必须先泄露堆地址**（只需知道堆页基址 `heap_addr >> 12`） |
| **2.34+** | **彻底移除 `__malloc_hook`、`__free_hook`、`__realloc_hook`** | 传统改写 hook 路线彻底失效；审计重心转向程序自身指针、栈地址（通过 `environ` 泄露）以及标准库内部 `_IO_FILE` / 退出处理链 |
| **2.35 – 2.39 (Ubuntu 22.04 / 24.04)** | 加强 `_IO_FILE` vtable 范围校验（`_IO_vtable_check`）、`exit_funcs` 指针加密（`PTR_MANGLE`）与堆元数据一致性检查 | 关注标准库内部合法 vtable（如 `_IO_wfile_jumps` 相关结构字段约束）、`environ` 栈定位与程序业务逻辑内的函数指针 |

### glibc Chunk 基础布局（64 位）
```text
+------------------+------------------+
| prev_size (8B)   | size | A | M | P |  <- P (bit 0) = PREV_INUSE
+------------------+------------------+
| fd (空闲时 8B)    | bk / key (8B)    |  <- 用户数据区起始地址 (mem = chunk + 0x10)
+------------------+------------------+
```
- Safe-Linking 解码公式：`actual_next = mangled_fd ^ (chunk_fd_addr >> 12)`。
- 首个进入空 tcache 的块其 `actual_next == 0`，因此它的 `mangled_fd` 直接等于 `chunk_fd_addr >> 12`，泄露该值即可还原堆基址。

---

## 4. 竞赛防守场景：ELF 最小安全修补（Binary Patch）要点

在 AWD 或二进制加固题中，需在不破坏赛方 Checker 正常功能的前提下修复漏洞：
1. **修补前备份**：保留原二进制，每次改完立即跑完整功能冒烟测试。
2. **输入长度截断**：将过大的 `read(0, buf, 0x400)` 立即数参数在 `.text` 指令字节中原地缩小至合法缓冲区大小。
3. **消除格式化字符串**：将直接调用 `printf(buf)` 改为等价的 `puts(buf)`（需注意返回值与换行符差异）或重定向到安全的 `"%s"` 格式模板。
4. **修复 UAF 悬垂指针**：在调用 `free(ptr)` 后的空隙或代码洞（Code Cave / 新建 `PT_LOAD` 段）补写清零指针指令 `mov qword ptr [reg], 0`。
5. **谨慎改段布局**：小修尽量原地等长字节替换 + `NOP`（`0x90`）填充，不轻易移动现有符号地址以免破坏重定位表或 Checker 校验。
