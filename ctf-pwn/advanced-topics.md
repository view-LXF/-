# CTF Pwn — 进阶系统结构与高阶专题参考

本文件补充 [triage-and-env.md](triage-and-env.md) 与 [mitigations-and-internals.md](mitigations-and-internals.md) 之外的高阶 CTF 二进制方向知识索引，侧重底层结构体、机制原理与调试工作流。

---

## 1. SROP（Sigreturn-Oriented Programming）机制参考

当二进制存在极短 gadget 或静态链接缺少常规寄存器控制指令、但具备 `syscall` 与可控 `rax = 15`（x86-64 `rt_sigreturn` 系统调用号）时，内核会直接从当前 `RSP` 指向的栈内存恢复完整的 `struct sigcontext`（`ucontext_t`）寄存器上下文。

- **关键检查条件**：
  1. 架构系统调用号：x86-64 `SYS_rt_sigreturn = 15`（`0xf`）；i386 `SYS_sigreturn = 119`（`0x77`）。
  2. 栈上需保留至少 `0x100` 字节空间用于存放完整 `SigreturnFrame`（含 `uc_flags`、`rip`、`rsp`、`rdi/rsi/rdx/rax`、`cs = 0x33`、`eflags` 等字段）。
  3. 调试验证：在 GDB 中停在 `syscall` 前检查 `$rax == 0xf`，并观察单步执行后全部寄存器是否按预期恢复。

---

## 2. Seccomp 沙箱审计与跨架构差异

遇到开启 Seccomp 的题目，第一步永远是完整反编译 BPF 规则：
```bash
seccomp-tools dump ./chall
```

**常见 CTF Seccomp 审计检查点**：
1. **架构字段（`arch`）是否校验**：如果 BPF 规则未检查 `seccomp_data.arch == AUDIT_ARCH_X86_64`，在 64 位进程中切换 32 位模式（`int 0x80`）会触发不同编号表。
2. **x32 ABI 标志位（`0x40000000`）**：检查 BPF 规则是否仅做黑名单等值比较而未屏蔽高比特位（`nr >= 0x40000000`）。
3. **替代系统调用检查**：
   - 禁用 `open` 时检查 `openat`（257）、`openat2`（437）；
   - 禁用 `read`/`write` 时检查 `pread64`/`pwrite64`、`readv`/`writev`、`sendfile`（40）、`mmap`（9）；
   - 禁用 `execve` 时检查 `execveat`（322）。

---

## 3. 现代 glibc `_IO_FILE`（FILE 结构体）关键字段速查（glibc 2.35+）

glibc 2.34 移除 `__malloc_hook`/`__free_hook` 后，高级堆题与流对象题常围绕 `_IO_FILE_plus`（`stdout`/`stderr`/`_IO_list_all`）内部字段约束展开审计：

### `_IO_FILE` 常用偏移与标志位（x86-64）
- `+0x00 _flags`：基础魔数 `0xfbad0000`
  - `_IO_NO_READS = 0x0004`、`_IO_NO_WRITES = 0x0008`
  - `_IO_CURRENTLY_PUTTING = 0x0800`、`_IO_IS_APPENDING = 0x1000`
- `+0x08..+0x30`：读/写缓冲指针（`_IO_read_ptr/end/base`、`_IO_write_base/ptr/end`）——修改 `stdout` 的 `_IO_write_base` 低字节并置位 `_flags` 常用于实现只读信息泄露。
- `+0x68 _chain`：指向全局 `_IO_list_all` 链表中的下一个 `_IO_FILE`。
- `+0x70 _fileno`：底层文件描述符（0=stdin, 1=stdout, 2=stderr）。
- `+0x88 _lock`：必须指向一块**可写且值为 0** 的内存地址，否则流操作加锁崩溃。
- `+0xa0 _wide_data`：指向宽字符流结构体 `_IO_wide_data`（glibc 2.35+ 现代流审计如 House of Apple 系列的核心关注结构体，其内部 `+0xe0` 指向 `_wide_vtable`）。
- `+0xd8 vtable`：受 `_IO_vtable_check` 保护，必须落于合法 `__libc_IO_vtables` 段内（如 `_IO_wfile_jumps`）。

> 调试技巧：在 GDB/pwndbg/GEF 中直接执行 `p *(struct _IO_FILE_plus *)&_IO_2_1_stdout_` 与 `ptype /o struct _IO_FILE` 核对目标 glibc 的精确字段偏移，切勿死背跨版本偏移。

---

## 4. Linux Kernel Pwn 标准化本地调试环境流程

面对带 `bzImage` + `rootfs.cpio` + `start.sh` 的内核挑战，先按以下 4 步搭建可复现调试环境：

1. **解包与重打包文件系统（`./work/fs/`）**：
   ```bash
   mkdir -p ./work/fs && cd ./work/fs
   cp ../../rootfs.cpio . && cpio -idmv < rootfs.cpio
   # 查看 /init 确认加载的 .ko 驱动、权限与 KASLR/SMEP/SMAP/KPTI 启动参数
   cat init
   ```
2. **提取带符号内核镜像 `vmlinux`**：
   - 使用 `extract-vmlinux ./bzImage > ./work/vmlinux` 获取未压缩内核，配合 `ROPgadget` 或 `vmlinux-to-elf` 辅助符号还原。
3. **QEMU 挂载 GDB 远程调试**：
   - 复制原 `start.sh` 到 `./work/debug.sh`，临时加入 `-s`（监听 `tcp::1234`），测试阶段可先将 `init` 切换为 `root` shell 方便查看 `/proc/kallsyms` 与 `/sys/module/<mod>/sections/.text` 基址；
   - 宿主机/容器运行：
     ```gdb
     gdb ./work/vmlinux
     target remote :1234
     add-symbol-file ./driver.ko <module_text_addr>
     ```
4. **内核缓解机制核对**：从 `start.sh` 的 `-append` 与 `-cpu` 参数确认 `kaslr`/`nokaslr`、`smep`、`smap`、`kpti=1` 及内核配置中的 `SLAB`/`SLUB` 隔离策略（如 `CONFIG_KMALLOC_SPLIT_VARIOUS` / `cg` 隔离）。

---

## 5. V8 / eBPF 等专项二进制入口提示
- **V8 / 浏览器引擎题**：优先阅读题目附带的 `.diff` / `.patch` 文件（100% 漏洞根因都在 patch 改动行里！），使用 `d8 --allow-natives-syntax` 配合 `%DebugPrint(obj)` 观察对象内存布局、Map 与 Elements 边界。
- **eBPF 校验器题**：同样优先 `diff` 题目补丁文件，重点检查 `verifier.c` 中寄存器边界追踪（`tmin`/`tmax`/`umin`/`umax`/`tnum`）的状态同步逻辑。
