---
name: ctf-pwn
description: >-
  CTF 二进制安全（Pwn）分析、调试环境对齐与漏洞审计路由索引。覆盖 ELF 保护机制（NX/Canary/PIE/RELRO/Seccomp）、
  libc 与动态链接器对齐（patchelf/pwninit）、GDB/pwntools 调试规范、栈/格式化字符串/堆分配器内部机制、
  高阶系统结构（SROP/_IO_FILE/Kernel）与多架构 QEMU 联合调试。
license: MIT
metadata:
  suite_version: "5.0"
  skill_version: "2.0"
---

# CTF Pwn 路由索引（v5.0）

> **对外分享**　公开报告省略原始内存转储、进程环境和终端历史。需要说明异常时用脱敏后的错误摘要，移除个人目录、内部地址和其他进程的数据。

> **核心纪律（S03）**：
> 1. **严禁改动唯一原件 & 明确静态/执行边界**：仅要求静态识别保护位、风险函数或机制讲解时，**不运行附件**；确需对齐 libc（`patchelf`）或动态调试时，必须先将附件复制到 `./work/<task_id>/` 并仅在**获准、可丢弃的隔离环境（如独立 Linux/WSL/容器）**内运行副本。
> 2. **先对齐环境再测算布局**：题目提供 `libc.so.6` / `ld-linux` 时必须在副本上对齐后再用 GDB 实测偏移，绝不在错误 glibc 版本上盲猜。
> 3. **依赖缺失优雅降级**：若宿主为 Windows 或缺少 Linux 原生调试器/外部脚本，明确报告受限项，完整交付已验证的静态体检与逻辑分析证据。

## 1. 首三步快速分诊（只读起步）
1. **静态只读体检**：运行 `python "$CTF_TOOLKIT/ctf_cli.py" elf <bin>`（零依赖查看位宽、端序、架构、PIE/NX/RELRO、真实符号表符号与分页线索串）；具备 Linux 环境时辅以 `file`、`checksec`、`ldd` 与 `seccomp-tools dump`。
2. **定位入口与约束**：结合 `ctf-reverse` 反编译关键输入与内存生命周期函数，区分只读分析目标与交互复现目标。
3. **隔离动态基线（仅获准执行时）**：在可丢弃隔离环境操作副本，对齐题目 libc 后用 GDB/GEF/pwndbg 验证栈帧、寄存器或堆块真实布局。

## 2. 专题参考路由表（按需切片读取）

| 二进制安全主题 | 专题文件 |
| :--- | :--- |
| **体检、glibc 环境对齐、GDB/pwntools 调试与常见坑排查** | [triage-and-env.md](triage-and-env.md) |
| **二进制结构头、结构体对齐填充、符号扩展与调试快照差分** | [binary-layout-and-debug-diffing.md](binary-layout-and-debug-diffing.md) |
| **编译保护机制（NX/Canary/PIE/RELRO/Seccomp）、内存布局与安全修补** | [mitigations-and-internals.md](mitigations-and-internals.md) |
| **栈帧布局、ABI 调用约定、栈对齐与控制流审计** | [stack-and-calling-conventions.md](stack-and-calling-conventions.md) |
| **格式化字符串缺陷、参数偏移实测与 GOT/FORTIFY 保护边界** | [format-string-and-got-audit.md](format-string-and-got-audit.md) |
| **glibc `ptmalloc2` 堆分配器内部结构、Safe-Linking 与生命周期审计** | [glibc-heap-internals.md](glibc-heap-internals.md) |
| **高阶系统结构（SROP、Seccomp 跨架构、glibc `_IO_FILE`/FSOP、Kernel+QEMU、V8/eBPF）** | [advanced-topics.md](advanced-topics.md) |
| **多架构（ARM64/ARM32/MIPS/RISC-V）规范、QEMU 联合调试与堆诊断对照** | [multiarch-debugging.md](multiarch-debugging.md) |

## 3. 跨技能转交、可选协作与环境说明
- **反编译与复杂混淆**：需深入还原算法或反调试逻辑 → `ctf-reverse`。
- **可选外部协作（T03）**：遇到 Go 协程栈保护或动态 POW 握手时，若本机另行安装了 `ctf-anti-ai-trap` 可选用其辅助脚本；未安装时直接独立完成静态分析并标明受限步骤。
- **AWD 二进制修补**：仅在明确授权的 AWD 场景下结合 `awd-playbook` 实施最小安全修补并完整自测。
- **运行环境建议**：`ctf_cli.py elf` 纯 Python 3 离线可用；动态调试需 Linux/WSL/隔离容器内的 `gdb`/`gdb-multiarch`/`patchelf`/`pwntools`/`seccomp-tools`/`qemu-user-static`。
