---
name: ctf-pwn
description: >-
  CTF 二进制安全（Pwn）分析、调试环境对齐与漏洞审计路由索引。覆盖 ELF 保护机制（NX/Canary/PIE/RELRO/Seccomp）、
  libc 与动态链接器对齐（patchelf/pwninit）、GDB/pwndbg/pwntools 调试规范、栈/格式化字符串/堆分配器内部机制，
  以及二进制安全修补（ELF Patch）。当题目为 Linux ELF 交互式二进制挑战或需分析内存安全缺陷时加载。
license: MIT
compatibility: 建议在 Linux / WSL / 本套件配套 Docker 容器内运行（gdb, pwndbg, pwntools, patchelf, seccomp-tools, ROPgadget）
metadata:
  version: "1.0"
---

# CTF Pwn 路由索引（精简版）

> **核心纪律**：
> 1. **先对齐环境再调试**：题目若提供 `libc.so.6` 与 `ld-linux`，必须先用 `patchelf` / `pwninit` 对齐本地运行环境，严禁在错误 glibc 版本上测算偏移。
> 2. **先证路径可达再构造输入**：先在 GDB 里验证崩溃点、寄存器状态与内存布局，不凭空盲猜偏移或基址。
> 3. **区分本地附件与远程靶机**：CTF 远程二进制题的 Flag 位于服务端环境，本地仅用于搭建最小调试复现环境。

## 1. 首三步快速分诊
1. **静态体检**：Windows/Linux 均可先运行本地工具 `python "$HOME/.gemini/config/skills/ctf-toolkit/ctf_cli.py" elf ./bin`（零依赖一键看架构、NX/PIE/RELRO/Canary、高危符号与全量线索字符串）；Linux 容器内配合 `file` + `checksec` + `ldd`。
2. **定位入口与约束**：反编译关键输入与内存操作函数（结合 `ctf-reverse`），并用 `seccomp-tools dump ./bin` 检查是否存在系统调用沙箱限制。
3. **动态基线复现**：使用 `pwntools`（`gdb.debug`）或 GDB `start` 停在入口，记录栈帧边界、缓冲长度与崩溃寄存器状态。

## 2. 专题参考路由表（按需读取）

| 二进制安全主题 | 专题文件 |
| :--- | :--- |
| **体检、glibc 环境对齐、GDB/pwntools 调试与常见坑排查** | [triage-and-env.md](triage-and-env.md) |
| **编译保护机制（NX/Canary/PIE/RELRO/Seccomp）、内存布局与 glibc 堆内部结构** | [mitigations-and-internals.md](mitigations-and-internals.md) |
| **高阶系统结构（SROP、Seccomp 跨架构、glibc `_IO_FILE`/FSOP、Kernel+QEMU、V8/eBPF）** | [advanced-topics.md](advanced-topics.md) |
| **多架构（ARM64/ARM32/MIPS/RISC-V）规范、QEMU 联合调试与堆诊断对照** | [multiarch-debugging.md](multiarch-debugging.md) |

## 3. 跨技能切换与反陷阱护栏
- **反编译与复杂混淆**：需要先看懂复杂算法/结构体/反调试逻辑 → 转 `ctf-reverse`（及 IDA/Ghidra MCP）。
- **Go 二进制协程栈保护 / 动态 POW**：遇到 Go 编译二进制传统思路触发 runtime panic，或远程要求先算哈希 POW → **立即加载 `ctf-anti-ai-trap`**（调用 `go_pwn_frame_helper.py` 与 `ctf_pow_solver.py`）。
- **AWD 二进制修补**：攻防赛需要对 ELF 实施最小安全修补保 SLA → 结合 `awd-playbook` 里的二进制防守清单。
