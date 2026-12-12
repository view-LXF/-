---
name: ctf-reverse
description: >-
  CTF 逆向工程与二进制逻辑还原路由索引。覆盖 ELF/PE/Mach-O/APK/WASM/固件/Python 字节码/.NET/Go/Rust/自定义 VM、
  反编译（IDA/Ghidra/r2/JADX MCP）、动态调试（GDB/Frida）、仿真（Unicorn/Qiling）、符号执行（angr/Z3）与反调试/MBA 化简。
license: MIT
compatibility: Antigravity / Claude Code（Python 3 + capstone/unicorn/z3；ELF 动态调试与 r2/angr 建议在 Linux/Docker 容器内运行）
metadata:
  author: Lukasz Jagiello (slimmed & hardened)
---

# CTF Reverse 路由索引（精简版）

> **核心铁律**：
> 1. **严禁截断侦察输出**：永远不要对 `strings`、`objdump`、`nm` 的输出使用 `| head` 截断并据此下“无 Flag/无特征”结论，必须用 `grep -inE` 过滤或显式分页。
> 2. **伪代码优先于汇编**：有 IDA/Ghidra/r2ghidra/JADX 反编译器时先看伪 C/Java，仅在强混淆、手写汇编、反编译失真或微指令级细节时下钻汇编。
> 3. **先定比较方向**：先分清 `transform(input) == target`（逆变换/Z3）还是 `transform(target) == flag`（直接运行或内存 Dump）。
> 4. **精准切片查阅**：查专题手法优先跑 `python "$HOME/.gemini/config/skills/ctf-toolkit/ctf_cli.py" search "<关键词>" --skill ctf-reverse` 拿精确行号再读，不整篇通读 1300 行文档。

## 1. 首三步快速分诊
1. **文件与壳判定**：先运行本地工具 `python "$HOME/.gemini/config/skills/ctf-toolkit/ctf_cli.py" elf <bin>`（ELF 一键看架构/保护/高危符号/全量线索串，绝不 `head` 截断）或 `python "$HOME/.gemini/config/skills/ctf-toolkit/ctf_cli.py" file <bin>`（非 ELF 查魔数/熵/内嵌签名），识别架构（x86/ARM/MIPS/RISC-V）、加壳（UPX/PyInstaller）与语言栈（C/C++/Go/Rust/Python/.NET/APK/WASM）。
2. **最便宜验证**：能直接跑的先试 `ltrace` / `strace` 或在最终 `strcmp`/`memcmp` 处下断点 Dump 内存计算结果（注意排查前端诱饵 Decoy 校验）。
3. **选工具链**：简单校验 → 反编译 + Python 逆算/Z3；反调试重/跨架构/无 OS 壳 → Unicorn 仿真；多分支约束 → angr / Z3。

## 2. 专题参考路由表（按需读取）

| 逆向主题 | 专题文件（先 `grep` 关键词再读区间） |
| :--- | :--- |
| **静态与反编译工具（GDB/Ghidra/IDA/r2/Binja/Unicorn/WASM/APK/.NET）** | [tools.md](tools.md)、[radare2-r2pipe.md](radare2-r2pipe.md)、[tools-mcp.md](tools-mcp.md) |
| **动态分析与符号执行（Frida/angr/lldb/x64dbg）** | [tools-dynamic.md](tools-dynamic.md) |
| **CPU 仿真与侧信道（Unicorn 全手册、Qiling、Triton、Pin、LD_PRELOAD）** | [unicorn-emulation.md](unicorn-emulation.md)、[tools-emulation.md](tools-emulation.md) |
| **进阶工具（VMP/Themida、BinDiff、去混淆、GDB Python/rr、Patch）** | [tools-advanced.md](tools-advanced.md)、[tools-advanced-2.md](tools-advanced-2.md) |
| **反调试、反分析与 MBA 表达式化简** | [anti-analysis.md](anti-analysis.md)、[anti-analysis-ctf.md](anti-analysis-ctf.md)、[mba-simplification.md](mba-simplification.md) |
| **常见二进制模式与运行时 Oracle（自定义 VM/自修改/信号链/格式串 VM）** | [patterns.md](patterns.md)、[patterns-runtime.md](patterns-runtime.md) |
| **竞赛专题案例库（仅在常规手段受阻时按关键词 `grep`）** | [patterns-ctf.md](patterns-ctf.md)、[patterns-ctf-2.md](patterns-ctf-2.md)、[patterns-ctf-3.md](patterns-ctf-3.md)、[field-notes.md](field-notes.md) |
| **语言与运行时特化（Go/Rust/Swift/C++/Python 字节码/Pyarmor/Unity/APK/Electron/Node）** | [languages.md](languages.md)、[languages-compiled.md](languages-compiled.md)、[languages-platforms.md](languages-platforms.md) |
| **平台与硬件架构（macOS/iOS/嵌入式固件/驱动/游戏引擎/ARM64/RISC-V）** | [platforms.md](platforms.md)、[platforms-hardware.md](platforms-hardware.md) |

## 3. 跨技能切换与反陷阱护栏
- **私有 VM / 魔改加密 / 庞大 switch-case**：严禁凭猜测套标准算法 → **立即加载 `ctf-anti-ai-trap`**，提取微指令语义后用 Z3 符号求解并正向验算。
- **跨方向转交**：逻辑已清晰转内存破坏/堆/ROP/内核利用 → `ctf-pwn`；核心是数论/格/现代密码 → `ctf-crypto`；核心是磁盘/内存取证 → `ctf-forensics`。
