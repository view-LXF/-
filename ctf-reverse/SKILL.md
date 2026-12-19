---
name: ctf-reverse
description: >-
  CTF 逆向工程与二进制逻辑还原路由索引。覆盖 ELF/PE/Mach-O/APK 原生库/WASM/固件/Python 字节码/.NET/Go/Rust/自定义 VM、
  反编译（IDA/Ghidra/r2/JADX MCP）、动态调试、仿真（Unicorn/Qiling）、符号执行（angr/Z3）与反调试/MBA 化简。
license: MIT
metadata:
  author: Lukasz Jagiello (hardened v5.0)
  suite_version: "5.0"
---

# CTF Reverse 路由索引（v5.0）

> **对外分享**　只引用获准公开的最小片段。检查软件许可证信息、调试符号中的用户目录、构建服务器地址和截图侧栏。未获授权的二进制、源码与调试数据库不随稿附送。

> **核心纪律（S03 / B01）**：
> 1. **明确只读静态分析与运行未知附件的界限**：仅要求识别格式、结构或逻辑解释的只读任务，**严禁执行未知二进制附件**；确需运行/调试时，仅在获准、可丢弃的隔离环境操作**只读原件的副本**。
> 2. **用显式分页替代隐式截断**：永远不要对 `strings`/`objdump` 使用 `| head` 截断并下“无特征”结论；使用 `ctf_cli.py elf` 时务必核查 `signal_strings_truncated` 与 `next_offset` 按需分页续读，并区分真实符号表符号与纯文本线索。
> 3. **伪代码优先于汇编 & 精准切片查书**：优先反编译伪 C/Java；查专题先跑 `python "$CTF_TOOLKIT/ctf_cli.py" search "<关键词>" --skill ctf-reverse` 拿精确行号。

## 1. 首三步快速分诊（只读优先）
1. **静态只读体检**：对 ELF 跑 `python "$CTF_TOOLKIT/ctf_cli.py" elf <bin>`（看架构/位宽/端序/保护/真实符号表/全量分页线索串）；对非 ELF（PE/Mach-O/APK/WASM/壳）跑 `python "$CTF_TOOLKIT/ctf_cli.py" file <bin>`。
2. **定位校验逻辑与比较方向**：先分清 `transform(input) == target`（逆变换/Z3）还是 `transform(target) == flag`（静态复现或隔离仿真），警惕前置诱饵（Decoy）校验。
3. **仅在获准隔离环境中按需升级动态手段**：简单校验优先纯静态逆算或 Z3；仅当静态受阻且具备隔离条件时，再对副本使用 `ltrace`/`strace`、GDB 断点、Unicorn 仿真或 Frida。

## 2. 专题参考路由表（按需切片读取）

| 逆向主题 | 专题文件 |
| :--- | :--- |
| **静态与反编译工具（GDB/Ghidra/IDA/r2/Binja/Unicorn/WASM/APK/.NET）** | [tools.md](tools.md)、[radare2-r2pipe.md](radare2-r2pipe.md)、[tools-mcp.md](tools-mcp.md) |
| **动态分析与符号执行（Frida/angr/lldb/x64dbg）** | [tools-dynamic.md](tools-dynamic.md) |
| **CPU 仿真与侧信道（Unicorn 全手册、Qiling、Triton、Pin、LD_PRELOAD）** | [unicorn-emulation.md](unicorn-emulation.md)、[tools-emulation.md](tools-emulation.md) |
| **进阶工具（VMP/Themida、BinDiff、去混淆、GDB Python/rr、Patch）** | [tools-advanced.md](tools-advanced.md)、[tools-advanced-2.md](tools-advanced-2.md) |
| **反调试、反分析与 MBA 表达式化简** | [anti-analysis.md](anti-analysis.md)、[anti-analysis-ctf.md](anti-analysis-ctf.md)、[mba-simplification.md](mba-simplification.md) |
| **常见二进制模式与运行时 Oracle（自定义 VM/自修改/信号链/格式串 VM）** | [patterns.md](patterns.md)、[patterns-runtime.md](patterns-runtime.md) |
| **大型多模块原生程序分析（函数指针表/非连续分派/批量静态提取/多检查点核验）** | [large-native-binaries.md](large-native-binaries.md) |
| **竞赛专题案例库（仅常规手段受阻时用 `search` 精准检索）** | [patterns-ctf.md](patterns-ctf.md)、[patterns-ctf-2.md](patterns-ctf-2.md)、[patterns-ctf-3.md](patterns-ctf-3.md)、[field-notes.md](field-notes.md) |
| **语言与运行时特化（Go/Rust/Swift/C++/Python 字节码/Pyarmor/Unity/APK/Electron/Node）** | [languages.md](languages.md)、[languages-compiled.md](languages-compiled.md)、[languages-platforms.md](languages-platforms.md) |
| **平台与硬件架构（macOS/iOS/嵌入式固件/驱动/游戏引擎/ARM64/RISC-V）** | [platforms.md](platforms.md)、[platforms-hardware.md](platforms-hardware.md) |

## 3. 跨技能转交、可选协作与环境说明
- **可选外部协作（T03）**：遇到庞大 switch-case 私有 VM 或魔改加密常数时，若本机另行安装了 `ctf-anti-ai-trap` 可选用其无先验 Z3 求解工作流；未安装时直接提取微指令语义并用 Z3 独立建模正向验算。
- **跨方向转交**：仅需识别移动应用壳/资源/小程序 → `ctf-ai-osint`；内存安全缺陷与交互调试 → `ctf-pwn`；数论/现代密码 → `ctf-crypto`；磁盘/内存取证 → `ctf-forensics`。
- **运行环境建议**：`ctf_cli.py elf`/`file` 纯 Python 3 零依赖离线运行；ELF 动态调试、angr/r2 等建议在 Linux/WSL 或隔离容器中使用。
