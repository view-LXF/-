# CTF-Agent-skills（Antigravity 本机原生配置完备版 v4.0）

专为直接装入本机 **Antigravity**（`~/.gemini/config/skills/`）或 **Claude Code** 打造的全方向 CTF 实战技能库 + 零依赖本地工具箱，无需在 Docker 内重建新 Agent，开箱即与本机 `ctf-anti-ai-trap` 协同工作。

---

## 核心特性（历经四轮重构打磨）

1. **高信噪比瘦身架构**：9 个技能主索引全部压缩在 35–60 行级别（较原版瘦身 **86.6%**），100% 保留底层 98 份专题正文供精准切片按需查阅，杜绝上下文膨胀与孤例幻觉。
2. **中英双语精准切片检索（`ctf_cli.py search`）**：内置 60+ 组中英 CTF 术语同义词扩展器，直接搜中文（如“原型链污染”“位平面隐写”“格密码”“盲注”“反序列化”）即可秒级命中 2.1 MB 英文核心弹药的精确起止行号。
3. **无视工作目录（CWD）的统一 7 件套 CLI（`ctf_cli.py`）**：彻底消除相对路径找不到工具的坑，支持从任意题目目录直接调用：
   - `search`（双语精准行号检索）、`file`（魔数/熵/尾部切分/ZIP 伪加密修复）、`png`（IHDR 宽高 CRC 爆破/Chunk/位平面扫描）、`codec`（多层编码/仿射模逆/XOR/Unicode 隐写）、`rsa`（RSA 常规一键体检）、`elf`（Windows/Linux 零依赖 ELF 体检）、`hid`（USB HID 键鼠流量还原）。
4. **物理加固 16 份历史英文专题**：对含过时老工具（`uncompyle6`/`hashpumpy`/`PadBuster`/`PEDA`/`pyrasite`）与人工 GUI（`Stegsolve`/`Audacity`/`GIMP`/`010 Editor`/`qsstv`）的底层文档自动注入“AI 现代 CLI/Python 替代护栏”。
5. **全赛道均衡补强**：补齐国内高频赛事专题（ThinkPHP/Webman/PHP 原生类/Java 生态、国密 SM2/SM3/SM4、Web 管理端加密流量/`bkcrack`/中文隐写）、完整 `ctf-pwn`（保护/环境对齐/glibc 堆结构/SROP/Seccomp/`_IO_FILE`/Kernel/ARM/MIPS/RISC-V 多架构调试）与 `ctf-ai-osint`（AI/ML 模型静态审计/对抗样本/LLM 边界/OSINT/Flutter/小程序）。
6. **一键安装 + 8 项离线回归考场**：提供 `install.ps1` / `install.sh` 一键同步至本机技能目录并自动配置 `$CTF_TOOLKIT`；配套 7 项单元测试 + 8 项回归考场（含双语检索与跨 CWD 子进程实跑验证）。

---

## 一键安装到本机 Antigravity（推荐）

### Windows PowerShell
```powershell
.\install.ps1
```
默认将 9 个技能与 `ctf-toolkit` 安装至 `$env:USERPROFILE\.gemini\config\skills\`（完全保留你已有的 `ctf-anti-ai-trap` 等其他技能），写入用户级环境变量 `CTF_TOOLKIT`，并自动切换到 `%TEMP%` 目录执行跨 CWD 端到端自检。

### Linux / macOS
```bash
bash ./install.sh
```

---

## 目录全景（9 个技能 + 统一 CLI 工具箱 + 回归考场 + 可选工具容器）

| 目录 | 定位 | 核心内容 |
| :--- | :--- | :--- |
| `ctf-playbook/` | **总控大脑** | 30 秒首三招分诊矩阵、符号化假说树、Coordinator 自检、老工具/GUI 替代对照表、Flag 三重验证与 `ctf-anti-ai-trap` 协同 |
| `awd-playbook/` | **AWD 攻防加固** | 开局 30 分钟清单、最小 diff Patch、PHP 轻量 WAF、Python3 文件监控与自动回滚、流量复盘与全栈（含 ELF）加固 |
| `ctf-web/` | **Web 弹药库（25 文件）** | 45 行精简索引 + 24 个专题（含 `domestic-frameworks.md`） |
| `ctf-crypto/` | **Crypto 弹药库（21 文件）** | 39 行精简索引 + 20 个专题（含 `domestic-sm.md` 国密专题） |
| `ctf-reverse/` | **Reverse 弹药库（23 文件）** | 41 行精简索引 + 22 个专题，严禁 `head` 截断、伪代码优先 |
| `ctf-forensics/` | **Forensics 弹药库（16 文件）** | 41 行精简索引 + 15 个专题（含 `domestic-forensics.md`） |
| `ctf-misc/` | **Misc 弹药库（14 文件）** | 40 行精简索引 + 13 个专题（PyJail/BashJail/编码/音频/SDR/DNS/游戏/提权/CTFd API） |
| `ctf-pwn/` | **Pwn 弹药库（5 文件）** | 37 行精简索引 + 体检与 `patchelf`/GDB + 保护与 glibc 堆 + 高阶（SROP/Seccomp/`_IO_FILE`/Kernel）+ 多架构（ARM/MIPS/RISC-V）QEMU 调试 |
| `ctf-ai-osint/` | **新赛道技能（3 文件）** | 29 行精简索引 + `ai-ml-ctf.md`（模型静态审计/权重提取/PGD/LLM 边界）+ `osint-mobile-playbook.md`（OSINT/APK/Flutter/UniApp/小程序） |
| `ctf-toolkit/` | **零依赖 7 件套 + `ctf_cli.py`** | 统一入口 `ctf_cli.py <search\|file\|png\|codec\|rsa\|elf\|hid>` + 7 项 `tests/test_toolkit.py` |
| `benchmark/` | **8 项离线回归考场** | `run_benchmark.py`（6 大方向求解 + 中英双语检索 + 跨无关工作目录子进程实跑） |
| `docker/` | **可选原生 Linux 工具参考** | 仅在 Windows 宿主机需跑 `gdb`/`tshark`/`binwalk`/`zsteg` 等原生 Linux CLI 时按需选用（非必需） |

---

## 日常使用速查（任意目录可执行）

```powershell
# 1. 双语精准检索弹药库（直接返回文件与精确起止行号）
python "$HOME\.gemini\config\skills\ctf-toolkit\ctf_cli.py" search "原型链污染"
python "$HOME\.gemini\config\skills\ctf-toolkit\ctf_cli.py" search "位平面隐写" --skill ctf-forensics

# 2. 文件魔数 / PNG 宽高 CRC 修复 / 多层编码 / RSA / ELF / USB HID
python "$HOME\.gemini\config\skills\ctf-toolkit\ctf_cli.py" file .\mystery.png --extract-tail .\work\tail.zip
python "$HOME\.gemini\config\skills\ctf-toolkit\ctf_cli.py" png .\broken.png --fix-out .\work\fixed.png --bitplanes
python "$HOME\.gemini\config\skills\ctf-toolkit\ctf_cli.py" codec .\cipher.txt --prefix flag
python "$HOME\.gemini\config\skills\ctf-toolkit\ctf_cli.py" rsa --n <N> --e <E> --c <C>
python "$HOME\.gemini\config\skills\ctf-toolkit\ctf_cli.py" elf .\chall
python "$HOME\.gemini\config\skills\ctf-toolkit\ctf_cli.py" hid .\hid_hex.txt --mode keyboard

# 3. 回归验证
python .\ctf-toolkit\tests\test_toolkit.py
python .\benchmark\run_benchmark.py
```
