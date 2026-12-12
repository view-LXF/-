# CTF-Agent-skills（工程化实战重构版 v2.1）

本套件由原始 `CTF-Agent-skills.zip` 经历**两轮深度重构**而成：
1. **第一轮（去耦清洗）**：剔除 19 个不存在的私有 `ctf_*` 工具幻觉、私有 `coach` 后端状态机、单场新生赛（`CWNU`）脏数据、过拟合 `admin` 爆破死规则与全部跨目录断链。
2. **第二轮（工程升级）**：彻底解决“2.2 MB 纯辞典、主索引噪音爆炸、缺 Pwn、半残废脚本、缺固化容器环境”五大硬伤，建成 **“前置护栏 + 离线工具箱 + 容器环境 + 精简弹药库”** 的实战架构。

---

## 目录全景（8 个技能 + 本地工具箱 + 容器/MCP 环境）

| 目录 | 角色 | 核心内容 |
| :--- | :--- | :--- |
| `ctf-playbook/` | **总控大脑** | 30 秒首三招分诊矩阵、符号化假说树、Coordinator 自检、盲通道纪律、Flag 三重验证、中文 Writeup 模板与 `ctf-anti-ai-trap` 协同 |
| `awd-playbook/` | **AWD 攻防加固** | 开局 30 分钟清单、最小 diff Patch、PHP 轻量 WAF、Python3 文件完整性监控与自动回滚、异常驻留排查、流量复盘与 PHP/Java/Python/Go/Node/ELF 全栈加固 |
| `ctf-pwn/` | **补齐的 Pwn 模块** | 精简路由索引 + 体检与 glibc/patchelf/GDB 环境对齐指南 + 保护机制/glibc 堆演进（2.23–2.39 Safe-Linking）/二进制 Patch 参考 |
| `ctf-web/` | **Web 弹药库（24 文件）** | 主索引压降至 **44 行**（原 245 行，保留全部 23 个专题正文），移除半残废 `async_fuzz.py`，无缝挂接本地工具箱与 `ctf-anti-ai-trap` |
| `ctf-crypto/` | **Crypto 弹药库（20 文件）** | 主索引压降至 **38 行**（原 333 行，保留全部 19 个专题正文），纯 Python（`fpylll`/`sympy`/`z3`）优先 |
| `ctf-reverse/` | **Reverse 弹药库（23 文件）** | 主索引压降至 **40 行**（原 197 行，保留全部 22 个专题正文），严禁 `head` 截断、伪代码优先 |
| `ctf-forensics/` | **Forensics 弹药库（15 文件）** | 主索引压降至 **40 行**（原 380 行，保留全部 14 个专题正文），首步直调 `file_triage.py`、超大流量交 `ctf-anti-ai-trap` |
| `ctf-misc/` | **Misc 弹药库（14 文件）** | 主索引压降至 **40 行**（原 514 行，保留全部 13 个专题正文），首步直调 `file_triage.py` + `codec_hunter.py` |
| `ctf-toolkit/` | **零依赖本地诊断工具箱** | 3 个经 `unittest` 全量验证的跨平台工具（Windows/Linux 直接跑）：<br>• `file_triage.py`：魔数/Shannon 熵/零字节率/内嵌签名/PNG 尾部自动切分/ZIP 伪加密检测与一键修复<br>• `codec_hunter.py`：多层 Base/Hex/URL/HTML 递归剥离 + 凯撒/ROT47/仿射 12×26 自动模逆 + 单字节 XOR + Unicode Tags/VS 隐写<br>• `binary_triage.py`：纯标准库解析 ELF32/64 架构、PIE/NX/RELRO/Canary、编译器指纹、高危导入与全量线索串（零截断） |
| `docker/` | **固化容器与 MCP 模板** | 一键构建 `ctf-workbench` Linux 容器的 `Dockerfile`（固化 GDB/pwndbg/patchelf/seccomp-tools/tshark/binwalk/zsteg/pwntools/fpylll/z3/unicorn）+ Playwright/Ghidra/IDA/Burp MCP 接入示例 `mcp-examples.json` |

---

## 快速验证与安装

### 1. 运行本地工具箱单元测试（验证 0 依赖直接可用）
```powershell
$env:PYTHONUTF8 = "1"
python .\ctf-toolkit\tests\test_toolkit.py
```

### 2. 工具箱日常用法示例
```powershell
# 鉴定可疑文件、自动切出 PNG 尾部并修复 ZIP 伪加密
python .\ctf-toolkit\file_triage.py .\mystery.png --extract-tail .\work\tail.zip
python .\ctf-toolkit\file_triage.py .\work\tail.zip --fix-zip .\work\fixed.zip

# 自动剥离多层编码 / 仿射密码 / 单字节 XOR / Unicode 隐写
python .\ctf-toolkit\codec_hunter.py .\cipher.txt --prefix flag

# Windows 下零依赖体检 Linux ELF 二进制
python .\ctf-toolkit\binary_triage.py .\chall
```

### 3. 安装到 Antigravity
将本目录下的 **8 个技能文件夹**（`ctf-playbook`、`awd-playbook`、`ctf-pwn`、`ctf-web`、`ctf-crypto`、`ctf-reverse`、`ctf-forensics`、`ctf-misc`）以及 `ctf-toolkit`、`docker` 一并放入或同步到你的技能根目录（如 `C:\Users\<用户名>\.gemini\config\skills\`），建议与 `ctf-anti-ai-trap` 搭配使用：
- **先实证、后查书**：开题先走 `ctf-playbook` + `ctf-toolkit` 物理诊断；遇魔改/反代/VM/POW/大流量立刻切 `ctf-anti-ai-trap`；确认大类后再按需 `grep` 六大方向专题文档。

### 4. 构建 Linux 容器环境（打 Pwn / 逆向 / 取证强烈建议）
详见 [docker/README.md](docker/README.md)。
