# CTF-Agent-skills（实战完全体 v3.0）

本套件由原始 `CTF-Agent-skills.zip` 经历**三轮工程重构**而成：
1. **v2.0（去耦清洗）**：剔除 19 个私有 `ctf_*` 工具幻觉、私有 `coach` 状态机、单场赛事硬编码与全部过拟合死规则/断链。
2. **v2.1（架构瘦身）**：五大主索引瘦身 **86.6%**（137.4 KB → 18.4 KB），补齐 `ctf-pwn`、基础工具箱与 Docker/MCP 模板。
3. **v3.0（完全体补全）**：
   - 修复 `docker/Dockerfile` 实机包名（`libimage-exiftool-perl`）与单文件 `GEF` 零报错初始化，清理全库 47 处 `<!-- audit-ok -->` 噪音，并在总控中建立**老工具/GUI → AI 现代 CLI/Python 替代对照表**；
   - 本地零依赖工具箱 `ctf-toolkit/` 扩充至 **7 件套**（新增 `kb_search.py` 精确行号切片检索、`png_doctor.py` IHDR 宽高 CRC 爆破与位平面扫描、`rsa_triage.py` RSA 常规一键求解、`usb_hid_decode.py` USB HID 键鼠还原），全量通过 `unittest`；
   - 补齐**国内高频赛事专项**（Web：`domestic-frameworks.md`；Crypto：国密 `domestic-sm.md`；Forensics：`domestic-forensics.md`）、**高阶 Pwn 专题**（`ctf-pwn/advanced-topics.md`）与**新兴赛道技能**（`ctf-ai-osint/`：AI/LLM、OSINT、Mobile）；
   - 新增 **6 大方向离线回归考场** `benchmark/run_benchmark.py`，每次改动一键验证端到端求解能力。

---

## 目录全景（9 个技能 + 7 件套工具箱 + 容器/MCP + 回归考场）

| 目录 | 定位 | 核心内容 |
| :--- | :--- | :--- |
| `ctf-playbook/` | **总控大脑** | 30 秒首三招分诊矩阵、符号化假说树、Coordinator 自检、老工具/GUI 现代替代对照表、盲通道纪律、Flag 三重验证与 `ctf-anti-ai-trap` 协同 |
| `awd-playbook/` | **AWD 攻防加固** | 开局 30 分钟清单、最小 diff Patch、PHP 轻量 WAF、Python3 文件完整性监控与自动回滚、流量复盘与 PHP/Java/Python/Go/Node/ELF 全栈加固 |
| `ctf-web/` | **Web 弹药库（25 文件）** | 45 行精简索引 + 24 个专题正文（含 `domestic-frameworks.md` 国内 PHP/Java 架构审计清单） |
| `ctf-crypto/` | **Crypto 弹药库（21 文件）** | 39 行精简索引 + 20 个专题正文（含 `domestic-sm.md` 国密 SM2/SM3/SM4 专题），纯 Python 优先 |
| `ctf-reverse/` | **Reverse 弹药库（23 文件）** | 41 行精简索引 + 22 个专题正文，严禁 `head` 截断、伪代码优先 |
| `ctf-forensics/` | **Forensics 弹药库（16 文件）** | 41 行精简索引 + 15 个专题正文（含 `domestic-forensics.md` 流量协议特征/`bkcrack`/中文隐写） |
| `ctf-misc/` | **Misc 弹药库（14 文件）** | 40 行精简索引 + 13 个专题正文（PyJail/BashJail/编码/音频/SDR/DNS/游戏/提权/CTFd API） |
| `ctf-pwn/` | **Pwn 弹药库（4 文件）** | 36 行精简索引 + 体检与 `patchelf`/GDB 对齐 + 保护与 glibc 2.23–2.39 堆演进 + `advanced-topics.md`（SROP/Seccomp/`_IO_FILE`/Kernel+QEMU/V8/eBPF） |
| `ctf-ai-osint/` | **新赛道技能（1 文件）** | AI/LLM 边界与 `pickletools` 模型静态审计、OSINT 5 步溯源、Mobile（APK/Flutter/UniApp/微信小程序）分诊 |
| `ctf-toolkit/` | **零依赖本地 7 件套工具箱** | `file_triage.py`、`png_doctor.py`、`codec_hunter.py`、`rsa_triage.py`、`binary_triage.py`、`usb_hid_decode.py`、`kb_search.py` + `tests/test_toolkit.py` |
| `docker/` | **固化容器与 MCP 模板** | Ubuntu 24.04 `Dockerfile`（已修包名与 GEF）+ Playwright/Ghidra/IDA/Burp MCP 接入示例 `mcp-examples.json` |
| `benchmark/` | **离线微型回归考场** | `run_benchmark.py`（6 大方向 6 道离线微型考题自动求解与知识库切片检索验证） |

---

## 快速验证与使用

### 1. 一键运行全部单元测试与离线回归考场
```powershell
$env:PYTHONUTF8 = "1"
python .\ctf-toolkit\tests\test_toolkit.py
python .\benchmark\run_benchmark.py
```

### 2. 7 件套高频工具速查
```powershell
# 1) 知识库精准切片检索（返回文件 + 章节标题 + 精确行号，告别通读 1300 行大文件）
python .\ctf-toolkit\kb_search.py "WeasyPrint SSRF" --skill ctf-web

# 2) 文件魔数/熵/尾部切分/ZIP 伪加密诊断修复
python .\ctf-toolkit\file_triage.py .\mystery.png --extract-tail .\work\tail.zip
python .\ctf-toolkit\file_triage.py .\work\tail.zip --fix-zip .\work\fixed.zip

# 3) PNG 全 Chunk/文本块/IHDR 宽高 CRC 自动爆破修复/位平面扫描（替代 Stegsolve）
python .\ctf-toolkit\png_doctor.py .\broken.png --fix-out .\work\fixed.png --bitplanes

# 4) 多层编码/仿射 12x26 自动模逆/单字节 XOR/Unicode 隐写提取
python .\ctf-toolkit\codec_hunter.py .\cipher.txt --prefix flag

# 5) RSA 常规一键体检（低指数/Wiener/Fermat/Pollard p-1/小因子/共模/共因子/p^2+q^2）
python .\ctf-toolkit\rsa_triage.py --n <N> --e <E> --c <C>

# 6) ELF 二进制零依赖离线静态体检（Windows 直接可用，全量串不截断）
python .\ctf-toolkit\binary_triage.py .\chall

# 7) USB HID 键鼠流量一键还原（含 Shift/CapsLock/Backspace）
python .\ctf-toolkit\usb_hid_decode.py .\hid_hex.txt --mode keyboard
```

### 3. 安装到 Antigravity
将本目录下的 **9 个技能文件夹**（`ctf-playbook`、`awd-playbook`、`ctf-web`、`ctf-crypto`、`ctf-reverse`、`ctf-forensics`、`ctf-misc`、`ctf-pwn`、`ctf-ai-osint`）与 `ctf-toolkit`、`docker` 同步到你的技能目录（例如 `C:\Users\<用户名>\.gemini\config\skills\`），并与 `ctf-anti-ai-trap` 搭配使用。

### 4. 构建 Linux 容器环境
详见 [docker/README.md](docker/README.md)。
