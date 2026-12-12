# CTF-Agent-skills（本机原生配置加固版 v5.0）

面向直接装入本机 **Antigravity**（`~/.gemini/config/skills/`）、**Claude Code** 或 **Codex** 的全方向 CTF 技能库与跨平台本地诊断工具箱，无需在 Docker 内重建新 Agent。

> **版本与依赖口径（D01 / D02）**：
> - **整包版本**：`v5.0`（各模块元信息中 `suite_version: "5.0"`；统计口径仅计入 7 个专项下的 **100 篇专题文档**，不含 9 个 `SKILL.md` 与 `README.md`）。
> - **基础依赖**：Python 3.9+ 标准库即可运行 `ctf_cli.py` 全部 7 个子命令的基础功能（`search`、`file`、`png` 基础结构与 IHDR 修复、`codec`、`rsa`、`elf`、`hid`）。
> - **可选扩展**：`png --bitplanes` 位平面扫描与图片解码核验需可选安装 `Pillow`（未安装时基础诊断仍正常输出，位平面项显式标记 `dependency_missing`）；原生 Linux 工具（`gdb`/`tshark`/`binwalk`/`exiftool`）与 `SageMath` 属外部另备环境。

---

## 目录全景（9 个技能入口 + 100 篇专题 + 统一工具箱 + 验收套件）

| 目录 | 角色 | 入口行数 | 专题篇数 | 核心内容 |
| :--- | :--- | :---: | :---: | :--- |
| `ctf-playbook/` | **总控大脑** | 110 | — | 目标优先分诊、任务隔离状态、独立约束验算、去预设交付模板、老工具/GUI 现代替代对照 |
| `awd-playbook/` | **授权 AWD 加固** | 208 | — | 三段式边界（审阅/方案/实施）、版本化观测优先监控 `scripts/awd_fimon.py`、脱敏观察优先 PHP 过滤、全栈加固 |
| `ctf-web/` | **Web 专项** | 44 | 24 | 离线源码与授权在线分界，含 `domestic-frameworks.md` 国内框架审计清单 |
| `ctf-crypto/` | **Crypto 专项** | 43 | 20 | 编码与数学分流、强制独立验算，含国密 `domestic-sm.md` |
| `ctf-reverse/` | **Reverse 专项** | 41 | 22 | 只读静态与隔离运行分界、分页线索，含反编译/Unicorn/MCP 参考 |
| `ctf-forensics/` | **Forensics 专项** | 45 | 15 | 先看体积选流式预算、原件只读保护，含 `domestic-forensics.md` |
| `ctf-misc/` | **Misc 专项** | 45 | 13 | 专项优先、文本与路径区分、CTFd 只读查询与高代价写操作严格隔离 |
| `ctf-pwn/` | **Pwn 专项** | 38 | 4 | 副本与隔离执行边界、libc 对齐、glibc 堆机制、SROP/Kernel、多架构 QEMU 联合调试 |
| `ctf-ai-osint/` | **AI/OSINT/Mobile** | 37 | 2 | 多格式模型静态分流（Safetensors/ONNX/PyTorch/Pickle）、OSINT 溯源、Mobile 解包 |
| `ctf-toolkit/` | **统一工具箱** | — | — | `_common.py` + `ctf_cli.py` + 7 大工具（`kb_search`/`file_triage`/`png_doctor`/`codec_hunter`/`rsa_triage`/`binary_triage`/`usb_hid_decode`）+ `tests/test_toolkit.py` |
| `benchmark/` | **离线回归验收** | — | — | `run_benchmark.py`（动态从注册表统计用例，覆盖全部 7 子命令与中英检索质量）+ `agent_eval_protocol.md`（盲评对照实验方案） |
| `docker/` | **可选工具参考** | — | — | 仅存于源码仓库（安装脚本不复制）；`Dockerfile` 标注待实机构建验证，默认不含 `SageMath` 与 `pwndbg` |

> **宿主兼容性状态（E01）**：全部 9 个 `SKILL.md` 的 YAML Frontmatter 已统一仅保留 `name`、`description`、`license`、`metadata` 标准字段（环境建议移入正文），兼容 Antigravity、Claude Code 与本地 `quick_validate.py` 规则；未实测的第三方宿主环境视为“待验证”。

---

## 一键安全安装与升级（原子切换 + 备份 + 失败自动回滚）

安装脚本会自动检查源目标重叠与符号链接越界、先在暂存目录完成 9 入口 + 7 子命令跨目录预检、备份已有同名目录，任何失败自动恢复旧版本与原环境变量，且不修改无关技能（如本机另装的 `ctf-anti-ai-trap`）。

### Windows PowerShell
```powershell
# 在仓库根目录执行（默认安装到 $env:USERPROFILE\.gemini\config\skills）
.\install.ps1

# 安装到自定义目录且不改用户级环境变量（适合沙盒试装）
.\install.ps1 -TargetDir "D:\my skills\ctf" -NoUserEnv
```

### Linux / macOS
```bash
# 在仓库根目录执行（默认安装到 $HOME/.gemini/config/skills）
bash ./install.sh

# 安装到自定义目录
bash ./install.sh "$HOME/custom-skills"
```

---

## 命令速查：已安装用户 vs 源码维护者（D04）

### A. 已安装用户（可在任意题目工作目录直接运行，不依赖仓库文件）

工具箱路径解析顺序：`"$CTF_TOOLKIT/ctf_cli.py"` → 技能相邻目录 `ctf-toolkit/ctf_cli.py` → 默认 `"$HOME/.gemini/config/skills/ctf-toolkit/ctf_cli.py"`。

**Windows PowerShell 示例（直接复制可用）：**
```powershell
$CLI = if ($env:CTF_TOOLKIT) { Join-Path $env:CTF_TOOLKIT "ctf_cli.py" } else { Join-Path $env:USERPROFILE ".gemini\config\skills\ctf-toolkit\ctf_cli.py" }

# 1. 双语精准检索（返回完整 CommonMark 章节、精确行号与文档顶部现代替代护栏）
python "$CLI" search "原型链污染" --skill ctf-web --top 3
python "$CLI" search "摩尔斯电码" --skill ctf-misc --top 3

# 2. 无副作用单步编码解码演示
python "$CLI" codec --text "ZmxhZ3tkZW1vX29rfQ=="

# 3. 常规 RSA 独立验算演示（e=3, m=42, n=3233, c=2401）
python "$CLI" rsa --n 3233 --e 3 --c 2401

# 4. 本地附件诊断（输出必须指向新文件，原件绝不被覆盖）
python "$CLI" file .\sample.png --extract-tail .\work\tail.bin
python "$CLI" png .\broken.png --fix-out .\work\fixed.png --bitplanes
python "$CLI" elf .\chall --offset 0 --limit 80
python "$CLI" hid .\usb_hex.txt --mode keyboard
```

**Linux / macOS Shell 示例：**
```bash
CLI="${CTF_TOOLKIT:-$HOME/.gemini/config/skills/ctf-toolkit}/ctf_cli.py"

python3 "$CLI" search "鼠标流量" --skill ctf-forensics --top 3
python3 "$CLI" codec --text "ZmxhZ3tkZW1vX29rfQ=="
python3 "$CLI" rsa --n 3233 --e 3 --c 2401
python3 "$CLI" file ./sample.png --extract-tail ./work/tail.bin
```

### B. 源码维护者（在仓库根目录运行全套校验与回归）

> 注：`benchmark/` 仅存于源码仓库，不会随安装脚本分发到用户技能目录；离线回归测试验证的是**工具正确性、安全边界、检索切片完整性与安装回滚机制**，不用于推算真实比赛解题率（模型净收益评测见 [benchmark/agent_eval_protocol.md](benchmark/agent_eval_protocol.md)）。

**Windows PowerShell：**
```powershell
$env:PYTHONUTF8 = "1"
$env:PYTHONDONTWRITEBYTECODE = "1"
python .\ctf-toolkit\tests\test_toolkit.py
python .\benchmark\run_benchmark.py --json-out .\work\bench_report.json
```

**Linux / macOS：**
```bash
PYTHONUTF8=1 PYTHONDONTWRITEBYTECODE=1 python3 ./ctf-toolkit/tests/test_toolkit.py
PYTHONUTF8=1 PYTHONDONTWRITEBYTECODE=1 python3 ./benchmark/run_benchmark.py --json-out ./work/bench_report.json
```
