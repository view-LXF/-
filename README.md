# CTF-Agent-skills（本机原生配置加固版 v5.0）

面向直接装入本机 **Antigravity**（`~/.gemini/config/skills/`）、**Claude Code** 或 **Codex** 的全方向 CTF 技能库与跨平台本地诊断工具箱，无需在 Docker 内重建新 Agent。

> **版本与依赖口径（D01 / D02）**：
> - **整包版本**：`v5.0`（各模块元信息中 `suite_version: "5.0"`；统计口径仅计入 7 个专项下的 **106 篇专题文档**，不含 10 个 `SKILL.md`、写作模板与 `README.md`）。
> - **基础依赖**：Python 3.9+ 标准库即可运行 `ctf_cli.py` 全部 7 个子命令的基础功能（`search`、`file`、`png` 基础结构与 IHDR 修复、`codec`、`rsa`、`elf`、`hid`）。
> - **可选扩展**：`png --bitplanes` 位平面扫描与图片解码核验需可选安装 `Pillow`（未安装时基础诊断仍正常输出，位平面项显式标记 `dependency_missing`）；原生 Linux 工具（`gdb`/`tshark`/`binwalk`/`exiftool`）与 `SageMath` 属外部另备环境。

---

## 目录全景（10 个技能入口 + 106 篇专题 + 统一工具箱 + 验收套件）

| 目录 | 角色 | 入口行数 | 专题篇数 | 核心内容 |
| :--- | :--- | :---: | :---: | :--- |
| `ctf-playbook/` | **总控大脑** | 112 | — | 目标优先分诊、任务隔离状态、独立约束验算、去预设交付模板、老工具/GUI 现代替代对照 |
| [`ctf-writeup/`](ctf-writeup/SKILL.md) | **比赛 WP 写作** | 44 | — | 从记录撰写单题题解、整场复盘与主办方交稿，分栏核对署名、赛中进展、赛后补解和平台反馈，检查公开版脱敏 |
| [`awd-playbook/`](awd-playbook/SKILL.md) | **授权 AWD 加固** | 211 | — | 文件监控默认只读，`enforce` 必须指定 `--immutable` 相对路径，扫描时 `--exclude` 追加到基线排除项。另含脱敏观察优先 PHP 过滤与全栈加固 |
| `ctf-web/` | **Web 专项** | 47 | 25 | 离线源码与授权在线分界，含 `domestic-frameworks.md` 国内框架审计与 `business-logic-and-state.md` 复杂业务逻辑状态机审计 |
| `ctf-crypto/` | **Crypto 专项** | 45 | 20 | 编码与数学分流、强制独立验算，含国密 `domestic-sm.md` |
| `ctf-reverse/` | **Reverse 专项** | 44 | 23 | 只读静态与隔离运行分界、分页线索，含反编译/Unicorn/MCP 与 `large-native-binaries.md` 大型多模块原生分析 |
| `ctf-forensics/` | **Forensics 专项** | 47 | 15 | 先看体积选流式预算、原件只读保护，含 `domestic-forensics.md` |
| `ctf-misc/` | **Misc 专项** | 47 | 13 | 专项优先、文本与路径区分、CTFd 只读查询与高代价写操作严格隔离 |
| `ctf-pwn/` | **Pwn 专项** | 44 | 8 | 副本与隔离执行边界、libc 对齐、结构体布局与调试差分、栈帧/格式化字符串/glibc 堆机制、SROP/Kernel、多架构 QEMU 调试 |
| `ctf-ai-osint/` | **AI/OSINT/Mobile** | 39 | 2 | 多格式模型静态分流（Safetensors/ONNX/PyTorch/Pickle）、OSINT 溯源、Mobile 解包 |
| `ctf-toolkit/` | **统一工具箱** | — | — | `_common.py` + `ctf_cli.py` + 7 大工具（`kb_search`/`file_triage`/`png_doctor`/`codec_hunter`/`rsa_triage`/`binary_triage`/`usb_hid_decode`）+ `tests/test_toolkit.py` |
| `benchmark/` | **离线回归验收** | — | — | `run_benchmark.py`（动态从注册表统计用例，覆盖全部 7 子命令与中英检索质量）+ `agent_eval_protocol.md`（盲评对照实验方案）+ `labs/`（Web/Pwn/原生逆向三轨参数化离线实验与判分器） |
| `docker/` | **可选工具参考** | — | — | 仅存于源码仓库（安装脚本不复制）；`Dockerfile` 标注待实机构建验证，默认不含 `SageMath` 与 `pwndbg` |

> **宿主兼容性状态（E01）**：全部 10 个 `SKILL.md` 的 YAML Frontmatter 已统一仅保留 `name`、`description`、`license`、`metadata` 标准字段（环境建议移入正文），兼容 Antigravity、Claude Code 与本地 `quick_validate.py` 规则；未实测的第三方宿主环境视为“待验证”。

---

## 写比赛 WP

安装后可以直接说“把这场 CTF 的笔记整理成 WP”，也可以在 Codex 中指定 `$ctf-writeup`。

- **单题公开稿**　“用 $ctf-writeup 把这道题的笔记和截图写成中文题解。保留关键中间值，隐藏 Flag，没有回执就说明平台状态未知。”
- **整场复盘**　“按方向整理这次比赛，列出各题的赛中进展、赛后补解和卡点。不要把补解计入比赛得分。”
- **主办方交稿**　“按附件模板润色现有 WP，保留队员署名，把缺失的验证材料列在最后。”

在工具箱中检索 `写ctf比赛wp` 可定位写作入口，检索 `WP模板` 或 `单题成稿示例` 可获取对应正文。平台状态缺少回执时记为 `UNKNOWN`，明确未提交时记为 `NOT_SUBMITTED`。

参见[题解模板与离线示例](ctf-writeup/references/formats.md)。写作技能可以单独使用，无需安装工具箱。默认只整理现有材料，不会自动提交答案或发布文章。

### 发布前检查

10 个技能入口分别说明了哪些信息不宜随稿公开。交接时使用脱敏副本，内部材料和公开稿分开保存。可在仓库根目录用 Python 3.9+ 对单份 UTF-8 文本做离线初筛。

```sh
python ctf-writeup/scripts/check_publication.py "公开稿.md"
```

脚本只读指定文件，不打开链接、不上传材料、不回显原文。它会按行号提示疑似 Flag、中英文会话及口令字段、私钥标记、本地路径、内部链接、邮箱、隐藏注释和附件。返回 `0` 表示未匹配已知标记，`1` 表示有待复核项，`2` 表示未能完成检查。图片和常见文档、压缩包链接会提示人工核对。跨行内容、自定义格式、附件内容和元数据仍需人工检查。

仓库中的 `benchmark/check_wp.py` 只适用于 E8 虚构样例。把题名、署名、平台状态各放一列，状态栏单独填英文状态码，说明写进依据栏。代码块里的示例表不计入成绩，示例和注释仍参与敏感内容检查。返回 `0` 表示初筛通过，`1` 表示样例检查未通过，`2` 表示文件读取或参数错误。

---

## 安装与升级

安装器在源目录、暂存目录与最终安装目录核对 WP 模板、界面配置和公开稿检查脚本。切换前检查 10 个技能入口和 7 个子命令。入口为零字节或目标下有同名普通文件时停止安装。通过检查后按目录备份并替换同名项。

请暂停使用这些技能后再升级，切换期间可能同时看到新旧版本。脚本捕获到切换或复检错误时会尝试回滚。断电、进程被终止或文件被锁定时可能需要从备份手动恢复。升级前请另存本地改动，完成后核对安装日志和备份路径。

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

# 1. 双语精准检索（返回标题、行号和预览，按起止行号读取原文）
python "$CLI" search "原型链污染" --skill ctf-web --top 3
python "$CLI" search "摩尔斯电码" --skill ctf-misc --top 3

# 2. 无副作用单步编码解码演示
python "$CLI" codec --text "ZmxhZ3tkZW1vX29rfQ=="

# 3. 常规 RSA 独立验算演示（e=17, m=42, n=3233, c=2557）
python "$CLI" rsa --n 3233 --e 17 --c 2557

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
python3 "$CLI" rsa --n 3233 --e 17 --c 2557
python3 "$CLI" file ./sample.png --extract-tail ./work/tail.bin
```

### 如何判断命令结果

- 参数错误的退出码为 2，标准错误流返回 JSON。读取 `error.type` 和 `error.exit_code`，自动调用时不要启用 `--debug`。
- 检索结果中的 `preview` 最多两条，每条最多 140 个字符。使用 `file` 结合 `start_line` 和 `end_line` 读取原文（从 1 开始，包含两端）。
- RSA 示例应返回 `solved=true` 和 `plaintext_int="42"`。命令正常退出只表示执行完成，调用方仍需检查求解状态。
- 工具箱默认不覆盖已存在的结果。并发写入同一路径时只保留最先成功写入的结果，后续写入返回退出码 4。Linux 和 macOS 的默认写入需要目标文件系统支持硬链接，不支持时会返回 `output_publish_error`，请改用支持硬链接的目录。
- ZIP 目录按条目的 UTF-8 标志解码文件名，未设置标志时采用 CP437。对使用其他本地编码且未标记的旧压缩包，文件名仍有可能显示不准确。
- 文件诊断可正常报告零尾部字节。显式请求 `--extract-tail` 而 PNG 没有附加数据时返回 `no_tail_data`（退出码 3），不创建文件。成功导出后读取 `png_info.extracted_tail_path`。尾部导出和 ZIP 修复分两次调用。
- PNG 诊断的 `image_complete` 要求各块 CRC 均通过，实际解码状态另见 `orig_image_readable`。修复图片和文本导出的路径不能重合，即使启用 `--overwrite` 也会拒绝冲突。
- `hid --csv-out` 仅适用于 `--mode mouse`，其他模式请求 CSV 会返回参数错误。

### B. 源码维护者（在仓库根目录运行全套校验与回归）

> 注：`benchmark/` 仅存于源码仓库，不会随安装脚本分发到用户技能目录；离线回归测试验证的是**工具正确性、安全边界、检索切片完整性与安装回滚机制**，不用于推算真实比赛解题率（模型净收益评测见 [benchmark/agent_eval_protocol.md](benchmark/agent_eval_protocol.md)）。

**Windows PowerShell：**
```powershell
$env:PYTHONUTF8 = "1"
$env:PYTHONDONTWRITEBYTECODE = "1"
python -m unittest -v test_suite
python -m unittest -v benchmark/labs/test_labs.py
python -m unittest -v benchmark/labs/test_realistic.py
python .\benchmark\run_benchmark.py --json-out .\work\bench_report.json
```

**Linux / macOS：**
```bash
PYTHONUTF8=1 PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_suite
PYTHONUTF8=1 PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v benchmark/labs/test_labs.py
PYTHONUTF8=1 PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v benchmark/labs/test_realistic.py
PYTHONUTF8=1 PYTHONDONTWRITEBYTECODE=1 python3 ./benchmark/run_benchmark.py --json-out ./work/bench_report.json
```

根目录也支持 `python -m unittest discover`。显式运行 `test_suite` 时，未收集到用例会报错。Windows 和 Unix 各自运行本平台的安装测试，另一平台的测试明确标记为跳过。

回归脚本按专项入口中的同目录 Markdown 链接核对专题文件。增删专题时同步更新入口。每组在独立进程中运行，默认限时 60 秒，可用 `--case-timeout` 调整。C1 的 `optional_checks.png_bitplanes` 区分位平面命中和缺少 Pillow 的情况。Python 优化模式也会执行验收检查。

> 三轨离线专项实验（Web 业务逻辑 / Pwn 二进制结构与调试快照 / 含 Linux 多模块 C 编译的原生逆向样本及 `realistic/` 真实原型靶标）的生成与独立判分说明见 [benchmark/labs/README.md](benchmark/labs/README.md)。
