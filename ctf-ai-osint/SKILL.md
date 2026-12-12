---
name: ctf-ai-osint
description: >-
  CTF 新兴综合赛道路由索引：覆盖 AI/LLM 应用安全审计（Prompt 边界、RAG 数据隔离、PyTorch/Pickle 模型文件静态检查、
  对抗样本与权重分析）、OSINT 公开情报溯源流程，以及 Mobile 移动端（Android/Flutter/UniApp/微信小程序）静态解包与分析速查。
license: MIT
compatibility: Antigravity / Claude Code（Python 3 + numpy/Pillow；移动端辅助可选 jadx/apktool/frida）
metadata:
  version: "1.0"
---

# CTF AI / OSINT / Mobile 新赛道指南

> 本技能补齐 2025–2026 年主流赛事高频新增赛道，与 `ctf-playbook` 及 `ctf-reverse` 协同工作。

---

## 1. AI / LLM 安全赛题分析框架

### 1.1 LLM 对话 / Agent / RAG 挑战
1. **边界测绘**：先通过正常提问确认系统角色、输出过滤规则（关键词黑名单/二次裁判模型）、可用外部工具（Function Calling）以及是否挂载了 RAG 知识库。
2. **常见 CTF 考点分类**：
   - **系统提示词泄露**：结构化输出转换（JSON/YAML/翻译/逐字拼写/角色摘要）往往能绕过简单的字面关键词过滤。
   - **输出过滤器绕过**：对目标敏感字符串做编码变换（Base64、Hex、倒序、隔字插入分隔符、凯撒移位）后输出再本地还原。
   - **RAG / 间接上下文越权**：检查知识库文档元数据、检索 Top-K 召回关键词、以及跨租户文档标签过滤是否缺失。
   - **工具调用参数校验缺失**：若 Agent 暴露了查询/读文件/计算器工具，重点审计模型传给工具的参数是否经过后端白名单校验。

### 1.2 模型文件与机器学习（ML）逆向/对抗
1. **PyTorch / Pickle 模型静态审计（绝不盲目 `torch.load` 执行未知 `.pkl`/`.pt`）**：
   - PyTorch `.pt`/`.pth` 本质常为 ZIP 包（含 `data.pkl`），先用 `../ctf-toolkit/file_triage.py` 或 `unzip -l` 查看内部文件；
   - 使用标准库 `pickletools.dis()` 静态反汇编字节码检查是否包含异常 `GLOBAL`/`REDUCE` 操作符：
     ```bash
     python3 -c "import pickletools, pathlib; pickletools.dis(pathlib.Path('data.pkl').read_bytes())"
     ```
   - 推荐优先使用 `safetensors` 或 `torch.load(..., weights_only=True)` 加载纯张量权重。
2. **权重藏信息与神经网逆向**：
   - 检查模型状态字典 `state_dict` 的键名、异常偏置层（bias）、LSB 浮点权重隐写或直接把某一层矩阵可视化为灰度图（`matplotlib`/`PIL`）。
   - 线性层 / 可微激活函数（如 Sigmoid / 满秩矩阵）可通过求逆矩阵与反函数直接反推输入；不可微或离散门网络优先转 Z3 或梯度优化（FGSM / PGD 最小扰动求解）。

---

## 2. OSINT（公开源情报溯源）标准 5 步法

1. **提取原始锚点**：图片先跑 `../ctf-toolkit/file_triage.py` 与 `exiftool`（查 GPS、相机型号、拍摄时间、软件水印、XMP 元数据）；文本提取用户名、邮箱、域名、邮编、时间戳。
2. **视觉地理定位（GEOINT）**：按特征优先级拆解画面——文字与招牌语言 → 车牌/路牌/电线杆制式 → 建筑风格与太阳阴影方位 → 天际线/山体轮廓 → 结合街景与卫星图交叉验证。
3. **身份与代码溯源**：核对同一 Handle 在 GitHub（含 Commit 邮箱与历史分支）、社交平台、历史域名 Whois/DNS TXT/证书透明度日志（crt.sh）及 Wayback Machine 存档中的公开记录。
4. **交叉印证防误判**：任何地标、坐标或账号必须具备至少两条独立公开证据支撑，不凭单一相似外观下结论。
5. **合规边界**：严格仅限赛题明确指定的公开靶标或虚拟角色，绝不检索或泄露无关真实个人隐私。

---

## 3. Mobile 移动端（Android / Flutter / 小程序）快速分诊

| 载体类型 | 识别信号 | 首选分析路径 |
| :--- | :--- | :--- |
| **标准 Android APK** | `classes.dex`、`AndroidManifest.xml` | `unzip` 查 `assets/` 与 `lib/` → `jadx`（或 JADX MCP）反编译 Java/Kotlin → 原生 `lib/*.so` 转 `ctf-reverse` |
| **Flutter App** | `lib/arm64-v8a/libflutter.so` + `libapp.so` | 常规 `jadx` 看不到 Dart 业务代码；使用 `blutter` 解析 `libapp.so` 快照符号与 Dart 对象池，配合字符串搜索定位校验逻辑 |
| **UniApp / 混合应用** | `assets/apps/__UNI__*/www/` 或 `.asar`/HTML/JS | 直接解压读取前端 `app-service.js` / `index.html` / sourcemap，按 `ctf-web` 前端审计思路定位接口与本地加密 |
| **微信小程序包（`.wxapkg`）** | 文件头 `0xBE ... 0xED` | 使用合规开源解包工具解析目录结构，重点审计 `app-config.json`、`app-service.js` 与云函数调用参数 |
| **动态验证辅助** | 存在本地签名校验或证书锁定 | 静态定位核心函数名与类名后，在测试模拟器环境使用 Frida 附加观测输入输出与内存常量（参考 [../ctf-reverse/tools-dynamic.md](../ctf-reverse/tools-dynamic.md)） |
