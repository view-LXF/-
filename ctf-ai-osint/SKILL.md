---
name: ctf-ai-osint
description: >-
  CTF 新兴综合赛道路由索引：覆盖 AI/LLM 应用安全与多格式模型文件静态检查（Safetensors/ONNX/PyTorch/Pickle/对抗样本/LLM 边界）、
  OSINT 公开情报溯源流程，以及 Mobile 移动端（Android/Flutter/UniApp/Electron/微信小程序）静态解包与架构识别。
license: MIT
metadata:
  suite_version: "5.0"
  skill_version: "3.0"
---

# CTF AI / OSINT / Mobile 路由索引（v5.0）

> **对外分享**　公开资料也要核对发布范围。复盘中省略无关人脸、账号、精确住址和照片定位元数据。来源指向个人资料时，用来源类型和核对日期代替个人主页链接。

> **使用纪律（S02）**：
> 1. **先判三大子类再选专用读取器**：明确当前任务属于“模型/AI”“公开情报 OSINT”还是“移动应用”，**绝不把所有模型扩展名都塞进同一套 Pickle 解析器**，严禁直接执行未知来源模型文件。
> 2. **证据约束与合规边界**：仅报告有可验证依据的结论；OSINT 严格限定于赛题公开材料与授权范围，绝不检索无关个人隐私。
> 3. **精准切片查阅**：用 `python "$CTF_TOOLKIT/ctf_cli.py" search "<关键词>" --skill ctf-ai-osint` 获取精确行号区间。

## 1. 首三步快速分诊
1. **AI / ML 模型文件（先辨格式再分流，S02）**：先跑 `python "$CTF_TOOLKIT/ctf_cli.py" file <model>` 鉴定真实容器与魔数：
   - **Safetensors**：纯张量格式，读前 8 字节 JSON 头长度 + `safetensors.safe_open`；
   - **ONNX（Protobuf）**：确认结构后用 `onnx.load` 仅读计算图与张量初始化器（缺失 `onnx` 时明确报告缺失读取器，绝不送进 `pickletools`）；
   - **PyTorch ZIP / 原始 Pickle**：仅在确认为 ZIP 内含 `.pkl` 或合法 Pickle 协议魔数（`\x80\x02..\x05`）时，才使用 `pickletools.dis()` 静态审计；
   - **未知格式 / 扩展名误导**：立即停止自动反序列化，按未知二进制交 `ctf-reverse` / `ctf-forensics` 排查。
2. **OSINT 公开溯源**：先跑 `ctf_cli.py file` + `exiftool` 提取原图元数据，再按“文字→交通→基建→阴影→公开代码/证书日志”多源交叉印证。
3. **Mobile 移动端**：先用 `ctf_cli.py file` 或 `unzip -l` 识别载体（APK / Flutter `libapp.so` / UniApp / Electron `.asar` / `.wxapkg`），若用户仅要求识别框架，确认架构即交付；涉及 `.so` 原生逻辑再转 `ctf-reverse`。

## 2. 专题参考路由表（按需切片读取）

| 赛道主题 | 专题文件 |
| :--- | :--- |
| **AI/ML 多格式模型静态分流、权重提取、PGD 对抗样本与 LLM/RAG 边界** | [ai-ml-ctf.md](ai-ml-ctf.md) |
| **OSINT 地理/域名/Git 溯源与 Mobile（Android/Flutter/UniApp/小程序）** | [osint-mobile-playbook.md](osint-mobile-playbook.md) |

## 3. 跨技能转交与环境说明
- 原生 `.so` 库或混淆算法分析 → `ctf-reverse`；前端 JS/API 接口逻辑 → `ctf-web`；隐藏编码/二维码/音频 → `ctf-misc` / `ctf-forensics`。
- **运行环境建议**：`file`/`search` 与 `pickletools` 仅需 Python 3 标准库；`torch`/`onnx`/`safetensors`/`numpy`/`jadx`/`apktool`/`blutter` 均属可选外部扩展，缺失时如实说明受限项。
