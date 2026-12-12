---
name: ctf-ai-osint
description: >-
  CTF 新兴综合赛道路由索引：覆盖 AI/LLM 应用安全与模型权重静态分析（PyTorch/Pickle/Safetensors/对抗样本/LLM 边界）、
  OSINT 公开情报溯源流程，以及 Mobile 移动端（Android/Flutter/UniApp/Electron/微信小程序）解包分析。
license: MIT
compatibility: Antigravity / Claude Code（Python 3 + numpy/Pillow；移动端辅助可选 jadx/apktool/blutter）
metadata:
  version: "2.0"
---

# CTF AI / OSINT / Mobile 路由索引（精简版）

> **使用纪律**：先用 `ctf_cli.py file` 鉴定附件真身，严禁对未知 `.pkl`/`.pt` 模型直接执行反序列化；查细则优先用 `ctf_cli.py search "<关键词>" --skill ctf-ai-osint` 精准读取行号区间。

## 1. 首三步快速分诊
1. **AI / ML 模型文件（`.pt`/`.pth`/`.pkl`/`.onnx`/`.safetensors`）**：先用 `ctf_cli.py file` 判 ZIP/Pickle，再用标准库 `pickletools.dis()` 静态审计字节码，仅在安全模式下读取张量权重。
2. **OSINT 溯源**：先用 `ctf_cli.py file` + `exiftool` 榨干元数据，再按“文字→交通→基建→阴影→公开代码/证书日志”多源交叉验证。
3. **Mobile 移动端**：APK 先 `unzip` 看 `lib/` 与 `assets/`，区分原生 Java/Kotlin（`jadx`）、Flutter（`libapp.so` → `blutter`）、Hybrid/UniApp（`assets/www`）或 `.wxapkg` 小程序包。

## 2. 专题参考路由表（按需读取）

| 赛道主题 | 专题文件 |
| :--- | :--- |
| **AI/ML 模型静态审计、权重提取、PGD 对抗样本与 LLM/RAG 边界** | [ai-ml-ctf.md](ai-ml-ctf.md) |
| **OSINT 地理/域名/Git 溯源与 Mobile（Android/Flutter/UniApp/小程序）** | [osint-mobile-playbook.md](osint-mobile-playbook.md) |

## 3. 跨技能切换
- 原生 `.so` 库或混淆算法分析 → `ctf-reverse`；前端 JS/API 接口逻辑 → `ctf-web`；隐藏编码/二维码/音频 → `ctf-misc` / `ctf-forensics`。
