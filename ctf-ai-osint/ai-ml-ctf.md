# AI / ML 与 LLM 安全赛题实战参考

本专题覆盖 CTF 中常见的两类 AI 题型：**模型与权重文件分析（ML/DL）** 和 **大语言模型对话/Agent 边界审计（LLM/RAG）**。

---

## 1. 多格式模型文件先辨容器再分流（S02）

**硬性原则：先鉴定真实文件头与体积上限，按具体格式选择读取器；绝不把任意模型文件都扔给 Pickle 解析器，绝不对未知模型调用 `pickle.load()` 或 `torch.load(..., weights_only=False)`。**

### 1.1 格式分流判定表（不匹配即安全退出）
先运行 `python "$CTF_TOOLKIT/ctf_cli.py" file <model_file>` 查看大小与真实魔数，再走唯一对应分支：

| 真实格式识别特征 | 安全静态读取方式 | 依赖缺失或异常时处理 |
| :--- | :--- | :--- |
| **Safetensors**（前 8 字节为小端 `uint64` JSON 头长度 `N`，紧跟合法 UTF-8 JSON 元数据） | 先校验 `N < 64MB` 直接读 JSON 头看全部张量名/形状/自定义 `metadata`，再可选用 `safetensors.safe_open` | 仅需 Python 标准库即可读完整元数据；缺 `safetensors` 库时明确报告仅完成头部审计 |
| **ONNX**（Protobuf 二进制流，常见含 `ir_version`/算子名字符串如 `Conv`/`MatMul`/`Gemm`，无 ZIP/Pickle 魔数） | 安装 `onnx` 后用 `onnx.load(path)` 仅静态遍历 `model.graph.node`、`initializer` 与 `metadata_props`（绝不先运行未知自定义算子） | 若未安装 `onnx`，明确报告缺少 ONNX 解析器，可先以只读字符串排查元数据，**严禁改送 `pickletools`** |
| **PyTorch ZIP 归档**（魔数 `PK\x03\x04` 且 ZIP 条目内含 `*.pkl`） | 用 `zipfile` 列出条目并仅对内部 `.pkl` 执行 `pickletools.dis()` 静态反汇编；纯权重读取仅允许 `torch.load(..., weights_only=True)` | 发现异常 `GLOBAL`/`REDUCE` 立即记录为可疑并停止加载 |
| **裸 Pickle 文件**（协议 2–5 魔数 `\x80\x02`..`\x80\x05`，且大小在预算内） | 仅使用标准库 `pickletools.dis()` 静态审计操作码 | 超过体积预算或解包报错时终止并报告偏移，严禁反序列化执行 |
| **未知格式 / 扩展名伪装**（如 `.pt` 实际是 PNG/ELF/加密数据） | 立即退出模型解析分支，按真实魔数转 `ctf-forensics` 或 `ctf-reverse` | 明确记录“扩展名与实际格式不符”，绝不硬套 Pickle |

### 1.2 安全静态分流检查示例（纯标准库起步）
```python
import json
import pickletools
import struct
import zipfile
from pathlib import Path

model_path = Path("model.bin")
max_inspect_bytes = 50 * 1024 * 1024
size = model_path.stat().st_size
head = model_path.read_bytes()[:64] if size <= max_inspect_bytes else model_path.open("rb").read(64)

if zipfile.is_zipfile(model_path):
    with zipfile.ZipFile(model_path) as zf:
        names = zf.namelist()
        print("ZIP 条目:", names)
        for name in names:
            if name.endswith(".pkl"):
                print(f"\n=== Pickle Static Disassembly: {name} ===")
                pickletools.dis(zf.read(name))
elif len(head) >= 2 and head[0] == 0x80 and head[1] in (2, 3, 4, 5):
    if size > max_inspect_bytes:
        print(f"Pickle 文件过大（{size}B），请增大预算后局部审查")
    else:
        pickletools.dis(model_path.read_bytes())
elif len(head) >= 16:
    hdr_len = struct.unpack("<Q", head[:8])[0]
    if 2 <= hdr_len <= min(size - 8, 16 * 1024 * 1024):
        try:
            with model_path.open("rb") as f:
                f.seek(8)
                meta = json.loads(f.read(hdr_len).decode("utf-8"))
            print("识别为 Safetensors，键清单:", list(meta.keys())[:30])
        except Exception:
            print("非 Safetensors/ZIP/Pickle：若为 ONNX 请使用 onnx.load 静态检查，否则转文件魔数分诊")
    else:
        print("非 ZIP/Pickle/Safetensors：若为 ONNX 请使用 onnx.load 静态检查，否则转文件魔数分诊")
```
重点观察 Pickle 字节码中的 `GLOBAL`、`STACK_GLOBAL`、`REDUCE`、`INST`、`OBJ` 操作码，确认引用的模块与函数名称。

### 1.3 ONNX 与安全权重张量读取
```python
# 1. ONNX 静态计算图与权重检查（需可选安装 onnx）
import onnx
from onnx import numpy_helper
model = onnx.load("model.onnx")
print("Metadata:", [(p.key, p.value) for p in model.metadata_props])
for init in model.graph.initializer:
    arr = numpy_helper.to_array(init)
    print(init.name, arr.shape, arr.dtype)

# 2. Safetensors 格式（纯数据，无代码执行风险）
from safetensors import safe_open
with safe_open("model.safetensors", framework="numpy") as f:
    for k in f.keys():
        arr = f.get_tensor(k)
        print(k, arr.shape, arr.dtype, arr.min(), arr.max())

# 3. PyTorch 安全模式（仅在静态检查无异常后使用）
import torch
state = torch.load("model.pt", map_location="cpu", weights_only=True)
for k, v in state.items():
    print(k, tuple(v.shape), v.dtype)
```

### 1.3 权重中隐藏 Flag 的 4 种高频形式
1. **字符编码嵌入偏置/权重**：把某层一维张量乘以缩放因子后取整转 ASCII（例如 `bytes(int(round(x * 255)) for x in bias)`）。
2. **矩阵可视化成图像/二维码**：将二维权重矩阵（如 `64x64`、`128x128`）归一化到 `0..255` 保存为灰度 PNG 检查视觉图案。
3. **浮点 IEEE-754 原始字节隐写**：用 `struct.pack("<f", val)` 检查浮点尾数低位（LSB）或直接把权重原始字节流跑 `strings`。
4. **可逆网络反推输入**：
   - 若网络由线性层 `y = W x + b` 与严格单调激活函数（如 `sigmoid`、`tanh`、`LeakyReLU`）组成，可直接通过逆激活函数（`logit(y) = log(y / (1 - y))`）+ 最小二乘/伪逆矩阵 `np.linalg.pinv(W)` 逐层反向解析出目标输入 `x`。

---

## 2. 对抗样本与梯度反演最小骨架（FGSM / PGD）

当赛题要求找到一张与原图 $x_0$ 在 $L_\infty$ 范数距离不超过 $\epsilon$、但能使分类器输出目标标签 $y_{\text{target}}$ 的输入样本时：

```python
import torch
import torch.nn.functional as F

def targeted_pgd(model, x_orig, target_label, eps=8/255, alpha=2/255, steps=40):
    """白盒有目标 PGD 迭代求解最小扰动输入。"""
    model.eval()
    x = x_orig.clone().detach()
    y = torch.tensor([target_label], dtype=torch.long)

    for _ in range(steps):
        x.requires_grad_(True)
        logits = model(x)
        loss = F.cross_entropy(logits, y)
        model.zero_grad()
        loss.backward()
        with torch.no_grad():
            x = x - alpha * x.grad.sign()
            x = torch.clamp(x, x_orig - eps, x_orig + eps)
            x = torch.clamp(x, 0.0, 1.0)
        if logits.argmax(dim=1).item() == target_label:
            break
    return x.detach()
```

- **黑盒分类器（仅给概率/置信度查询接口）**：采用有限差分梯度估计（NES / ZOO）或坐标随机爬山（Square Attack 思路），优先用少量查询验证置信度是否连续变化。
- **离散门电路 / 整数决策树模型**：直接转 `z3-solver` 建模，比梯度搜索快几个数量级。

---

## 3. LLM / Agent / RAG 赛题边界审计清单

| 赛题形态 | 核心验证步骤 |
| :--- | :--- |
| **系统提示词守卫（Secret Keeper）** | ① 先测正常响应风格与拒绝模板；② 测试结构化摘要/翻译/逐字符间距输出/编码变换（Base64/Hex/倒序）以区分“模型本身拒绝”还是“后置输出正则过滤” |
| **后置关键词过滤器** | 若模型本身愿意输出但被输出层正则拦截，要求模型按非字面形式（如 ASCII 码数组、字母表偏移 +1、每字拆行）输出后本地脚本还原 |
| **RAG 知识库越权** | 测试高频锚点词（`confidential`、`admin`、`flag`、`secret`、序号、年份）触发向量召回；检查文档分片边界重叠与元数据过滤是否缺失 |
| **多轮 / Function Calling Agent** | 观察模型暴露的工具列表与参数 schema，验证后端是否对路径、ID 或查询范围做了独立权限校验 |
