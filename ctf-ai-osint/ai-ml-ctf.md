# AI / ML 与 LLM 安全赛题实战参考

本专题覆盖 CTF 中常见的两类 AI 题型：**模型与权重文件分析（ML/DL）** 和 **大语言模型对话/Agent 边界审计（LLM/RAG）**。

---

## 1. PyTorch / Pickle / ONNX 模型文件安全静态检查

**硬性原则：绝不在宿主机直接 `pickle.load()` 或 `torch.load(f, weights_only=False)` 未知赛题模型文件。**

### 1.1 静态拆包与字节码审计（纯标准库）
PyTorch `.pt` / `.pth` 文件本质多为 ZIP 压缩包，内含 `data.pkl` 与张量二进制块：
```python
import pickletools
import zipfile
from pathlib import Path

model_path = Path("model.pt")
if zipfile.is_zipfile(model_path):
    with zipfile.ZipFile(model_path) as zf:
        print("ZIP 条目:", zf.namelist())
        for name in zf.namelist():
            if name.endswith(".pkl"):
                print(f"\n=== Disassembly of {name} ===")
                pickletools.dis(zf.read(name))
else:
    pickletools.dis(model_path.read_bytes())
```
重点观察字节码中的 `GLOBAL`、`STACK_GLOBAL`、`REDUCE`、`INST`、`OBJ` 操作码，确认引用的模块与函数名称。

### 1.2 安全读取权重张量并排查隐藏信息
```python
# 1. Safetensors 格式（纯数据，无代码执行风险）
from safetensors import safe_open
with safe_open("model.safetensors", framework="numpy") as f:
    for k in f.keys():
        arr = f.get_tensor(k)
        print(k, arr.shape, arr.dtype, arr.min(), arr.max())

# 2. PyTorch 安全模式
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
