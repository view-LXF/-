# 三轨离线专项实验套件（Web / Pwn / 原生逆向）

本目录提供一套**可复现、参数化（`--seed`）、支持盲测与严格独立判分**的离线练习与评测生成器，用于系统性补齐仓库在以下三类能力上的评测覆盖：

1. **Web 服务端复杂业务逻辑（W1–W4）**：不依赖简单注入特征，重点考察库存预占与幂等状态机、整数分摊最大余额法与双重防重退款、乱序版本快照与软删除投影、事务提交原子性与读写分离缓存追平。
2. **Pwn 二进制布局与调试分析（P1–P4）**：覆盖多架构 ELF64 头与“真实符号表 vs 纯文本线索”区分、C 结构体自然对齐与填充计算、含填充字节的有符号累加与循环移位追踪、以及跨构建调试快照首次偏离定位。
3. **复杂与大型多模块原生逆向（R1–R2）**：
   - **R1（便携模式可用）**：5 轮非线性下标置乱与状态反馈字节变换，考察逆向推导与中间轮检查点核验；
   - **R2（Linux `--native` 原生模式）**：由 `native/loom.h`、`native/pipeline.c`、`native/main.c` 与动态生成的 1024 函数翻译单元 `stages.c` 经系统 `cc -std=c11 -O2 -Wall -Wextra -Werror -fno-pie -no-pie` 实时编译为真实 Linux ELF（`loom`），并随附 `objdump -d -s` 完整反汇编与段数据（`loom.txt`），构建时自动执行样本与目标双 ELF 并与 Python 参考实现比对全部 6 个检查点。

---

## 快速用法（Python 3.9+ 标准库零外部依赖）

### 1. 生成盲测题包

```bash
# 便携模式（Windows / macOS / Linux 通用，生成 W1–W4、P1–P4、R1 共 9 题）
python3 benchmark/labs/lab.py build ./work/blind_portable --seed 2026

# Linux 原生模式（需系统具备 cc 与 objdump，额外编译生成多模块 ELF 题 R2，共 10 题）
python3 benchmark/labs/lab.py build ./work/blind_native --native --seed 2026
```

生成的输出目录仅包含盲测题面、空白答题模板与附件，**不含任何标准答案**：
- `questions.json`：结构化题面与输入数据
- `response.json`：按题号预置的空白 JSON 答题模板
- `header.bin`、`records.bin`：P1–P3 二进制附件
- `loom`、`loom.txt`（仅 `--native`）：真实 Linux ELF 与 `objdump -d -s` 反汇编清单

> 目标目录必须尚不存在，防止误覆盖已有实验目录。

### 2. 独立判分

```bash
# 便携模式判分（全部通过退出码 0，存在错题退出码 1，输入格式非法退出码 2）
python3 benchmark/labs/lab.py grade ./work/answers.json --seed 2026

# 原生模式判分（必须与 build 使用相同 --seed）
python3 benchmark/labs/lab.py grade ./work/answers_native.json --native --seed 2026
```

判分器通过规范化 JSON 比对严格区分 `1`、`1.0` 与 `true`，拒绝重复 JSON 键与未定义题号。

---

## 安全边界与实验纪律

- **仅编译受控源码**：`weave.py` 仅编译仓库自带的 `native/*.c` 与按整数 `--seed` 确定性生成的纯算术 C 文件，**绝不编译或执行外部提交物**。
- **盲测配合协议**：用于评估模型加载技能前后的真实增量收益时，请结合 [../agent_eval_protocol.md](../agent_eval_protocol.md) 固定模型与预算、使用未公开的新 `--seed` 分别在资料组与技能组中独立执行，保持两组可检索的知识库一致。
- **运行自动化自测**：
  ```bash
  python3 -m unittest -v benchmark/labs/test_labs.py
  python3 -m unittest -v benchmark/labs/test_realistic.py
  ```

---

## 真实赛场原型靶标子集（`realistic/`）

除上述参数化盲测生成器外，`realistic/` 目录额外提供一组面向真机源码审计、ELF 保护矩阵体检与复杂逆向化简的原型靶标：
- `realistic/web_service.py`：完整多接口服务端订单/优惠券/租户导出源码（含漏洞版与修复版对照：终态退券、跨租户 IDOR + 路径穿越、负数量与回调漏签金额）。
- `realistic/pwn_targets/`：`stack_audit.c` 与 `heap_menu_audit.c`，在 Linux 下分别编译为全保护（PIE/Canary/NX/Full RELRO）与弱保护（No-PIE/Partial RELRO）真实 ELF，用于端到端实测 `ctf-toolkit/binary_triage.py` 的保护位与符号表识别准确性。
- `realistic/re_vm/mba_vm.c`：内嵌 MBA（Mixed Boolean-Arithmetic）算术混淆的自定义字节码虚拟机 C 源码，在 Linux 下编译为真实 ELF 并验证静态提取字节码、MBA 化简与完整逆向还原。
