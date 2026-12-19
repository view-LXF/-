---
name: ctf-crypto
description: >-
  CTF 密码学攻击与数学求解路由索引。覆盖古典与编码、对称/流密码（AES/ChaCha/LFSR/Padding Oracle）、
  RSA、ECC、DH、格密码与 LWE/NTRU、后量子、PRNG、ZKP 与国密 SM2/SM3/SM4。优先纯 Python 求解并强制独立代回验算。
license: MIT
metadata:
  author: Lukasz Jagiello (hardened v5.0)
  suite_version: "5.0"
---

# CTF Crypto 路由索引（v5.0）

> **对外分享**　公开稿只保留公开参数的名称和验证结论。私钥、助记词、密钥材料和未获准披露的明文不进日志或附件。演示数据应标注为虚构，不能冒充原始记录。

> **使用纪律**：
> 1. **区分纯编码与数值数学问题**：先通读完整加密脚本与给定参数，区分“编码/古典代换”和“代数/数论/对称密码”。
> 2. **独立约束验算（R01 / R03）**：任何数学求解或古典变换输出均先视为**候选**，必须逐组代回原始加密公式或题面约束验算完全一致后才可确认。
> 3. **精准切片查阅**：用 `python "$CTF_TOOLKIT/ctf_cli.py" search "<关键词>" --skill ctf-crypto` 定位精确行号区间再局部阅读。

## 1. 首三步快速分诊
1. **文本 / 编码 / 古典类**：先运行 `python "$CTF_TOOLKIT/ctf_cli.py" codec <file>`（字符串直接传 `--text`），保留原文匹配与全部变换出处，古典变换候选一律需结合题面语境人工/正向复核。
2. **RSA / 公钥参数**：先运行 `python "$CTF_TOOLKIT/ctf_cli.py" rsa --n <N> --e <E> --c <C>`（纯标准库，内置全约束独立代回验算，杜绝假阳性；成对参数如 `--e2`/`--c2` 须同时提供）。
3. **代数与格求解栈**：优先使用宿主纯 Python 库（`pycryptodome`、`sympy`、`z3-solver`、`gmpy2`、`fpylll`）；仅当纯 Python 确实缺乏对应代数环/曲线工具且用户另备有 SageMath 环境时才考虑 Sage（默认可选参考容器不含 SageMath）。

## 2. 专题参考路由表（按需切片读取）

| 密码学分支 | 专题文件 |
| :--- | :--- |
| **古典与历史密码（XOR/OTP/维吉尼亚/代换/文件头异或）** | [classic-ciphers.md](classic-ciphers.md)、[historical.md](historical.md) |
| **现代对称密码与 MAC（AES ECB/CBC/CFB/OFB/GCM、Padding Oracle、ChaCha20-Poly1305、Sponge、Hash 长度扩展）** | [modern-ciphers.md](modern-ciphers.md)、[modern-ciphers-2.md](modern-ciphers-2.md)、[modern-ciphers-3.md](modern-ciphers-3.md)、[modern-ciphers-4.md](modern-ciphers-4.md) |
| **流密码（LFSR、Berlekamp-Massey、相关性攻击、RC4）** | [stream-ciphers.md](stream-ciphers.md) |
| **RSA 全家桶（低指数/Wiener/Coppersmith/共模/Broadcast/CRT 故障/Bleichenbacher/Manger）** | [rsa-attacks.md](rsa-attacks.md)、[rsa-attacks-2.md](rsa-attacks-2.md) |
| **椭圆曲线 ECC 与离散对数 DH（Smart/Invalid Curve/Pohlig-Hellman/Nonce 复用/Lim-Lee/X25519）** | [ecc-attacks.md](ecc-attacks.md)、[dh-attacks.md](dh-attacks.md) |
| **格密码与 LWE（LLL/BKZ/Babai/CVP/HNP/截断 LCG/NTRU/正交格/背包）** | [lattice-and-lwe.md](lattice-and-lwe.md)、[advanced-math.md](advanced-math.md) |
| **后量子密码（Kyber/ML-KEM、ML-DSA、Falcon、Module-LWE）** | [post-quantum.md](post-quantum.md) |
| **伪随机数 PRNG（MT19937/Float 恢复/LCG/V8 XorShift128+/C rand 同步）** | [prng.md](prng.md)、[prng-attacks.md](prng-attacks.md) |
| **ZKP、Z3 约束求解与门限秘密共享（Groth16/KZG/Shamir SSS）** | [zkp-and-advanced.md](zkp-and-advanced.md) |
| **国密算法专题（SM2 曲线与签名缺陷 / SM3 哈希 / SM4 分组魔改）** | [domestic-sm.md](domestic-sm.md) |
| **奇异代数结构（Paillier/ElGamal/辫群/热带半环/同态/QKD）** | [exotic-crypto.md](exotic-crypto.md)、[exotic-crypto-2.md](exotic-crypto-2.md) |

## 3. 跨技能转交、可选协作与环境说明
- **可选外部协作（T03）**：遇到魔改非标算法或动态 POW 握手时，若本机另行安装了 `ctf-anti-ai-trap` 可选用其 POW 与 SMT 辅助脚本；未安装时直接用 Python 多进程与 Z3 独立求解。
- **跨方向转交**：算法藏在二进制/VM 中 → `ctf-reverse`；需先从流量/图片提取密文 → `ctf-forensics`；纯编码/奇异语言谜题 → `ctf-misc`。
- **运行环境建议**：基础工具箱 `codec`/`rsa` 仅依赖 Python 3 标准库；进阶数学求解按需安装 `pycryptodome`、`sympy`、`z3-solver`、`gmpy2`、`fpylll`。
