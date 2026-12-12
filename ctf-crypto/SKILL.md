---
name: ctf-crypto
description: >-
  CTF 密码学攻击与数学求解路由索引。覆盖古典与编码、对称/流密码（AES/ChaCha/LFSR/Padding Oracle）、
  RSA、ECC、DH、格密码与 LWE/NTRU、后量子、PRNG 与 ZKP。优先纯 Python（fpylll/sympy/z3/pycryptodome）求解，按需查阅对应专题。
license: MIT
compatibility: Antigravity / Claude Code（Python 3：pycryptodome, sympy, z3-solver, gmpy2, fpylll；SageMath 仅可选兜底）
metadata:
  author: Lukasz Jagiello (slimmed & hardened)
---

# CTF Crypto 路由索引（精简版）

> **使用纪律**：先读完整加密脚本与输出参数，用 Python 确认变量位长、模数结构与线性/同态关系；**严禁凭直觉手算模逆或直接猜算法**，先定位结构再按下方专题表精准查阅。

## 1. 首三步快速分诊
1. **文本/编码/古典类**：先运行本地工具 `python "$HOME/.gemini/config/skills/ctf-toolkit/ctf_cli.py" codec <file>` 批量排查多层 Base/Hex/ROT/凯撒/仿射（自动校验模逆）/单字节 XOR。
2. **RSA / 公钥参数**：优先直接运行本地零依赖体检器 `python "$HOME/.gemini/config/skills/ctf-toolkit/ctf_cli.py" rsa --n <N> --e <E> --c <C>`（一键自动测低指数开方/Fermat/Wiener/Pollard p-1/小因子/共模/共因子/`p²+q²`），复杂数学题再用 `python "$HOME/.gemini/config/skills/ctf-toolkit/ctf_cli.py" search "<关键词>" --skill ctf-crypto` 精准查对应章节行号。
3. **环境栈原则**：优先纯 Python（`pycryptodome` + `sympy` + `z3-solver` + `fpylll` + `gmpy2`）；仅在需要复杂多项式环/椭圆曲线现成库时再切入 Docker 容器内的 SageMath。

## 2. 专题参考路由表（按需读取）

| 密码学分支 | 专题文件（先 `grep` 关键词再读区间） |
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

## 3. 跨技能切换与反陷阱护栏
- **魔改加密 / 私有常数 / 动态 POW**：遇到非标 S-box/魔改 TEA/AES 或靶机要求先算哈希 POW → **立即加载 `ctf-anti-ai-trap`**（并行 POW 求解 + 无先验 SMT 求解，禁止硬套标准算法）。
- **跨方向转交**：加密逻辑藏在二进制/VM 中 → `ctf-reverse`；需先从流量/图片提取密文 → `ctf-forensics`；纯编码/奇异语言谜题 → `ctf-misc`。
