# 国密算法专题（SM2 / SM3 / SM4）— CTF 审计与数学分析

国内赛事（强网杯、网鼎杯、CISCN、DASCTF、国赛/省赛）高频考察国密算法及其出题魔改版本。审计时**先核对标准参数与常数，再用 Diff 找出出题人修改点**。

---

## 1. SM2（基于椭圆曲线的非对称密码，GM/T 0003）

### 标准推荐曲线参数 `sm2p256v1`
- 素数域 $p = \text{0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF}$
- 曲线方程：$y^2 \equiv x^3 + ax + b \pmod p$
  - $a = \text{0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC}$
  - $b = \text{0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93}$
- 基点阶 $n = \text{0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123}$

### SM2 签名公式与常见 CTF 缺陷
标准签名：选取随机数 $k \in [1, n-1]$，计算 $(x_1, y_1) = kG$，
$$r = (e + x_1) \bmod n, \quad s = ((1 + d_A)^{-1} \cdot (k - r \cdot d_A)) \bmod n$$

**高频出题弱点检查清单**：
1. **Nonce `k` 复用（同一用户对不同消息复用 $k$）**：
   - 两份签名 $(r_1, s_1)$、$(r_2, s_2)$ 满足 $k = s_1(1 + d) + r_1 d = s_2(1 + d) + r_2 d \pmod n$，直接推出私钥：
     $$d = (s_2 - s_1) \cdot (s_1 - s_2 + r_1 - r_2)^{-1} \bmod n$$
2. **已知 `k` 或弱 PRNG 生成 `k`**（时间戳、LCG、MT19937、高位泄露）：
   - 已知 $k$ 直接求 $d = (k - s) \cdot (s + r)^{-1} \bmod n$；
   - 若仅泄露部分比特，可转化为隐数问题（HNP），参考 [lattice-and-lwe.md](lattice-and-lwe.md) 用 LLL/BKZ 求解。
3. **跨用户复用 `k`**：若用户 A 已知自己的私钥 $d_A$ 并拿到同一 $k$ 下的签名，先反算 $k = s_A(1 + d_A) + r_A d_A \bmod n$，再直接恢复用户 B 的私钥 $d_B$。
4. **SM2 与 ECDSA 混用同一私钥与 `k`**：联立两套线性同余方程直接消元解出 $d$。
5. **非标准弱曲线**：若题面自定义了 $p, a, b$，立即检查曲线阶是否光滑（Pohlig-Hellman）、是否奇异（判别式为 0）或异常（阶等于 $p$，Smart 攻击）。

---

## 2. SM3（256 位密码杂凑算法，GM/T 0004）

- **结构**：Merkle–Damgård 迭代结构，分组 512 bit，输出 256 bit（64 位十六进制）。
- **标准初始 IV（识别指纹）**：
  ```text
  7380166f 4914b2b9 172442d7 da8a0600 a96f30bc 163138aa e38dee4d b0fb0e4e
  ```
  逆向题中在 `.rodata` 看到 `0x7380166f`、`0x4914b2b9` 或常数 `0x79cc4519` / `0x7a879d8a` 即可秒判 SM3。
- **CTF 常见考点**：
  - **长度扩展攻击（Length Extension）**：若服务端采用 `SM3(secret || message)` 作为 MAC 而非 HMAC-SM3，且已知 `len(secret)` 与原始摘要，可将原始摘要设为下一轮压缩函数 IV 追加伪造后缀。
  - **魔改 IV / 魔改轮常数 / 魔改填充**：逆向中务必对比全部 8 个 IV 与 $T_j$ 常数，不要直接套 `gmssl`。

---

## 3. SM4（128 位分组密码，GM/T 0002）

- **结构**：32 轮非平衡 Feistel 结构，分组 128 bit，密钥 128 bit。
- **标准常数指纹**：
  - `FK = [0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc]`
  - `CK` 首项 `0x00070e15, 0x1c232a31, ...`
  - 标准 S-box 前 8 字节：`d6 90 e9 fe cc e1 3d b7`
- **CTF 常见考点**：
  1. **逆向魔改识别**：改 `FK`/`CK`、改 S-box 替换表、改轮数或改线性变换 $L(B)$ 的循环移位量（标准为 `<<<2, <<<10, <<<18, <<<24`）；解密只需逆序使用轮密钥 $rk_{31} \dots rk_0$，**不需要逆 S-box**。
  2. **工作模式脆弱点**：SM4-ECB（块重排/字节爆破）、SM4-CBC（Padding Oracle / IV 翻转）、SM4-CTR/OFB（Nonce 复用导致密钥流异或消去）与 AES 同理，见 [modern-ciphers.md](modern-ciphers.md)。
  3. **Python 常用库**：`pip install gmssl` 或直接用纯 Python 40 行实现（魔改题强烈建议手写纯 Python 复现并做加解密闭环自检）。
