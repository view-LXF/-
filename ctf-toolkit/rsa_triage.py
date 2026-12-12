#!/usr/bin/env python3
"""CTF RSA 常规一键快速体检与求解器（纯 Python 标准库）：低指数开方、Fermat、Wiener、Pollard p-1、小因子、共模、共因子与 p^2+q^2 求解。"""
import argparse
import json
import math
from pathlib import Path
from typing import Dict, List, Optional, Tuple


def int_to_bytes_safe(m: int) -> Tuple[str, str]:
    """将解密整数安全转为 hex 与可读文本。"""
    if m <= 0:
        return ("00", "")
    raw = m.to_bytes((m.bit_length() + 7) // 8, "big")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1", errors="replace")
    return (raw.hex(), text)


def integer_nth_root(y: int, n: int) -> Tuple[int, bool]:
    """纯标准库二分计算 y 的整数 n 次方根，返回 (root, is_exact)。"""
    if y < 0 or n <= 0:
        raise ValueError("y 必须非负且 n 必须为正整数")
    if y in (0, 1):
        return (y, True)
    if n == 2:
        r = math.isqrt(y)
        return (r, r * r == y)
    lo, hi = 1, 1 << ((y.bit_length() + n - 1) // n + 1)
    while lo < hi:
        mid = (lo + hi) // 2
        if pow(mid, n) < y:
            lo = mid + 1
        else:
            hi = mid
    return (lo, pow(lo, n) == y)


def continued_fraction(num: int, den: int) -> List[int]:
    """展开 num/den 的连分数系数。"""
    cf: List[int] = []
    while den:
        q, r = divmod(num, den)
        cf.append(q)
        num, den = den, r
    return cf


def convergents(cf: List[int]) -> List[Tuple[int, int]]:
    """由连分数生成所有渐进分数 (k, d)。"""
    res: List[Tuple[int, int]] = []
    p0, p1 = 0, 1
    q0, q1 = 1, 0
    for a in cf:
        p0, p1 = p1, a * p1 + p0
        q0, q1 = q1, a * q1 + q0
        res.append((p1, q1))
    return res


def attack_small_e(n: int, e: int, c: int, max_k: int = 200) -> Optional[int]:
    """低指数攻击（含小倍数 c + k*n 直接开 e 次方）。"""
    if e > 17:
        return None
    for k in range(max_k):
        r, exact = integer_nth_root(c + k * n, e)
        if exact:
            return r
    return None


def attack_fermat(n: int, max_steps: int = 200000) -> Optional[Tuple[int, int]]:
    """Fermat 接近素数分解（适用于 |p - q| 较小）。"""
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_steps):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p, q = a - b, a + b
            if p > 1 and q > 1 and p * q == n:
                return (p, q)
        a += 1
    return None


def attack_wiener(n: int, e: int) -> Optional[Tuple[int, int, int]]:
    """Wiener 低解密指数攻击（返回 p, q, d）。"""
    for k, d in convergents(continued_fraction(e, n)):
        if k == 0 or d == 0 or (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc >= 0:
            sq = math.isqrt(disc)
            if sq * sq == disc and (s + sq) % 2 == 0:
                p = (s + sq) // 2
                q = (s - sq) // 2
                if p > 1 and q > 1 and p * q == n:
                    return (p, q, d)
    return None


def attack_pollard_p_minus_1(n: int, bound: int = 50000) -> Optional[Tuple[int, int]]:
    """Pollard p-1 分解（适用于 p-1 或 q-1 仅含光滑小因子）。"""
    a = 2
    for j in range(2, bound + 1):
        a = pow(a, j, n)
        if j % 200 == 0 or j < 500:
            g = math.gcd(a - 1, n)
            if 1 < g < n:
                return (g, n // g)
    return None


def attack_trial_small_factors(n: int, limit: int = 100000) -> Optional[Tuple[int, int]]:
    """快速试除前 10 万以内小因子。"""
    if n % 2 == 0:
        return (2, n // 2)
    d = 3
    while d * d <= n and d <= limit:
        if n % d == 0:
            return (d, n // d)
        d += 2
    return None


def attack_p2_plus_q2(n: int, z: int) -> Optional[Tuple[int, int]]:
    """已知 z = p^2 + q^2（常见于 arctan/artanh 导数类 RSA 题）直接分解 n。"""
    s2 = z + 2 * n
    s = math.isqrt(s2)
    if s * s != s2:
        return None
    disc = s * s - 4 * n
    if disc < 0:
        return None
    diff = math.isqrt(disc)
    if diff * diff != disc or (s + diff) % 2 != 0:
        return None
    p, q = (s + diff) // 2, (s - diff) // 2
    return (p, q) if (p > 1 and q > 1 and p * q == n) else None


def attack_common_modulus(n: int, e1: int, c1: int, e2: int, c2: int) -> Optional[int]:
    """共模攻击：同一 n、明文 m 与互素指数 e1, e2。"""
    if math.gcd(e1, e2) != 1:
        return None

    def egcd(a: int, b: int) -> Tuple[int, int, int]:
        if b == 0:
            return (a, 1, 0)
        g, x1, y1 = egcd(b, a % b)
        return (g, y1, x1 - (a // b) * y1)

    _, s1, s2 = egcd(e1, e2)
    part1 = pow(c1, s1, n) if s1 >= 0 else pow(pow(c1, -1, n), -s1, n)
    part2 = pow(c2, s2, n) if s2 >= 0 else pow(pow(c2, -1, n), -s2, n)
    return (part1 * part2) % n


def decrypt_from_pq(p: int, q: int, e: int, c: int) -> Optional[int]:
    """已知素因子 p, q 时常规解密 RSA。"""
    phi = (p - 1) * (q - 1)
    if math.gcd(e, phi) != 1:
        return None
    d = pow(e, -1, phi)
    return pow(c, d, p * q)


def triage_rsa(
    n: int,
    e: int,
    c: int,
    z_p2q2: Optional[int] = None,
    e2: Optional[int] = None,
    c2: Optional[int] = None,
    n2: Optional[int] = None,
) -> Dict[str, object]:
    """按廉价到昂贵顺序依次执行常规 RSA 体检，命中即解密并返回结果。"""
    report: Dict[str, object] = {
        "n_bits": n.bit_length(),
        "e_bits": e.bit_length(),
        "solved": False,
        "attack": None,
        "factors": None,
        "plaintext_hex": None,
        "plaintext_text": None,
        "tried": [],
    }

    def _finish(attack: str, m: int, factors: Optional[Tuple[int, int]] = None) -> Dict[str, object]:
        hx, txt = int_to_bytes_safe(m)
        report["solved"] = True
        report["attack"] = attack
        if factors:
            report["factors"] = [str(factors[0]), str(factors[1])]
        report["plaintext_hex"] = hx
        report["plaintext_text"] = txt
        return report

    # 1. 共模攻击
    if e2 is not None and c2 is not None:
        report["tried"].append("common_modulus")
        m = attack_common_modulus(n, e, c, e2, c2)
        if m is not None:
            return _finish("common_modulus", m)

    # 2. 多组共因子 GCD
    if n2 is not None:
        report["tried"].append("shared_prime_gcd")
        g = math.gcd(n, n2)
        if 1 < g < n:
            m = decrypt_from_pq(g, n // g, e, c)
            if m is not None:
                return _finish("shared_prime_gcd", m, (g, n // g))

    # 3. 已知 p^2 + q^2
    if z_p2q2 is not None:
        report["tried"].append("p2_plus_q2")
        pq = attack_p2_plus_q2(n, z_p2q2)
        if pq:
            m = decrypt_from_pq(pq[0], pq[1], e, c)
            if m is not None:
                return _finish("p2_plus_q2", m, pq)

    # 4. 低指数开方
    if e <= 17:
        report["tried"].append("small_e_root")
        m = attack_small_e(n, e, c)
        if m is not None:
            return _finish("small_e_root", m)

    # 5. Wiener 攻击（大 e 小 d）
    if e.bit_length() > n.bit_length() // 3:
        report["tried"].append("wiener")
        res = attack_wiener(n, e)
        if res:
            p, q, d = res
            return _finish("wiener", pow(c, d, n), (p, q))

    # 6. 小因子试除
    report["tried"].append("small_factor_trial")
    pq = attack_trial_small_factors(n)
    if pq:
        m = decrypt_from_pq(pq[0], pq[1], e, c)
        if m is not None:
            return _finish("small_factor_trial", m, pq)

    # 7. Fermat 接近素数
    report["tried"].append("fermat")
    pq = attack_fermat(n, max_steps=100000)
    if pq:
        m = decrypt_from_pq(pq[0], pq[1], e, c)
        if m is not None:
            return _finish("fermat", m, pq)

    # 8. Pollard p-1
    report["tried"].append("pollard_p_minus_1")
    pq = attack_pollard_p_minus_1(n, bound=30000)
    if pq:
        m = decrypt_from_pq(pq[0], pq[1], e, c)
        if m is not None:
            return _finish("pollard_p_minus_1", m, pq)

    return report


def parse_int(val: str) -> int:
    """支持十进制与 0x 十六进制大整数解析。"""
    s = val.strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s, 10)


def main() -> None:
    parser = argparse.ArgumentParser(description="CTF RSA 常规一键体检求解器（纯标准库）")
    parser.add_argument("--n", required=True, help="模数 n（支持十进制或 0x 十六进制）")
    parser.add_argument("--e", required=True, help="公钥指数 e")
    parser.add_argument("--c", required=True, help="密文 c")
    parser.add_argument("--z", default=None, help="可选：已知 z = p^2 + q^2")
    parser.add_argument("--e2", default=None, help="可选：共模第二组 e2")
    parser.add_argument("--c2", default=None, help="可选：共模第二组 c2")
    parser.add_argument("--n2", default=None, help="可选：共因子第二组模数 n2")
    args = parser.parse_args()

    res = triage_rsa(
        parse_int(args.n),
        parse_int(args.e),
        parse_int(args.c),
        z_p2q2=parse_int(args.z) if args.z else None,
        e2=parse_int(args.e2) if args.e2 else None,
        c2=parse_int(args.c2) if args.c2 else None,
        n2=parse_int(args.n2) if args.n2 else None,
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
