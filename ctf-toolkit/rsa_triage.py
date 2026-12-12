#!/usr/bin/env python3
"""CTF RSA 常规一键体检与求解器（v5.0）：
- R01: 严格分离候选生成与独立验算，返回 solved=True 前逐组代回原始全部数学约束校验，杜绝假阳性；
- R02: 严格校验数值范围、成对参数、模逆前提，将无效输入/不适用/候选被拒/预算耗尽/已验算完全区分。
"""
import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

TOOLKIT_DIR = Path(__file__).resolve().parent
if str(TOOLKIT_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLKIT_DIR))

from _common import EXIT_OK, EXIT_USAGE_ERROR, ToolkitError, emit_error  # noqa: E402


def int_to_bytes_safe(m: int) -> Tuple[str, str]:
    """将解密整数安全转为 hex 与可读文本。"""
    if m == 0:
        return ("00", "\x00")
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
        if exact and 0 <= r < n:
            return r
    return None


def attack_fermat(n: int, max_steps: int = 100000) -> Optional[Tuple[int, int]]:
    """Fermat 接近素数分解（适用于 |p - q| 较小）。"""
    if n % 2 == 0:
        return (2, n // 2)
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


def attack_pollard_p_minus_1(n: int, bound: int = 30000) -> Optional[Tuple[int, int]]:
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
    """快速试除小因子。"""
    if n % 2 == 0:
        return (2, n // 2)
    d = 3
    while d * d <= n and d <= limit:
        if n % d == 0:
            return (d, n // d)
        d += 2
    return None


def attack_p2_plus_q2(n: int, z: int) -> Optional[Tuple[int, int]]:
    """已知 z = p^2 + q^2 直接分解 n。"""
    s2 = z + 2 * n
    if s2 < 0:
        return None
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


def attack_common_modulus(n: int, e1: int, c1: int, e2: int, c2: int) -> Tuple[Optional[int], Optional[str]]:
    """共模候选生成（返回 (candidate_m, not_applicable_reason)），后续必须经独立验算确认。"""
    if math.gcd(e1, e2) != 1:
        return None, "e1 与 e2 不互素（gcd != 1），共模攻击不适用"

    def egcd(a: int, b: int) -> Tuple[int, int, int]:
        if b == 0:
            return (a, 1, 0)
        g, x1, y1 = egcd(b, a % b)
        return (g, y1, x1 - (a // b) * y1)

    _, s1, s2 = egcd(e1, e2)
    if s1 < 0 and math.gcd(c1, n) != 1:
        return None, "s1 < 0 且 gcd(c1, n) != 1，c1 不可逆，无法应用共模攻击"
    if s2 < 0 and math.gcd(c2, n) != 1:
        return None, "s2 < 0 且 gcd(c2, n) != 1，c2 不可逆，无法应用共模攻击"

    part1 = pow(c1, s1, n) if s1 >= 0 else pow(pow(c1, -1, n), -s1, n)
    part2 = pow(c2, s2, n) if s2 >= 0 else pow(pow(c2, -1, n), -s2, n)
    return (part1 * part2) % n, None


def decrypt_from_pq(p: int, q: int, e: int, c: int) -> Tuple[Optional[int], Optional[str]]:
    """已知因子 p, q 时解密 RSA（仅针对两个素因子或互素因子情景）。"""
    if p * q != p * q or p <= 1 or q <= 1:
        return None, "因子无效"
    phi = (p - 1) * (q - 1)
    if math.gcd(e, phi) != 1:
        return None, f"gcd(e, phi) = {math.gcd(e, phi)} != 1，无法直接求 d（可能非二素数或需特殊开根）"
    d = pow(e, -1, phi)
    return pow(c, d, p * q), None


def verify_constraints(
    m: int,
    n: int,
    e: int,
    c: int,
    factors: Optional[Tuple[int, int]] = None,
    e2: Optional[int] = None,
    c2: Optional[int] = None,
    n2: Optional[int] = None,
    z_p2q2: Optional[int] = None,
    require_second_pair: bool = False,
) -> Tuple[bool, List[str]]:
    """独立代回全部输入约束验证候选解，任何一条不成立均拒绝标记为成功（R01）。"""
    failures: List[str] = []
    if not (0 <= m < n):
        failures.append("候选明文 m 超出 [0, n) 范围")
    if pow(m, e, n) != c:
        failures.append("主约束 pow(m, e, n) == c 校验失败")
    if require_second_pair and e2 is not None and c2 is not None:
        if pow(m, e2, n) != c2:
            failures.append("共模次约束 pow(m, e2, n) == c2 校验失败（两组密文不满足同一明文前提）")
    if factors is not None:
        p, q = factors
        if p <= 1 or q <= 1 or p * q != n:
            failures.append("分解约束 p * q == n (p,q > 1) 校验失败")
        if z_p2q2 is not None and (p * p + q * q != z_p2q2):
            failures.append("附加约束 p^2 + q^2 == z 校验失败")
        if n2 is not None and (n2 % p != 0 and n2 % q != 0):
            failures.append("共因子约束 n2 % factor == 0 校验失败")
    return (len(failures) == 0), failures


def validate_rsa_inputs(
    n: int,
    e: int,
    c: int,
    z_p2q2: Optional[int] = None,
    e2: Optional[int] = None,
    c2: Optional[int] = None,
    n2: Optional[int] = None,
) -> None:
    """严格校验输入范围与成对参数（R02）。"""
    if n <= 1:
        raise ToolkitError("模数 n 必须为大于 1 的整数", "usage_error", EXIT_USAGE_ERROR)
    if e <= 0:
        raise ToolkitError("公钥指数 e 必须为正整数", "usage_error", EXIT_USAGE_ERROR)
    if not (0 <= c < n):
        raise ToolkitError("密文 c 必须满足 0 <= c < n", "usage_error", EXIT_USAGE_ERROR)
    if (e2 is None) != (c2 is None):
        raise ToolkitError("共模参数 --e2 与 --c2 必须同时提供，不允许只给其一", "usage_error", EXIT_USAGE_ERROR)
    if e2 is not None and e2 <= 0:
        raise ToolkitError("共模次指数 e2 必须为正整数", "usage_error", EXIT_USAGE_ERROR)
    if c2 is not None and not (0 <= c2 < n):
        raise ToolkitError("共模次密文 c2 必须满足 0 <= c2 < n", "usage_error", EXIT_USAGE_ERROR)
    if n2 is not None and n2 <= 1:
        raise ToolkitError("第二组模数 n2 必须为大于 1 的整数", "usage_error", EXIT_USAGE_ERROR)
    if z_p2q2 is not None and z_p2q2 <= 0:
        raise ToolkitError("参数 z (= p^2 + q^2) 必须为正整数", "usage_error", EXIT_USAGE_ERROR)


def triage_rsa(
    n: int,
    e: int,
    c: int,
    z_p2q2: Optional[int] = None,
    e2: Optional[int] = None,
    c2: Optional[int] = None,
    n2: Optional[int] = None,
) -> Dict[str, Any]:
    """按序执行常规 RSA 体检，仅在通过全部独立约束验证后才标记 solved=True。"""
    validate_rsa_inputs(n, e, c, z_p2q2=z_p2q2, e2=e2, c2=c2, n2=n2)

    branches: List[Dict[str, Any]] = []
    rejected: List[Dict[str, Any]] = []
    report: Dict[str, Any] = {
        "ok": True,
        "n_bits": n.bit_length(),
        "e_bits": e.bit_length(),
        "solved": False,
        "verification_status": "unsolved",
        "attack": None,
        "factors": None,
        "plaintext_int": None,
        "plaintext_hex": None,
        "plaintext_text": None,
        "branches": branches,
        "rejected_candidates": rejected,
    }

    def _try_accept(
        attack_name: str,
        m: int,
        factors: Optional[Tuple[int, int]] = None,
        require_second_pair: bool = False,
        check_z: bool = False,
        check_n2: bool = False,
    ) -> bool:
        # 只要调用方提供了成对 (e2, c2)，所有分支（不仅是 common_modulus）都必须验证该第二组输入约束（R01）
        enforce_second = require_second_pair or (e2 is not None and c2 is not None)
        ok, fails = verify_constraints(
            m,
            n,
            e,
            c,
            factors=factors,
            e2=e2 if enforce_second else None,
            c2=c2 if enforce_second else None,
            n2=n2 if check_n2 else None,
            z_p2q2=z_p2q2 if check_z else None,
            require_second_pair=enforce_second,
        )
        if not ok:
            branches.append({"attack": attack_name, "status": "candidate_rejected", "reason": "; ".join(fails)})
            rejected.append({"attack": attack_name, "candidate_m": str(m), "failed_constraints": fails})
            return False

        hx, txt = int_to_bytes_safe(m)
        branches.append({"attack": attack_name, "status": "verified", "reason": "全部输入约束独立代回验算通过"})
        report["solved"] = True
        report["verification_status"] = "independently_verified"
        report["attack"] = attack_name
        if factors:
            report["factors"] = [str(factors[0]), str(factors[1])]
        report["plaintext_int"] = str(m)
        report["plaintext_hex"] = hx
        report["plaintext_text"] = txt
        return True

    # 1. 共模攻击
    if e2 is not None and c2 is not None:
        cand_m, reason = attack_common_modulus(n, e, c, e2, c2)
        if cand_m is None:
            branches.append({"attack": "common_modulus", "status": "not_applicable", "reason": reason})
        elif _try_accept("common_modulus", cand_m, require_second_pair=True):
            return report

    # 2. 多组共因子 GCD
    if n2 is not None:
        g = math.gcd(n, n2)
        if 1 < g < n:
            m, err = decrypt_from_pq(g, n // g, e, c)
            if m is None:
                branches.append({"attack": "shared_prime_gcd", "status": "not_applicable", "reason": err})
            elif _try_accept("shared_prime_gcd", m, factors=(g, n // g), check_n2=True):
                return report
        else:
            branches.append({"attack": "shared_prime_gcd", "status": "not_applicable", "reason": "gcd(n, n2) 未给出非平凡因子"})

    # 3. 已知 z = p^2 + q^2
    if z_p2q2 is not None:
        pq = attack_p2_plus_q2(n, z_p2q2)
        if pq is None:
            branches.append({"attack": "p2_plus_q2", "status": "not_applicable", "reason": "z + 2n 非完全平方或判别式无整数解"})
        else:
            m, err = decrypt_from_pq(pq[0], pq[1], e, c)
            if m is None:
                branches.append({"attack": "p2_plus_q2", "status": "not_applicable", "reason": err})
            elif _try_accept("p2_plus_q2", m, factors=pq, check_z=True):
                return report

    # 4. 低指数开方
    if e <= 17:
        cand_m = attack_small_e(n, e, c)
        if cand_m is None:
            branches.append({"attack": "small_e_root", "status": "budget_exhausted", "reason": "前 200 倍数内未命中精确整数 e 次根"})
        elif _try_accept("small_e_root", cand_m):
            return report
    else:
        branches.append({"attack": "small_e_root", "status": "not_applicable", "reason": "e > 17"})

    # 5. Wiener 攻击（大 e 小 d）
    if e.bit_length() > n.bit_length() // 3:
        res = attack_wiener(n, e)
        if res is None:
            branches.append({"attack": "wiener", "status": "budget_exhausted", "reason": "连分数渐进分数中未命中合法私钥 d"})
        else:
            p, q, d = res
            if _try_accept("wiener", pow(c, d, n), factors=(p, q)):
                return report
    else:
        branches.append({"attack": "wiener", "status": "not_applicable", "reason": "e 位长过小，非典型小 d 大 e 特征"})

    # 6. 小因子试除
    pq = attack_trial_small_factors(n)
    if pq is None:
        branches.append({"attack": "small_factor_trial", "status": "budget_exhausted", "reason": "100000 以内无因子"})
    else:
        m, err = decrypt_from_pq(pq[0], pq[1], e, c)
        if m is None:
            branches.append({"attack": "small_factor_trial", "status": "not_applicable", "reason": f"发现因子 {pq[0]}，但 {err}"})
        elif _try_accept("small_factor_trial", m, factors=pq):
            return report

    # 7. Fermat 接近素数
    pq = attack_fermat(n, max_steps=100000)
    if pq is None:
        branches.append({"attack": "fermat", "status": "budget_exhausted", "reason": "100000 步内未找到接近素因子"})
    else:
        m, err = decrypt_from_pq(pq[0], pq[1], e, c)
        if m is None:
            branches.append({"attack": "fermat", "status": "not_applicable", "reason": err})
        elif _try_accept("fermat", m, factors=pq):
            return report

    # 8. Pollard p-1
    pq = attack_pollard_p_minus_1(n, bound=30000)
    if pq is None:
        branches.append({"attack": "pollard_p_minus_1", "status": "budget_exhausted", "reason": "光滑界 30000 内未分解"})
    else:
        m, err = decrypt_from_pq(pq[0], pq[1], e, c)
        if m is None:
            branches.append({"attack": "pollard_p_minus_1", "status": "not_applicable", "reason": err})
        elif _try_accept("pollard_p_minus_1", m, factors=pq):
            return report

    return report


def parse_int(val: str, name: str) -> int:
    """严格解析十进制或 0x 十六进制整数，非法输入抛出 ToolkitError。"""
    s = val.strip()
    try:
        return int(s, 16) if s.lower().startswith(("0x", "-0x")) else int(s, 10)
    except ValueError as exc:
        raise ToolkitError(f"参数 --{name} 不是合法整数: {val!r}", "usage_error", EXIT_USAGE_ERROR) from exc


def main() -> int:
    parser = argparse.ArgumentParser(description="CTF RSA 常规一键体检求解器（独立约束验算，杜绝假阳性）")
    parser.add_argument("--n", required=True, help="模数 n（十进制或 0x 十六进制）")
    parser.add_argument("--e", required=True, help="公钥指数 e")
    parser.add_argument("--c", required=True, help="密文 c")
    parser.add_argument("--z", default=None, help="可选：已知 z = p^2 + q^2")
    parser.add_argument("--e2", default=None, help="可选：共模第二组 e2（必须与 --c2 成对提供）")
    parser.add_argument("--c2", default=None, help="可选：共模第二组 c2（必须与 --e2 成对提供）")
    parser.add_argument("--n2", default=None, help="可选：共因子第二组模数 n2")
    parser.add_argument("--debug", action="store_true", help="出错时输出堆栈信息")
    args = parser.parse_args()

    try:
        res = triage_rsa(
            parse_int(args.n, "n"),
            parse_int(args.e, "e"),
            parse_int(args.c, "c"),
            z_p2q2=parse_int(args.z, "z") if args.z is not None else None,
            e2=parse_int(args.e2, "e2") if args.e2 is not None else None,
            c2=parse_int(args.c2, "c2") if args.c2 is not None else None,
            n2=parse_int(args.n2, "n2") if args.n2 is not None else None,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return EXIT_OK
    except ToolkitError as exc:
        return emit_error(exc, debug=args.debug)


if __name__ == "__main__":
    raise SystemExit(main())
