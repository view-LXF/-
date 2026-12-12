#!/usr/bin/env python3
"""CTF 多层编码与古典密码自动解析器（v5.0）：
- C01: 先在完整解码字符串上提取全部匹配与精确起止偏移，再单独生成截断预览；
- C02: 始终先扫描原文，区分原文证据与推测性古典变换，绝不丢弃原文或自动替用户定案；
- C03: 全部来源使用 finditer 遍历所有匹配并统计出现次数与全部出处；
- C04: 支持含中文 UTF-8 解码与单字符 Flag，提供 --case-sensitive / --regex，文件解码错误显式告警；
- L03/L04: 透明报告深度/链数/长度预算及停止原因，非法参数返回非零退出码。
"""
import argparse
import base64
import html
import json
import math
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

TOOLKIT_DIR = Path(__file__).resolve().parent
if str(TOOLKIT_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLKIT_DIR))

from _common import EXIT_OK, EXIT_USAGE_ERROR, ToolkitError, emit_error  # noqa: E402

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
DEFAULT_FLAG_PATTERN = r"(?:flag|ctf|dasctf|nssctf|picoctf|htb|bjd|sctf|iscc)\{[^\s\}]{1,120}\}"


def unicode_printable_ratio(text: str) -> float:
    """计算合法可打印字符（含中文等 Unicode 可打印字符与常见空白）比例。"""
    if not text:
        return 0.0
    ok = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
    return ok / len(text)


def char_plausibility_score(text: str) -> float:
    """仅作启发式排序参考的可打印字符评分（不作为正确性证明）。"""
    if not text:
        return 0.0
    ratio = unicode_printable_ratio(text)
    if ratio < 0.85:
        return 0.0
    common = set("etaoinshrdlcumwfgypbvkjxqzETAOINSHRDLCUMWFGYPBVKJXQZ0123456789_{}- ")
    hits = sum(1 for c in text if c in common or ("\u4e00" <= c <= "\u9fff"))
    bonus = 0.5 if ("{" in text and "}" in text) else 0.0
    return (hits / len(text)) + bonus


def decode_base58(text: str) -> Optional[bytes]:
    """尝试 Base58 解码。"""
    s = text.strip()
    if not s or any(c not in BASE58_ALPHABET for c in s):
        return None
    num = 0
    for ch in s:
        num = num * 58 + BASE58_ALPHABET.index(ch)
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def extract_unicode_hidden(text: str) -> List[Dict[str, Any]]:
    """提取常见不可见 Unicode 隐写（Unicode Tags U+E0000-E007F 与 Variation Selectors U+E0100-E01EF）。"""
    findings: List[Dict[str, Any]] = []
    tags = "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0000 <= ord(c) <= 0xE007F)
    if tags:
        findings.append({"method": "unicode_tags", "full_length": len(tags), "result": tags})
    vs = "".join(chr((ord(c) - 0xE0100) + 16) for c in text if 0xE0100 <= ord(c) <= 0xE01EF)
    if vs:
        findings.append({"method": "unicode_variation_selectors", "full_length": len(vs), "result": vs})
    return findings


def try_single_layer_decoders(text: str) -> List[Tuple[str, str]]:
    """对单层输入尝试标准无密钥编码解码，保留含中文 UTF-8 合法结果。"""
    s = text.strip()
    results: List[Tuple[str, str]] = []
    if not s:
        return results

    def _record(name: str, raw: bytes) -> None:
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            return
        if decoded and decoded != s and unicode_printable_ratio(decoded) >= 0.90:
            results.append((name, decoded))

    clean_hex = re.sub(r"\s+|0x", "", s)
    if len(clean_hex) >= 4 and len(clean_hex) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", clean_hex):
        try:
            _record("hex", bytes.fromhex(clean_hex))
        except ValueError:
            pass

    if len(s) >= 4 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", s):
        padded = s + "=" * ((4 - len(s) % 4) % 4)
        for name, fn in (("base64", base64.b64decode), ("base64url", base64.urlsafe_b64decode)):
            try:
                _record(name, fn(padded.encode("ascii")))
            except Exception:
                pass

    if len(s) >= 8 and re.fullmatch(r"[A-Z2-7=]+", s):
        padded = s + "=" * ((8 - len(s) % 8) % 8)
        try:
            _record("base32", base64.b32decode(padded.encode("ascii")))
        except Exception:
            pass

    for name, fn in (("base85", base64.b85decode), ("ascii85", base64.a85decode)):
        try:
            _record(name, fn(s.encode("ascii")))
        except Exception:
            pass

    b58 = decode_base58(s)
    if b58 is not None:
        _record("base58", b58)

    if "%" in s:
        unq = urllib.parse.unquote(s)
        if unq != s and unicode_printable_ratio(unq) >= 0.90:
            results.append(("url_decode", unq))
    if "&" in s and ";" in s:
        unesc = html.unescape(s)
        if unesc != s and unicode_printable_ratio(unesc) >= 0.90:
            results.append(("html_unescape", unesc))

    dedup: List[Tuple[str, str]] = []
    seen = set()
    for name, val in results:
        if val not in seen:
            seen.add(val)
            dedup.append((name, val))
    return dedup


def recursive_decode(
    text: str,
    max_depth: int = 6,
    max_chains: int = 40,
) -> Tuple[List[Dict[str, Any]], str]:
    """广度优先递归剥离多层编码，保存完整解码内容供后续取证，并报告停止原因。"""
    chains: List[Dict[str, Any]] = []
    visited = {text.strip()}
    queue: List[Tuple[List[str], str]] = [([], text.strip())]
    stopped_reason = "exhausted"

    while queue:
        path, cur = queue.pop(0)
        if len(path) >= max_depth:
            stopped_reason = "max_depth_reached"
            continue
        for method, out in try_single_layer_decoders(cur):
            new_path = path + [method]
            if out in visited:
                continue
            visited.add(out)
            chains.append(
                {
                    "chain": " -> ".join(new_path),
                    "depth": len(new_path),
                    "full_length": len(out),
                    "preview_truncated": len(out) > 500,
                    "output": out[:500],
                    "_full_output": out,
                }
            )
            queue.append((new_path, out))
            if len(chains) >= max_chains:
                return chains, "max_chains_reached"
    return chains, stopped_reason


def affine_decrypt(text: str, a: int, b: int) -> str:
    """仿射密码解密：使用 pow(a, -1, 26) 自动求模逆。"""
    inv_a = pow(a, -1, 26)
    out = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((inv_a * (ord(ch) - 97 - b)) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((inv_a * (ord(ch) - 65 - b)) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def rot47(text: str) -> str:
    """ROT47 变换。"""
    return "".join(chr(33 + ((ord(c) - 33 + 47) % 94)) if 33 <= ord(c) <= 126 else c for c in text)


def classical_candidates(
    text: str,
    flag_re: re.Pattern,
    top_k: int = 8,
    max_classical_chars: int = 20000,
) -> Tuple[List[Dict[str, Any]], bool]:
    """遍历凯撒、ROT47、仿射全空间与单字节 XOR，完整内容上匹配后再生成截断预览。"""
    truncated_input = len(text) > max_classical_chars
    s = text[:max_classical_chars].strip()
    cands: List[Tuple[float, str, str, List[Tuple[str, int, int]]]] = []

    def _eval(label: str, dec: str) -> None:
        matches = [(m.group(0), m.start(), m.end()) for m in flag_re.finditer(dec)]
        sc = char_plausibility_score(dec) + (5.0 if matches else 0.0)
        if matches or sc >= 0.80:
            cands.append((sc, label, dec, matches))

    r47 = rot47(s)
    if r47 != s:
        _eval("rot47", r47)

    coprimes = [a for a in range(1, 26) if math.gcd(a, 26) == 1]
    for a in coprimes:
        for b in range(26):
            if a == 1 and b == 0:
                continue
            label = f"caesar(shift={b})" if a == 1 else f"affine(a={a},b={b})"
            _eval(label, affine_decrypt(s, a, b))

    raw_sources: List[Tuple[str, bytes]] = [("raw", s.encode("utf-8", errors="ignore"))]
    clean_hex = re.sub(r"\s+", "", s)
    if len(clean_hex) >= 4 and len(clean_hex) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", clean_hex):
        raw_sources.append(("hex", bytes.fromhex(clean_hex)))

    for src_name, raw in raw_sources:
        for key in range(1, 256):
            xored = bytes(b ^ key for b in raw)
            try:
                dec = xored.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if unicode_printable_ratio(dec) < 0.85:
                continue
            _eval(f"xor_{src_name}(0x{key:02x})", dec)

    cands.sort(key=lambda x: (x[0], x[1]), reverse=True)
    seen = set()
    out: List[Dict[str, Any]] = []
    for sc, method, dec, matches in cands:
        if dec in seen:
            continue
        seen.add(dec)
        out.append(
            {
                "method": method,
                "status": "candidate_unverified",
                "flag_match_count": len(matches),
                "char_plausibility_score": round(sc, 3),
                "full_length": len(dec),
                "preview_truncated": len(dec) > 300,
                "output": dec[:300],
                "_matches": matches,
            }
        )
        if len(out) >= top_k:
            break
    return out, truncated_input


def _collect_matches(
    bucket: List[Dict[str, Any]],
    text: str,
    flag_re: re.Pattern,
    source: str,
    category: str,
    status: str,
) -> None:
    """在完整字符串上遍历全部匹配，记录精确子串、起止偏移与出处。"""
    for m in flag_re.finditer(text):
        bucket.append(
            {
                "value": m.group(0),
                "span": [m.start(), m.end()],
                "source": source,
                "category": category,
                "status": status,
            }
        )


def analyze_text(
    text: str,
    custom_prefix: Optional[str] = None,
    custom_regex: Optional[str] = None,
    case_sensitive: bool = False,
    max_depth: int = 6,
    max_chains: int = 40,
    max_input_chars: int = 200_000,
    read_warnings: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """统一分析入口：先扫原文再扫结构解码与推测变换，保留全部出处与预算状态。"""
    flags = 0 if case_sensitive else re.I
    if custom_regex:
        try:
            flag_re = re.compile(custom_regex, flags)
        except re.error as exc:
            raise ToolkitError(f"非法自定义正则表达式: {exc}", error_type="usage_error", exit_code=EXIT_USAGE_ERROR) from exc
        rule_mode = "custom_regex"
    elif custom_prefix:
        flag_re = re.compile(rf"{re.escape(custom_prefix)}\{{[^\s\}}]{{1,120}}\}}", flags)
        rule_mode = "custom_prefix"
    else:
        flag_re = re.compile(DEFAULT_FLAG_PATTERN, flags)
        rule_mode = "default"

    input_truncated = len(text) > max_input_chars
    work_text = text[:max_input_chars]

    occurrences: List[Dict[str, Any]] = []
    # C02: 始终先扫描原始输入
    _collect_matches(occurrences, work_text, flag_re, source="original", category="original", status="observed_in_original")

    unicode_hits = extract_unicode_hidden(work_text)
    for item in unicode_hits:
        _collect_matches(occurrences, item["result"], flag_re, source=item["method"], category="unicode_hidden", status="decoded_deterministic")

    chains, decode_stop = recursive_decode(work_text, max_depth=max_depth, max_chains=max_chains)
    for ch in chains:
        full_out = ch.pop("_full_output")
        _collect_matches(occurrences, full_out, flag_re, source=str(ch["chain"]), category="encoding_chain", status="decoded_deterministic")

    classical, classical_input_trunc = classical_candidates(work_text, flag_re=flag_re)
    for cl in classical:
        matches = cl.pop("_matches")
        for val, start, end in matches:
            occurrences.append(
                {
                    "value": val,
                    "span": [start, end],
                    "source": str(cl["method"]),
                    "category": "classical_speculative",
                    "status": "candidate_unverified",
                }
            )

    # 按值聚合汇总同时保留全部出现出处与计数（C03），并把原文证据排在最前
    grouped: Dict[str, Dict[str, Any]] = {}
    for occ in occurrences:
        val = occ["value"]
        if val not in grouped:
            grouped[val] = {
                "value": val,
                "count": 0,
                "in_original": False,
                "sources": [],
                "best_status": occ["status"],
            }
        g = grouped[val]
        g["count"] += 1
        if occ["category"] == "original":
            g["in_original"] = True
            g["best_status"] = "observed_in_original"
        elif g["best_status"] == "candidate_unverified" and occ["status"] == "decoded_deterministic":
            g["best_status"] = "decoded_deterministic"
        g["sources"].append({"source": occ["source"], "category": occ["category"], "span": occ["span"], "status": occ["status"]})

    priority = {"observed_in_original": 0, "decoded_deterministic": 1, "candidate_unverified": 2}
    summary_hits = sorted(grouped.values(), key=lambda item: (priority.get(item["best_status"], 9), -item["count"], item["value"]))

    # 裁剪 unicode 预览
    unicode_out = [
        {"method": u["method"], "full_length": u["full_length"], "preview_truncated": len(u["result"]) > 500, "result": u["result"][:500]}
        for u in unicode_hits
    ]

    return {
        "ok": True,
        "rule_mode": rule_mode,
        "case_sensitive": case_sensitive,
        "score_note": "char_plausibility_score 仅衡量可打印字符与常见字符分布，不可直接作为答案确认依据；所有候选均需独立核验。",
        "read_warnings": read_warnings or [],
        "budget": {
            "input_length": len(text),
            "input_truncated": input_truncated,
            "classical_input_truncated": classical_input_trunc,
            "max_depth": max_depth,
            "max_chains": max_chains,
            "chains_produced": len(chains),
            "decode_stopped_reason": decode_stop,
        },
        "flag_hits": summary_hits,
        "all_occurrences_count": len(occurrences),
        "unicode_hidden": unicode_out,
        "decode_chains": chains,
        "classical_top": classical,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="CTF 多层编码与古典密码自动解析工具（原文优先 + 全量匹配 + 预算透明）")
    parser.add_argument("target", help="输入文件路径或直接传入文本（配合 --text）")
    parser.add_argument("--text", action="store_true", help="将 target 作为原始字符串而非文件路径解析")
    parser.add_argument("--prefix", default=None, help="自定义 Flag 前缀（例如 DASCTF、CWNU）")
    parser.add_argument("--regex", default=None, help="自定义完整匹配正则（优先级高于 --prefix）")
    parser.add_argument("--case-sensitive", action="store_true", help="开启大小写敏感匹配（默认忽略大小写）")
    parser.add_argument("--depth", type=int, default=6, help="最大递归解码层数（默认 6，必须 >= 0）")
    parser.add_argument("--max-chains", type=int, default=40, help="最大解码链条数（默认 40，必须 > 0）")
    parser.add_argument("--max-input-chars", type=int, default=200_000, help="输入文本处理上限字符数（默认 200000）")
    parser.add_argument("--debug", action="store_true", help="出错时输出堆栈信息")
    args = parser.parse_args()

    if args.depth < 0 or args.max_chains <= 0 or args.max_input_chars <= 0:
        return emit_error(ToolkitError("--depth 必须 >= 0 且 --max-chains/--max-input-chars 必须 > 0", "usage_error", EXIT_USAGE_ERROR), debug=args.debug)

    read_warnings: List[str] = []
    if args.text:
        raw_text = args.target
    else:
        p = Path(args.target)
        if not p.exists():
            return emit_error(ToolkitError(f"输入文件不存在: {p}", "file_not_found", EXIT_USAGE_ERROR), debug=args.debug)
        if p.is_dir():
            return emit_error(ToolkitError(f"输入路径是目录而非文件: {p}", "usage_error", EXIT_USAGE_ERROR), debug=args.debug)
        raw_bytes = p.read_bytes()
        try:
            raw_text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            read_warnings.append(f"文件含非 UTF-8 字节（{exc}），已按 utf-8 replace 保留替代字符继续解析")
            raw_text = raw_bytes.decode("utf-8", errors="replace")

    try:
        report = analyze_text(
            raw_text,
            custom_prefix=args.prefix,
            custom_regex=args.regex,
            case_sensitive=args.case_sensitive,
            max_depth=args.depth,
            max_chains=args.max_chains,
            max_input_chars=args.max_input_chars,
            read_warnings=read_warnings,
        )
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return EXIT_OK
    except ToolkitError as exc:
        return emit_error(exc, debug=args.debug)


if __name__ == "__main__":
    raise SystemExit(main())
