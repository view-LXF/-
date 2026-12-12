#!/usr/bin/env python3
"""CTF 多层编码与古典密码自动解析器：纯标准库，支持递归剥离、仿射全空间验算、单字节 XOR 与 Unicode 隐写提取。"""
import argparse
import base64
import html
import json
import math
import re
import urllib.parse
from pathlib import Path
from typing import Dict, List, Optional, Tuple

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
DEFAULT_FLAG_RE = re.compile(r"(?:flag|ctf|dasctf|nssctf|picoctf|htb|bjd|sctf|iscc)\{[^\s\}]{2,120}\}", re.I)


def printable_ratio(text: str) -> float:
    """计算字符串中可打印 ASCII 字符比例。"""
    if not text:
        return 0.0
    ok = sum(1 for c in text if 32 <= ord(c) <= 126 or c in "\r\n\t")
    return ok / len(text)


def english_score(text: str) -> float:
    """按常见英文字母、空格及花括号特征给出可读性评分。"""
    if not text:
        return 0.0
    common = set("etaoinshrdlcumwfgypbvkjxqzETAOINSHRDLCUMWFGYPBVKJXQZ0123456789_{}- ")
    ratio = printable_ratio(text)
    if ratio < 0.85:
        return 0.0
    hits = sum(1 for c in text if c in common)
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


def extract_unicode_hidden(text: str) -> List[Dict[str, str]]:
    """提取常见不可见 Unicode 隐写（Unicode Tags U+E0000-E007F 与 Variation Selectors U+E0100-E01EF）。"""
    findings: List[Dict[str, str]] = []
    tags = "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0000 <= ord(c) <= 0xE007F)
    if tags:
        findings.append({"method": "unicode_tags", "result": tags})
    vs = "".join(chr((ord(c) - 0xE0100) + 16) for c in text if 0xE0100 <= ord(c) <= 0xE01EF)
    if vs:
        findings.append({"method": "unicode_variation_selectors", "result": vs})
    return findings


def try_single_layer_decoders(text: str) -> List[Tuple[str, str]]:
    """对单层输入尝试标准无密钥编码解码，返回可读候选列表。"""
    s = text.strip()
    results: List[Tuple[str, str]] = []
    if not s:
        return results

    def _record(name: str, raw: bytes) -> None:
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            return
        if decoded and decoded != s and printable_ratio(decoded) >= 0.90:
            results.append((name, decoded))

    # Hex
    clean_hex = re.sub(r"\s+|0x", "", s)
    if len(clean_hex) >= 4 and len(clean_hex) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", clean_hex):
        try:
            _record("hex", bytes.fromhex(clean_hex))
        except ValueError:
            pass

    # Base64 / URL-safe Base64
    if len(s) >= 4 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", s):
        padded = s + "=" * ((4 - len(s) % 4) % 4)
        for name, fn in (("base64", base64.b64decode), ("base64url", base64.urlsafe_b64decode)):
            try:
                _record(name, fn(padded.encode("ascii")))
            except Exception:
                pass

    # Base32
    if len(s) >= 8 and re.fullmatch(r"[A-Z2-7=]+", s):
        padded = s + "=" * ((8 - len(s) % 8) % 8)
        try:
            _record("base32", base64.b32decode(padded.encode("ascii")))
        except Exception:
            pass

    # Base85 / Ascii85
    for name, fn in (("base85", base64.b85decode), ("ascii85", base64.a85decode)):
        try:
            _record(name, fn(s.encode("ascii")))
        except Exception:
            pass

    # Base58
    b58 = decode_base58(s)
    if b58 is not None:
        _record("base58", b58)

    # URL / HTML
    if "%" in s:
        unq = urllib.parse.unquote(s)
        if unq != s and printable_ratio(unq) >= 0.90:
            results.append(("url_decode", unq))
    if "&" in s and ";" in s:
        unesc = html.unescape(s)
        if unesc != s and printable_ratio(unesc) >= 0.90:
            results.append(("html_unescape", unesc))

    # 去重
    dedup: List[Tuple[str, str]] = []
    seen = set()
    for name, val in results:
        if val not in seen:
            seen.add(val)
            dedup.append((name, val))
    return dedup


def recursive_decode(text: str, max_depth: int = 6) -> List[Dict[str, object]]:
    """广度优先递归剥离多层编码。"""
    chains: List[Dict[str, object]] = []
    visited = {text.strip()}
    queue: List[Tuple[List[str], str]] = [([], text.strip())]
    while queue:
        path, cur = queue.pop(0)
        if len(path) >= max_depth:
            continue
        for method, out in try_single_layer_decoders(cur):
            new_path = path + [method]
            if out in visited:
                continue
            visited.add(out)
            chains.append({"chain": " -> ".join(new_path), "output": out[:500]})
            queue.append((new_path, out))
            if len(chains) >= 40:
                return chains
    return chains


def affine_decrypt(text: str, a: int, b: int) -> str:
    """仿射密码解密：自动用 pow(a, -1, 26) 计算模逆，杜绝手算误差。"""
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


def classical_candidates(text: str, flag_re: re.Pattern, top_k: int = 8) -> List[Dict[str, object]]:
    """遍历凯撒、ROT47、仿射密码全空间（12×26）与单字节 XOR，返回高分与命中 Flag 的候选。"""
    cands: List[Tuple[float, str, str, bool]] = []
    s = text.strip()

    # ROT47
    r47 = rot47(s)
    if r47 != s:
        hit = bool(flag_re.search(r47))
        cands.append((english_score(r47) + (5.0 if hit else 0.0), "rot47", r47, hit))

    # 凯撒与仿射密码（a=1 即凯撒）
    coprimes = [a for a in range(1, 26) if math.gcd(a, 26) == 1]
    for a in coprimes:
        for b in range(26):
            if a == 1 and b == 0:
                continue
            dec = affine_decrypt(s, a, b)
            hit = bool(flag_re.search(dec))
            sc = english_score(dec) + (5.0 if hit else 0.0)
            if hit or sc >= 0.80:
                label = f"caesar(shift={b})" if a == 1 else f"affine(a={a},b={b})"
                cands.append((sc, label, dec, hit))

    # 单字节 XOR（支持原始文本或 hex 串）
    raw_sources: List[Tuple[str, bytes]] = [("raw", s.encode("latin-1", errors="ignore"))]
    clean_hex = re.sub(r"\s+", "", s)
    if len(clean_hex) >= 4 and len(clean_hex) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", clean_hex):
        raw_sources.append(("hex", bytes.fromhex(clean_hex)))

    for src_name, raw in raw_sources:
        for key in range(1, 256):
            xored = bytes(b ^ key for b in raw)
            try:
                dec = xored.decode("ascii")
            except UnicodeDecodeError:
                continue
            hit = bool(flag_re.search(dec))
            sc = english_score(dec) + (5.0 if hit else 0.0)
            if hit or sc >= 0.85:
                cands.append((sc, f"xor_{src_name}(0x{key:02x})", dec, hit))

    cands.sort(key=lambda x: x[0], reverse=True)
    seen = set()
    out: List[Dict[str, object]] = []
    for sc, method, dec, hit in cands:
        if dec in seen:
            continue
        seen.add(dec)
        out.append({"method": method, "flag_match": hit, "score": round(sc, 3), "output": dec[:300]})
        if len(out) >= top_k:
            break
    return out


def analyze_text(text: str, custom_prefix: Optional[str] = None, max_depth: int = 6) -> Dict[str, object]:
    """统一分析入口。"""
    flag_re = re.compile(rf"{re.escape(custom_prefix)}\{{[^\s\}}]{{2,120}}\}}", re.I) if custom_prefix else DEFAULT_FLAG_RE
    unicode_hits = extract_unicode_hidden(text)
    chains = recursive_decode(text, max_depth=max_depth)
    classical = classical_candidates(text, flag_re=flag_re)

    flag_hits: List[Dict[str, str]] = []
    for item in unicode_hits:
        if flag_re.search(item["result"]):
            flag_hits.append({"source": item["method"], "value": item["result"]})
    for ch in chains:
        out_str = str(ch["output"])
        m = flag_re.search(out_str)
        if m:
            flag_hits.append({"source": str(ch["chain"]), "value": m.group(0)})
    for cl in classical:
        if cl["flag_match"]:
            m = flag_re.search(str(cl["output"]))
            if m:
                flag_hits.append({"source": str(cl["method"]), "value": m.group(0)})

    return {
        "flag_hits": flag_hits,
        "unicode_hidden": unicode_hits,
        "decode_chains": chains,
        "classical_top": classical,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="CTF 多层编码与古典密码自动解析工具")
    parser.add_argument("target", help="输入文件路径或直接传入文本（配合 --text）")
    parser.add_argument("--text", action="store_true", help="将 target 作为原始字符串而非文件路径解析")
    parser.add_argument("--prefix", default=None, help="自定义 Flag 前缀（例如 DASCTF、CWNU）")
    parser.add_argument("--depth", type=int, default=6, help="最大递归解码层数（默认 6）")
    args = parser.parse_args()

    raw_text = args.target if args.text else Path(args.target).read_text(encoding="utf-8", errors="ignore")
    report = analyze_text(raw_text, custom_prefix=args.prefix, max_depth=args.depth)
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
