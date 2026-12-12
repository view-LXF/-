#!/usr/bin/env python3
"""CTF 知识库精准章节切片检索器（v4.0 支持中英双语同义词扩展，彻底打通中文查询与 2.1MB 英文弹药库）。"""
import argparse
import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent

# 中英 CTF 安全术语双语同义词映射表（输入中文词时自动追加对应英文核心关键词）
CN_TO_EN_SYNONYMS: Dict[str, List[str]] = {
    "原型链污染": ["prototype", "pollution", "__proto__"],
    "原型污染": ["prototype", "pollution", "__proto__"],
    "位平面": ["bitplane", "lsb", "plane"],
    "隐写": ["stego", "steganography", "lsb", "bitplane"],
    "盲注": ["blind", "sqli", "boolean", "time", "oracle"],
    "注入": ["injection", "sqli", "ssti", "xxe"],
    "反序列化": ["deserialization", "unserialize", "pickle", "phar", "ysoserial"],
    "模板注入": ["ssti", "template", "jinja2", "twig", "pongo2"],
    "命令注入": ["command injection", "rce", "exec"],
    "文件上传": ["upload", "webshell", "polyglot", "htaccess"],
    "文件包含": ["lfi", "rfi", "php://filter", "traversal"],
    "路径穿越": ["traversal", "path", "basename", "alias"],
    "任意文件读": ["file read", "lfi", "ssrf", "traversal"],
    "请求走私": ["smuggling", "cl.te", "te.cl", "http/2"],
    "缓存投毒": ["cache poisoning", "unkeyed"],
    "条件竞争": ["race condition", "toctou", "concurrent"],
    "越权": ["idor", "auth", "bypass", "access"],
    "认证绕过": ["auth", "bypass", "jwt", "oauth", "saml"],
    "会话伪造": ["session", "flask", "cookie", "jwt"],
    "沙箱逃逸": ["sandbox", "escape", "pyjail", "bashjail", "vm2"],
    "提权": ["privesc", "suid", "sudo", "docker", "cron"],
    "格密码": ["lattice", "lll", "bkz", "lwe", "cvp", "hnp"],
    "椭圆曲线": ["ecc", "elliptic", "ecdsa", "smart", "pohlig"],
    "离散对数": ["dlp", "dh", "bsgs", "pohlig-hellman"],
    "伪随机数": ["prng", "mt19937", "lcg", "xorshift", "rand"],
    "随机数": ["prng", "mt19937", "lcg", "random"],
    "流密码": ["stream", "lfsr", "rc4", "berlekamp"],
    "分组密码": ["aes", "cbc", "ecb", "gcm", "padding oracle"],
    "填充预言": ["padding oracle", "cbc", "bleichenbacher"],
    "长度扩展": ["length extension", "hash", "merkle"],
    "零知识": ["zkp", "groth16", "kzg", "snarg"],
    "后量子": ["post-quantum", "kyber", "ml-kem", "falcon", "ntru"],
    "国密": ["sm2", "sm3", "sm4"],
    "仿射": ["affine"],
    "凯撒": ["caesar", "rot13"],
    "维吉尼亚": ["vigenere", "kasiski"],
    "异或": ["xor", "otp"],
    "反调试": ["anti-debug", "ptrace", "peb", "anti-analysis"],
    "混淆": ["obfuscation", "mba", "vm", "deobfuscation"],
    "仿真": ["unicorn", "qiling", "emulation"],
    "符号执行": ["angr", "z3", "symbolic", "triton"],
    "字节码": ["bytecode", "pyc", "marshal", "pyarmor"],
    "反编译": ["decompile", "ghidra", "ida", "jadx", "r2ghidra"],
    "堆": ["heap", "tcache", "fastbin", "unsorted", "glibc", "safe-linking"],
    "堆溢出": ["heap", "overflow", "chunk", "tcache"],
    "栈溢出": ["stack", "overflow", "canary", "rop"],
    "格式化字符串": ["format string", "printf", "%n"],
    "内核": ["kernel", "qemu", "vmlinux", "ebpf"],
    "流量": ["pcap", "network", "tshark", "wireshark", "http", "dns"],
    "键盘流量": ["usb", "hid", "keyboard"],
    "鼠标流量": ["usb", "hid", "mouse"],
    "伪加密": ["pseudo", "zip", "encrypted"],
    "明文攻击": ["bkcrack", "known-plaintext", "zipcrypto"],
    "宽高": ["ihdr", "crc", "height", "png"],
    "频谱": ["spectrogram", "fft", "audio", "dtmf", "sstv"],
    "内存取证": ["memory", "volatility", "dmp", "coredump"],
    "磁盘恢复": ["disk", "fat16", "ext2", "btrfs", "apfs", "deleted"],
    "日志": ["evtx", "log", "usn", "registry", "windows"],
    "二维码": ["qr", "barcode", "zbar"],
    "小程序": ["wxapkg", "miniprogram", "uniapp"],
    "模型": ["pickle", "pytorch", "onnx", "safetensors", "adversarial"],
    "提示词": ["prompt", "llm", "jailbreak", "rag"],
    "溯源": ["osint", "exif", "geoint", "whois"],
}


def expand_query_terms(query: str) -> Tuple[List[str], List[str]]:
    """提取原始查询词，并对中文安全术语自动扩展对应英文同义词。"""
    raw_terms = [t.lower() for t in re.findall(r"[A-Za-z0-9_.\-/\u4e00-\u9fff]+", query) if t]
    expanded_en: List[str] = []
    q_low = query.lower()

    for cn_key, en_list in CN_TO_EN_SYNONYMS.items():
        if cn_key in q_low:
            for en in en_list:
                if en not in raw_terms and en not in expanded_en:
                    expanded_en.append(en)
    return raw_terms, expanded_en


def split_markdown_sections(path: Path) -> List[Dict[str, object]]:
    """将 Markdown 文件按 # / ## / ### 标题切分为带精确起止行号的章节块。"""
    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    sections: List[Dict[str, object]] = []
    cur_title = path.name
    cur_start = 1
    cur_lines: List[str] = []

    for idx, line in enumerate(lines, 1):
        if re.match(r"^#{1,3}\s+", line):
            if cur_lines:
                sections.append(
                    {
                        "title": cur_title,
                        "start_line": cur_start,
                        "end_line": idx - 1,
                        "text": "\n".join(cur_lines),
                    }
                )
            cur_title = re.sub(r"^#+\s+", "", line).strip()
            cur_start = idx
            cur_lines = [line]
        else:
            cur_lines.append(line)

    if cur_lines:
        sections.append(
            {
                "title": cur_title,
                "start_line": cur_start,
                "end_line": len(lines),
                "text": "\n".join(cur_lines),
            }
        )
    return sections


def search_kb(
    query: str,
    root: Path = REPO_ROOT,
    skill: Optional[str] = None,
    top_k: int = 8,
    all_skills: bool = False,
) -> List[Dict[str, object]]:
    """按标题、路径和正文加权检索知识库章节（自动支持中英双语同义词展开）。"""
    raw_terms, exp_terms = expand_query_terms(query)
    if not raw_terms and not exp_terms:
        return []

    search_root = (root / skill) if skill else root
    if not search_root.exists():
        return []

    scored: List[Tuple[float, Dict[str, object]]] = []
    for md in search_root.rglob("*.md"):
        if ".git" in md.parts or md.name == "README.md":
            continue
        rel_parts = md.relative_to(root).parts
        # 当安装在全局 skills/ 目录且未指定 --skill/--all-skills 时，默认仅检索 ctf-* / awd-* 技能（含 ctf-anti-ai-trap），避免与 SRC 知识库串味
        if not skill and not all_skills and rel_parts and not (rel_parts[0].startswith("ctf-") or rel_parts[0].startswith("awd-")):
            continue
        rel = str(md.relative_to(root)).replace("\\", "/")
        rel_low = rel.lower()

        for sec in split_markdown_sections(md):
            title = str(sec["title"])
            title_low = title.lower()
            body = str(sec["text"])
            body_low = body.lower()

            score = 0.0
            raw_matched = 0
            title_raw_hits = 0
            exp_matched = 0

            for t in raw_terms:
                hit_title = t in title_low
                hit_path = t in rel_low
                cnt_body = body_low.count(t)
                if hit_title or hit_path or cnt_body > 0:
                    raw_matched += 1
                    if hit_title:
                        title_raw_hits += 1
                    score += (10.0 if hit_title else 0.0) + (3.0 if hit_path else 0.0) + min(cnt_body, 5) * 0.5

            for t in exp_terms:
                hit_title = t in title_low
                hit_path = t in rel_low
                cnt_body = body_low.count(t)
                if hit_title or hit_path or cnt_body > 0:
                    exp_matched += 1
                    score += (8.0 if hit_title else 0.0) + (3.5 if hit_path else 0.0) + min(cnt_body, 5) * 0.45

            if raw_matched == 0 and exp_matched == 0:
                continue

            if raw_terms and raw_matched == len(raw_terms):
                score *= 1.6
            if raw_terms and title_raw_hits == len(raw_terms):
                score *= 1.5
            if exp_terms and exp_matched >= min(2, len(exp_terms)):
                score *= 1.35
            if md.name == "field-notes.md":
                score *= 0.85

            all_match_terms = raw_terms + exp_terms
            preview_lines = []
            for ln in body.splitlines():
                ln_low = ln.lower()
                if any(t in ln_low for t in all_match_terms):
                    preview_lines.append(ln.strip()[:140])
                    if len(preview_lines) >= 2:
                        break

            scored.append(
                (
                    score,
                    {
                        "file": rel,
                        "title": title,
                        "lines": f"{sec['start_line']}-{sec['end_line']}",
                        "start_line": sec["start_line"],
                        "end_line": sec["end_line"],
                        "score": round(score, 2),
                        "expanded_terms": exp_terms,
                        "preview": preview_lines,
                    },
                )
            )

    scored.sort(key=lambda item: item[0], reverse=True)
    return [item[1] for item in scored[:top_k]]


def main() -> None:
    parser = argparse.ArgumentParser(description="CTF 弹药库精准章节与行号检索器（支持中英双语同义词扩展）")
    parser.add_argument("query", help="检索关键词（支持中文、英文或多词空格分隔）")
    parser.add_argument("--skill", default=None, help="限定在某个技能目录内搜索（如 ctf-web / ctf-crypto）")
    parser.add_argument("--top", type=int, default=8, help="返回最多结果条数（默认 8）")
    parser.add_argument("--all-skills", action="store_true", help="扩大至检索同目录下全部非 CTF 技能文档")
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="知识库根目录（默认自动定位）")
    args = parser.parse_args()

    raw_terms, exp_terms = expand_query_terms(args.query)
    hits = search_kb(args.query, root=args.root, skill=args.skill, top_k=args.top, all_skills=args.all_skills)
    print(
        json.dumps(
            {"query": args.query, "expanded_en": exp_terms, "count": len(hits), "results": hits},
            ensure_ascii=False,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
