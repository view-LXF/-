#!/usr/bin/env python3
"""CTF 知识库精准章节切片检索器（v5.0）：
- K01: 严格按 CommonMark 规则追踪围栏代码块（``` / ~~~、缩进与长度），围栏内 # 注释绝不切分为标题；
- K02: 最长中文术语优先消费 + 专指词/泛词分层计分 + 稳定确定性排序，杜绝泛词压过具体目标；
- K03: 扩展中文自然近义词（含摩尔斯电码/摩斯码等），精准召回英文与中文专题；
- K04: 严格校验 --root / --skill 边界（防越界、防不存在目录静默返回0）与 --top > 0；
- D03: 切片自动附带文档顶部的 AI 现代工具替代护栏与父章节标题，防止切片丢失前提。
"""
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

TOOLKIT_DIR = Path(__file__).resolve().parent
if str(TOOLKIT_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLKIT_DIR))

from _common import EXIT_OK, EXIT_USAGE_ERROR, ToolkitError, ToolkitParser, emit_error  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent

# 双语同义词表：中文词 -> (专指英文词列表 specific, 辅助泛词列表 generic)
# 匹配时严格按中文词长度降序最长优先消费，防止“鼠标流量”被短词“流量”稀释！
CN_TO_EN_SYNONYMS: Dict[str, Tuple[List[str], List[str]]] = {
    "原型链污染": (["prototype pollution", "prototype", "__proto__"], ["node"]),
    "原型污染": (["prototype pollution", "prototype", "__proto__"], ["node"]),
    "格式化字符串": (["format string", "%n"], ["printf"]),
    "位平面隐写": (["bitplane", "bit-plane", "bit plane"], ["lsb", "stego"]),
    "位平面": (["bitplane", "bit-plane", "bit plane"], ["lsb"]),
    "摩尔斯电码": (["morse", "morse code"], ["audio"]),
    "莫尔斯电码": (["morse", "morse code"], ["audio"]),
    "摩斯电码": (["morse", "morse code"], ["audio"]),
    "摩斯码": (["morse", "morse code"], ["audio"]),
    "摩尔斯": (["morse"], []),
    "键盘流量": (["keyboard", "keystroke", "hid keyboard"], ["usb", "hid"]),
    "鼠标流量": (["mouse", "mouse/pen", "drawing"], ["usb", "hid"]),
    "鼠标绘图": (["mouse", "drawing", "pen"], ["usb", "hid"]),
    "任意文件读": (["file read", "arbitrary file read", "lfi"], ["traversal"]),
    "命令注入": (["command injection"], ["rce", "exec"]),
    "命令执行": (["command injection", "rce"], ["exec"]),
    "代码执行": (["code execution", "rce"], []),
    "模板注入": (["ssti", "template injection", "jinja2", "twig", "pongo2"], ["template"]),
    "请求走私": (["request smuggling", "smuggling", "cl.te", "te.cl"], ["http"]),
    "缓存投毒": (["cache poisoning", "unkeyed"], ["cache"]),
    "条件竞争": (["race condition", "toctou"], ["concurrent"]),
    "认证绕过": (["auth bypass", "authentication bypass"], ["jwt", "oauth", "saml"]),
    "会话伪造": (["session forgery", "flask-unsign", "session cookie"], ["cookie", "jwt"]),
    "沙箱逃逸": (["sandbox escape", "pyjail", "bashjail", "vm2"], ["jail", "sandbox"]),
    "文件上传": (["file upload", "upload", "polyglot", "htaccess"], ["webshell"]),
    "文件包含": (["lfi", "rfi", "php://filter"], ["include"]),
    "路径穿越": (["path traversal", "traversal", "basename", "nginx alias"], []),
    "反序列化": (["deserialization", "unserialize", "pickle", "phar", "ysoserial"], []),
    "填充预言": (["padding oracle", "bleichenbacher"], ["cbc"]),
    "长度扩展": (["length extension", "hash length extension"], ["merkle"]),
    "离散对数": (["discrete logarithm", "dlp", "bsgs", "pohlig-hellman"], ["dh"]),
    "椭圆曲线": (["elliptic curve", "ecc", "ecdsa", "smart's attack"], []),
    "伪随机数": (["prng", "mt19937", "lcg", "xorshift128"], ["random"]),
    "明文攻击": (["known-plaintext", "bkcrack", "zipcrypto"], ["zip"]),
    "明文恢复": (["known-plaintext", "bkcrack", "zipcrypto"], ["zip"]),
    "内存取证": (["memory forensics", "volatility", "coredump", "memdump"], ["memory"]),
    "磁盘恢复": (["disk recovery", "deleted file", "fat16", "ext2", "btrfs", "apfs"], ["disk"]),
    "符号执行": (["symbolic execution", "angr", "z3", "triton"], []),
    "宽字节": (["gbk", "multibyte"], ["sqli"]),
    "二次注入": (["second-order", "second order"], ["sqli"]),
    "后量子": (["post-quantum", "kyber", "ml-kem", "falcon", "ntru"], []),
    "伪加密": (["pseudo", "pseudo-encryption"], ["zip"]),
    "反调试": (["anti-debug", "anti-debugging", "ptrace", "peb"], ["anti-analysis"]),
    "反编译": (["decompile", "decompiler", "ghidra", "ida", "jadx", "r2ghidra"], []),
    "频谱图": (["spectrogram"], ["fft", "audio"]),
    "格密码": (["lattice", "lll", "bkz", "lwe", "cvp", "hnp"], []),
    "分组密码": (["aes", "cbc", "ecb", "gcm", "padding oracle"], []),
    "流密码": (["stream cipher", "lfsr", "rc4", "berlekamp-massey"], []),
    "维吉尼亚": (["vigenere", "kasiski"], []),
    "零知识": (["zkp", "groth16", "kzg", "snarg"], []),
    "字节码": (["bytecode", "pyc", "marshal", "pyarmor"], []),
    "堆溢出": (["heap overflow", "heap", "tcache", "chunk"], ["glibc"]),
    "堆风水": (["heap", "tcache", "unsorted bin", "safe-linking"], ["glibc"]),
    "栈溢出": (["stack overflow", "buffer overflow", "canary", "rop"], []),
    "二维码": (["qr code", "qrcode", "zbar"], ["barcode"]),
    "小程序": (["wxapkg", "miniprogram", "uniapp"], []),
    "提示词": (["prompt", "prompt injection", "llm", "jailbreak", "rag"], []),
    "压缩包": (["zip", "archive", "rar", "7z"], []),
    "盲注": (["blind sqli", "blind", "boolean", "time-based"], ["sqli", "oracle"]),
    "注入": (["injection", "sqli", "ssti", "xxe"], []),
    "越权": (["idor", "access control", "privilege escalation"], ["auth"]),
    "提权": (["privesc", "privilege escalation", "suid", "sudo", "docker"], []),
    "隐写": (["steganography", "stego", "lsb"], []),
    "频谱": (["spectrogram", "fft"], ["audio"]),
    "音频": (["audio", "wav", "dtmf", "sstv", "deepsound"], []),
    "键盘": (["keyboard", "keystroke", "hid"], []),
    "鼠标": (["mouse", "drawing", "hid"], []),
    "流量": (["pcap", "network", "tshark", "wireshark"], []),
    "抓包": (["pcap", "tshark", "tcpdump", "wireshark"], []),
    "国密": (["sm2", "sm3", "sm4"], []),
    "仿射": (["affine"], []),
    "凯撒": (["caesar", "rot13"], []),
    "异或": (["xor", "otp"], []),
    "随机数": (["prng", "mt19937", "lcg"], ["random"]),
    "混淆": (["obfuscation", "mba", "deobfuscation"], ["vm"]),
    "仿真": (["unicorn", "qiling", "emulation"], []),
    "内核": (["kernel", "qemu", "vmlinux", "ebpf"], []),
    "日志": (["evtx", "event log", "usn", "registry"], ["windows", "log"]),
    "宽高": (["ihdr", "height", "crc"], ["png"]),
    "模型": (["pickle", "pytorch", "onnx", "safetensors", "adversarial"], []),
    "溯源": (["osint", "exif", "geoint", "whois"], []),
    "服务端请求伪造": (["ssrf", "server-side request forgery"], ["metadata", "internal"]),
    "零知识证明": (["zkp", "groth16", "kzg", "snarg", "zero-knowledge"], []),
    "虚拟机逆向": (["custom vm", "virtual machine", "bytecode", "vm"], ["reverse"]),
    "视频隐写": (["video", "ffmpeg", "mp4", "mkv", "frames"], ["stego"]),
    "音频隐写": (["audio", "spectrogram", "wav", "dtmf", "sstv", "lsb"], ["stego"]),
    "对称密码": (["symmetric", "aes", "des", "cbc", "ecb", "ctr", "gcm"], []),
    "安卓逆向": (["android", "apk", "smali", "dex", "jadx"], ["mobile"]),
    "容器逃逸": (["container escape", "docker", "cgroup", "privileged", "namespace"], ["escape"]),
    "智能合约": (["smart contract", "solidity", "evm", "reentrancy", "web3"], ["blockchain"]),
    "微信小程序": (["wxapkg", "wechat", "miniprogram"], ["mobile"]),
    "流量分析": (["pcap", "wireshark", "tshark", "tcp stream"], ["network"]),
    "云安全": (["cloud", "aws", "s3", "imds", "iam", "metadata"], []),
    "侧信道": (["side-channel", "side channel", "timing", "power analysis"], []),
    "无线电": (["radio", "rf", "sdr", "rtl-sdr", "iq"], ["signal"]),
    "蓝牙": (["bluetooth", "ble", "btle", "gatt"], ["wireless"]),
    "固件": (["firmware", "binwalk", "squashfs", "mips", "arm"], ["iot"]),
    "跨域": (["cors", "cross-origin", "postmessage", "csp", "xss"], ["browser"]),
    "安卓": (["android", "apk", "smali", "jadx"], ["mobile"]),
    "容器": (["docker", "container", "cgroup", "kubernetes"], []),
    "堆": (["heap", "tcache", "fastbin", "unsorted", "safe-linking"], ["glibc"]),
}

# 按长度降序预排，保证最长优先消费
_SORTED_CN_KEYS = sorted(CN_TO_EN_SYNONYMS.keys(), key=len, reverse=True)
_FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_HEADING_RE = re.compile(r"^ {0,3}(#{1,3})[ \t]+(.+)$")
_GUARDRAIL_PREFIX = "> **[AI 现代工具替代护栏]**"


def expand_query_terms(query: str) -> Tuple[List[str], List[str], List[str]]:
    """提取原始词，并用最长匹配优先把中文安全术语展开为 (raw_terms, specific_en, generic_en)。"""
    # 分开相邻的中英文词，保留 ASCII 文件名、路径及带连字符的术语。
    tokens = re.findall(r"[A-Za-z0-9_.\-/]+|[\u4e00-\u9fff]+", query.lower())
    raw_terms = ["writeup" if t == "write-up" else t for t in tokens if t.strip("_.-/")]
    # 混排时不能仅靠通用前缀 CTF 或孤立数字召回无关章节。
    if any(re.match(r"[\u4e00-\u9fff]", t) for t in raw_terms):
        raw_terms = [t for t in raw_terms if t != "ctf" and not t.isdigit()]
    specific_en: List[str] = []
    generic_en: List[str] = []

    remaining = query.lower()
    for cn_key in _SORTED_CN_KEYS:
        if cn_key in remaining:
            specs, gens = CN_TO_EN_SYNONYMS[cn_key]
            for s in specs:
                if s not in raw_terms and s not in specific_en:
                    specific_en.append(s)
            for g in gens:
                if g not in raw_terms and g not in specific_en and g not in generic_en:
                    generic_en.append(g)
            # 消费已匹配的最长中文术语，防止子串重复触发低专指泛词
            remaining = remaining.replace(cn_key, " ")

    # 若展开后专指词覆盖了某些泛词，从泛词里剔除重复
    generic_en = [g for g in generic_en if g not in specific_en]
    return raw_terms, specific_en, generic_en


def split_markdown_sections(path: Path) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """按 CommonMark 围栏规则安全切分 Markdown 章节（K01），返回 (sections, doc_guardrail)。"""
    # Iterate physical lines only. str.splitlines() also splits Unicode separators.
    with path.open(encoding="utf-8-sig", errors="replace") as stream:
        lines = [line.rstrip("\n") for line in stream]
    sections: List[Dict[str, Any]] = []
    doc_guardrail: Optional[str] = None

    # 提取文档顶部前 15 行内可能存在的 AI 现代替代护栏提示（D03）
    for ln in lines[:15]:
        if ln.strip().startswith(_GUARDRAIL_PREFIX):
            doc_guardrail = ln.strip()
            break

    # 检测并跳过顶部 YAML Frontmatter
    idx = 0
    if lines and lines[0].strip() == "---":
        for j in range(1, min(len(lines), 40)):
            if lines[j].strip() == "---":
                # A pair of thematic breaks can surround ordinary Markdown.
                header = next((ln for ln in lines[1:j] if ln.strip() and not ln.startswith("# ")), "")
                if re.match(r"^[\w.-]+:(?:\s|$)", header):
                    idx = j + 1
                break

    in_fence = False
    fence_char = ""
    fence_len = 0

    cur_title = path.name
    cur_level = 0
    cur_start = idx + 1
    cur_lines: List[str] = []
    heading_stack: List[Tuple[int, str]] = []

    def _flush(end_line: int) -> None:
        if not cur_lines:
            return
        if not any(ln.strip() for ln in cur_lines):
            return
        parents = [t for lvl, t in heading_stack if lvl < cur_level]
        sections.append(
            {
                "title": cur_title,
                "heading_level": cur_level,
                "parent_title": " > ".join(parents) if parents else None,
                "start_line": cur_start,
                "end_line": end_line,
                "text": "\n".join(cur_lines),
            }
        )

    for line_no in range(idx + 1, len(lines) + 1):
        line = lines[line_no - 1]

        if in_fence:
            cur_lines.append(line)
            # CommonMark 关闭规则：至多 3 空格缩进 + >= fence_len 个同种围栏字符 + 仅空白尾缀
            close_m = re.match(rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}[ \t]*$", line)
            if close_m:
                in_fence = False
                fence_char = ""
                fence_len = 0
            continue

        # 检查是否开启围栏代码块
        open_m = _FENCE_OPEN_RE.match(line)
        if open_m:
            marker, info = open_m.group(1), open_m.group(2)
            # 反引号围栏的 info string 不能包含反引号（CommonMark 规范）
            if not (marker[0] == "`" and "`" in info):
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                cur_lines.append(line)
                continue

        # 围栏外部：检查是否为 # / ## / ### 章节标题
        head_m = _HEADING_RE.match(line)
        if head_m:
            _flush(line_no - 1)
            level = len(head_m.group(1))
            title = head_m.group(2).strip(" \t")
            # Only separated hash marks close a heading. Preserve names like C#.
            prefix = title.rstrip("#")
            if prefix.endswith((" ", "\t")) or not prefix:
                title = prefix.rstrip(" \t")
            heading_stack = [(lvl, t) for lvl, t in heading_stack if lvl < level]
            heading_stack.append((level, title))
            cur_title = title
            cur_level = level
            cur_start = line_no
            cur_lines = [line]
        else:
            cur_lines.append(line)

    _flush(len(lines))
    return sections, doc_guardrail


def _term_count(text: str, term: str) -> int:
    """对短纯 ASCII 词加词边界防止子串误击（例如 hid 误中 hidden），其余词子串计数。"""
    if re.fullmatch(r"[a-z0-9]{1,4}", term):
        return len(re.findall(rf"(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])", text))
    return text.count(term)


def _validate_search_scope(root: Path, skill: Optional[str]) -> Tuple[Path, Path]:
    """校验根目录与技能限定范围，杜绝越界路径或不存在技能静默返回空列表（K04）。"""
    canon_root = root.expanduser().resolve(strict=False)
    if not canon_root.exists() or not canon_root.is_dir():
        raise ToolkitError(f"知识库根目录不存在或非目录: {root}", "usage_error", EXIT_USAGE_ERROR)

    if skill is None:
        return canon_root, canon_root

    if not skill.strip() or Path(skill).is_absolute():
        raise ToolkitError(f"非法的 --skill 名称: {skill!r}", "usage_error", EXIT_USAGE_ERROR)

    target = (canon_root / skill).resolve(strict=False)
    try:
        target.relative_to(canon_root)
    except ValueError as exc:
        raise ToolkitError(
            f"--skill 参数越界（超出根目录 {canon_root}）: {skill!r}",
            "usage_error",
            EXIT_USAGE_ERROR,
        ) from exc

    if not target.exists() or not target.is_dir():
        raise ToolkitError(
            f"指定的技能目录不存在: {skill!r}（根目录：{canon_root}）",
            "skill_not_found",
            EXIT_USAGE_ERROR,
        )
    return canon_root, target


def search_kb(
    query: str,
    root: Path = REPO_ROOT,
    skill: Optional[str] = None,
    top_k: int = 8,
    all_skills: bool = False,
) -> List[Dict[str, Any]]:
    """按标题、路径和正文分层加权检索知识库章节，保证围栏完整与排名确定。"""
    if top_k <= 0:
        raise ToolkitError(f"--top 必须为正整数，当前值: {top_k}", "usage_error", EXIT_USAGE_ERROR)
    canon_root, search_root = _validate_search_scope(root, skill)

    raw_terms, spec_terms, gen_terms = expand_query_terms(query)
    if not raw_terms and not spec_terms and not gen_terms:
        return []

    raw_phrase = " ".join(raw_terms).strip()
    md_files = sorted(search_root.rglob("*.md"), key=lambda p: str(p.relative_to(canon_root)).replace("\\", "/"))
    scored: List[Tuple[float, str, int, Dict[str, Any]]] = []

    for md in md_files:
        if ".git" in md.parts or md.name == "README.md" or not md.is_file():
            continue
        rel_parts = md.relative_to(canon_root).parts
        if not skill and not all_skills and rel_parts and not (rel_parts[0].startswith("ctf-") or rel_parts[0].startswith("awd-")):
            continue
        rel = "/".join(rel_parts)
        rel_low = rel.lower()

        sections, doc_guardrail = split_markdown_sections(md)
        for sec in sections:
            title = str(sec["title"])
            title_low = title.lower()
            parent_low = str(sec["parent_title"] or "").lower()
            body = str(sec["text"])
            body_low = body.lower()

            score = 0.0
            raw_matched = 0
            title_raw_hits = 0
            spec_matched = 0
            title_spec_hits = 0
            gen_matched = 0

            # 1. 原始查询词
            for t in raw_terms:
                hit_title = _term_count(title_low, t) > 0
                hit_parent = _term_count(parent_low, t) > 0
                hit_path = t in rel_low
                cnt_body = _term_count(body_low, t)
                if hit_title or hit_parent or hit_path or cnt_body > 0:
                    raw_matched += 1
                    if hit_title:
                        title_raw_hits += 1
                    score += (12.0 if hit_title else 0.0) + (4.0 if hit_parent else 0.0) + (3.0 if hit_path else 0.0) + min(cnt_body, 5) * 0.6

            # 2. 高专指度双语扩展词（如 mouse / keyboard / morse / prototype pollution）
            for t in spec_terms:
                hit_title = _term_count(title_low, t) > 0
                hit_parent = _term_count(parent_low, t) > 0
                hit_path = t in rel_low
                cnt_body = _term_count(body_low, t)
                if hit_title or hit_parent or hit_path or cnt_body > 0:
                    spec_matched += 1
                    if hit_title:
                        title_spec_hits += 1
                    score += (14.0 if hit_title else 0.0) + (4.5 if hit_parent else 0.0) + (4.0 if hit_path else 0.0) + min(cnt_body, 5) * 0.7

            # 3. 泛词仅作为辅分，不能压过专指词
            for t in gen_terms:
                hit_title = _term_count(title_low, t) > 0
                hit_path = t in rel_low
                cnt_body = _term_count(body_low, t)
                if hit_title or hit_path or cnt_body > 0:
                    gen_matched += 1
                    score += (3.0 if hit_title else 0.0) + (1.5 if hit_path else 0.0) + min(cnt_body, 3) * 0.2

            # 如果查询包含专指词，但该章节一个原词或专指词都没命中（仅撞到泛词），直接跳过防无关近似答案
            if (spec_terms and raw_matched == 0 and spec_matched == 0) or (raw_matched == 0 and spec_matched == 0 and gen_matched == 0):
                continue

            if len(raw_terms) >= 2 and raw_phrase in title_low:
                score += 10.0
            if raw_terms and raw_matched == len(raw_terms):
                score *= 1.5
            if raw_terms and title_raw_hits == len(raw_terms):
                score *= 1.4
            if title_spec_hits > 0:
                score *= 1.35
            if md.name == "field-notes.md":
                score *= 0.80
            if md.name == "SKILL.md":
                # 略微低于具体专题正文章节，让内容详实的章节优先排在路由表前
                score *= 0.85

            all_match_terms = raw_terms + spec_terms + gen_terms
            preview_lines = []
            for ln in body.splitlines():
                ln_low = ln.lower()
                if any(_term_count(ln_low, t) > 0 for t in all_match_terms):
                    preview_lines.append(ln.strip()[:140])
                    if len(preview_lines) >= 2:
                        break

            item: Dict[str, Any] = {
                "file": rel,
                "title": title,
                "parent_title": sec["parent_title"],
                "lines": f"{sec['start_line']}-{sec['end_line']}",
                "start_line": sec["start_line"],
                "end_line": sec["end_line"],
                "score": round(score, 2),
                "expanded_specific": spec_terms,
                "expanded_generic": gen_terms,
                "doc_guardrail": doc_guardrail,
                "preview": preview_lines,
            }
            scored.append((score, rel, int(sec["start_line"]), item))

    # 确定性排序：分数降序 -> 路径升序 -> 起始行升序
    scored.sort(key=lambda x: (-x[0], x[1], x[2]))
    return [x[3] for x in scored[:top_k]]


def main() -> int:
    parser = ToolkitParser(description="CTF 弹药库精准章节与行号检索器（CommonMark 围栏感知 + 中英双语分层排序）")
    parser.add_argument("query", help="检索关键词（支持中文、英文或多词空格分隔）")
    parser.add_argument("--skill", default=None, help="限定在某个技能目录内搜索（如 ctf-web / ctf-crypto）")
    parser.add_argument("--top", type=int, default=8, help="返回最多结果条数（必须为正整数，默认 8）")
    parser.add_argument("--all-skills", action="store_true", help="扩大至检索同目录下全部非 CTF 技能文档")
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="知识库根目录（默认自动定位）")
    parser.add_argument("--debug", action="store_true", help="出错时输出堆栈信息")
    args = parser.parse_args()

    try:
        raw_terms, spec_terms, gen_terms = expand_query_terms(args.query)
        hits = search_kb(args.query, root=args.root, skill=args.skill, top_k=args.top, all_skills=args.all_skills)
        print(
            json.dumps(
                {
                    "ok": True,
                    "query": args.query,
                    "raw_terms": raw_terms,
                    "expanded_specific": spec_terms,
                    "expanded_generic": gen_terms,
                    "count": len(hits),
                    "results": hits,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return EXIT_OK
    except ToolkitError as exc:
        return emit_error(exc, debug=args.debug)


if __name__ == "__main__":
    raise SystemExit(main())
