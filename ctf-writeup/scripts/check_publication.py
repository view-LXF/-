"""Read one local UTF-8 draft and report review categories without quoting it."""
import argparse
import html
import re
import stat
import sys
import unicodedata
from pathlib import Path
from urllib.parse import unquote


RULES = {
    "flag": r"(?:ctf|flag)\s*\{|flag\s*[:=]\s*\S",
    "session": (
        r"(?<![a-z0-9_])(?:authorization|proxy-authorization|cookie|set-cookie|"
        r"session(?:id)?|access[_-]?token|refresh[_-]?token|token|api[_-]?key|"
        r"password|passwd|secret|密码|口令|访问令牌|刷新令牌|会话标识|密钥)"
        r"['\"*\x60_]{0,3}\s*[:=]"
    ),
    "private-key": r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
    "local-path": r"(?:[a-z]:[\\/](?:users|documents and settings)[\\/]|/(?:users|home)/|file://)",
    "private-link": (
        r"(?:https?:|(?<![\w:/]))//(?:[^/\s?#]+@|localhost\b|127\.|10\.|192\.168\.|169\.254\."
        r"|172\.(?:1[6-9]|2\d|3[01])\.|\[(?:::1\]|f[cd][\da-f]{2}:|fe[89ab][\da-f]:))"
    ),
    "contact": r"(?<![\w.+-])[\w.+-]+@[\w.-]+\.[a-z]{2,}\b",
    "hidden-comment": r"<!--",
    "attachment": (
        r"!\[|<(?:img|video|audio|iframe|object|embed|source|svg)\b|data:image/"
        r"|(?:\]\(\s*|^\s{0,3}\[[^\]]+\]:\s*|href\s*=\s*['\"])<?[^<>\n?#)\"'\]]*"
        r"\.(?:pdf|docx?|xlsx?|pptx?|zip|rar|7z|tar|gz|pcap(?:ng)?|har|log|png|jpe?g|webp|gif)"
        r"(?=[?#\s)>\"']|$)"
    ),
}
CHECKS = [(name, re.compile(expr, re.I)) for name, expr in RULES.items()]


def inspect_line(line):
    # Review both forms. Encoded markup and raw text can contain different signals.
    normal = unicodedata.normalize("NFKC", html.unescape(unquote(line)))
    normal = re.sub(r"[\u200b-\u200d\ufeff]|\\(?=[{}_.-])", "", normal)
    return [name for name, rule in CHECKS if rule.search(line) or rule.search(normal)]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("draft", type=Path, help="local UTF-8 Markdown or text file")
    args = parser.parse_args()
    count = 0
    has_text = False
    try:
        if not stat.S_ISREG(args.draft.lstat().st_mode):
            raise ValueError
        with args.draft.open(encoding="utf-8-sig") as data:
            for number, line in enumerate(data, 1):
                if "\0" in line:
                    raise ValueError
                has_text = has_text or bool(line.strip())
                issues = inspect_line(line)
                if issues:
                    print(f"line {number}: {', '.join(issues)}")
                    count += 1
        if not has_text:
            raise ValueError
    except (OSError, ValueError):
        print("Cannot check draft. Supply a readable, nonempty UTF-8 text file.", file=sys.stderr)
        return 2
    print(f"Lines to review: {count}. Check context and attachments manually.")
    return int(count > 0)


if __name__ == "__main__":
    raise SystemExit(main())
