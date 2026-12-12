#!/usr/bin/env python3
"""CTF 知识库精准章节切片检索器：按关键词返回精确文件路径、章节标题与起止行号，避免通读上千行大文件。"""
import argparse
import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent


def split_markdown_sections(path: Path) -> List[Dict[str, object]]:
    """将 Markdown 文件按 ## / ### 标题切分为带精确起止行号的章节块。"""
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
) -> List[Dict[str, object]]:
    """按标题、路径和正文加权检索知识库章节，返回带精确行号区间的 Top-K 结果。"""
    terms = [t.lower() for t in re.findall(r"[A-Za-z0-9_.\-/\u4e00-\u9fff]+", query) if t]
    if not terms:
        return []

    search_root = (root / skill) if skill else root
    if not search_root.exists():
        return []

    scored: List[Tuple[float, Dict[str, object]]] = []
    for md in search_root.rglob("*.md"):
        if ".git" in md.parts or md.name == "README.md":
            continue
        rel = str(md.relative_to(root)).replace("\\", "/")
        rel_low = rel.lower()

        for sec in split_markdown_sections(md):
            title = str(sec["title"])
            title_low = title.lower()
            body = str(sec["text"])
            body_low = body.lower()

            score = 0.0
            matched_terms = 0
            title_hits = 0
            for t in terms:
                hit_title = t in title_low
                hit_path = t in rel_low
                cnt_body = body_low.count(t)
                if hit_title or hit_path or cnt_body > 0:
                    matched_terms += 1
                    if hit_title:
                        title_hits += 1
                    score += (10.0 if hit_title else 0.0) + (3.0 if hit_path else 0.0) + min(cnt_body, 5) * 0.5

            if matched_terms == 0:
                continue
            # 鼓励全部查询词同时命中，尤其是全部命中章节标题
            if matched_terms == len(terms):
                score *= 1.6
            if title_hits == len(terms):
                score *= 1.5
            # 轻微降权过长总览笔记，优先精准专题小节
            if md.name == "field-notes.md":
                score *= 0.85

            # 提取最多 2 条匹配行作为预览
            preview_lines = []
            for ln in body.splitlines():
                ln_low = ln.lower()
                if any(t in ln_low for t in terms):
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
                        "preview": preview_lines,
                    },
                )
            )

    scored.sort(key=lambda item: item[0], reverse=True)
    return [item[1] for item in scored[:top_k]]


def main() -> None:
    parser = argparse.ArgumentParser(description="CTF 弹药库精准章节与行号检索器")
    parser.add_argument("query", help="检索关键词（支持多词空格分隔，支持中英文）")
    parser.add_argument("--skill", default=None, help="限定在某个技能目录内搜索（如 ctf-web / ctf-crypto）")
    parser.add_argument("--top", type=int, default=8, help="返回最多结果条数（默认 8）")
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="知识库根目录（默认自动定位）")
    args = parser.parse_args()

    hits = search_kb(args.query, root=args.root, skill=args.skill, top_k=args.top)
    print(json.dumps({"query": args.query, "count": len(hits), "results": hits}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
