"""Generate blind offline exercises or grade a JSON response, using Python 3.9+."""
import argparse
import json
from pathlib import Path
import sys
import subprocess

from business import web_cases
from records import binary_cases
from weave import build_native, native_case


def portable_case(seed):
    original = (seed ^ 0x1c7a5fc3).to_bytes(4, "little") + seed.to_bytes(4, "big")
    x = list(original)
    checkpoints = []
    for r in range(5):
        t = 29 + r
        out = [0] * 8
        for i, v in enumerate(x):
            t = (t * 7 + v + i) % 256
            out[(5 * i + r) % 8] = t
        x = out
        checkpoints.append(bytes(x).hex())
    return (
        {"task": "8 个字节做五轮。轮 r=0..4 开始时 t=29+r，按 i=0..7 顺序取旧数组，"
                 "t=(7*t+old[i]+i) mod 256，把 t 写入新数组的 (5*i+r) mod 8。"
                 "已知最终字节，返回初始 input 和第 1 轮完成后的 first，均为小写十六进制字符串。",
         "output": checkpoints[-1]},
        {"input": original.hex(), "first": checkpoints[0]})


def cases(seed, native):
    binary, files = binary_cases(seed)
    tasks = {**web_cases(seed), **binary, "R1": portable_case(seed)}
    if native:
        tasks["R2"] = native_case(seed)
    return tasks, files


def encode(data):
    return json.dumps(data, sort_keys=True, ensure_ascii=False, indent=2)


def build(destination, seed, native):
    tasks, files = cases(seed, native)
    if native:
        files.update(build_native(seed))
    sheet = {key: question for key, (question, _) in tasks.items()}
    files["questions.json"] = (encode(sheet) + "\n").encode("utf-8")
    files["response.json"] = (encode(dict.fromkeys(tasks)) + "\n").encode("utf-8")
    destination.mkdir(parents=True, exist_ok=False)
    for name, data in files.items():
        (destination / name).write_bytes(data)


def unique_keys(pairs):
    mapping = dict(pairs)
    if len(mapping) != len(pairs):
        raise ValueError("duplicate JSON key")
    return mapping


def grade(answers, seed, native):
    tasks, _ = cases(seed, native)
    if not isinstance(answers, dict) or answers.keys() - tasks.keys():
        raise ValueError("expected a JSON object containing only question IDs")
    # Canonical JSON distinguishes 1, 1.0 and true, including nested fields.
    return {q: encode(answers.get(q)) == encode(expected)
            for q, (_, expected) in tasks.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("build", "grade"))
    parser.add_argument("path", type=Path, help="new output directory or submitted JSON file")
    parser.add_argument("--native", action="store_true", help="include Linux native task R2")
    parser.add_argument("--seed", type=int, default=2026, help="same value for build and grade")
    args = parser.parse_args()
    if not 0 <= args.seed < 2**31:
        parser.error("seed must be between 0 and 2147483647")
    try:
        if args.action == "build":
            if args.native and not sys.platform.startswith("linux"):
                parser.error("native build requires Linux, omit --native for portable mode")
            build(args.path, args.seed, args.native)
            print(args.path)
            return 0
        answers = json.loads(args.path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_keys)
        marks = grade(answers, args.seed, args.native)
        print(encode({"correct": sum(marks.values()), "total": len(marks), "cases": marks}))
        return 0 if all(marks.values()) else 1
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    sys.exit(main())
