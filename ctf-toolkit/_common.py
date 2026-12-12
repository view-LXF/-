#!/usr/bin/env python3
"""ctf-toolkit 公共安全 I/O、路径冲突校验、原子写入与统一命令行错误契约模块。"""
import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Optional

EXIT_OK = 0
EXIT_USAGE_ERROR = 2
EXIT_RUNTIME_ERROR = 3
EXIT_PATH_CONFLICT = 4


class ToolkitError(Exception):
    """带明确机器可读错误分类与标准退出码的工具异常。"""

    def __init__(self, message: str, error_type: str = "runtime_error", exit_code: int = EXIT_RUNTIME_ERROR, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.message = message
        self.error_type = error_type
        self.exit_code = exit_code
        self.details = details or {}


def emit_error(err: ToolkitError, debug: bool = False) -> int:
    """以统一 JSON 结构向 stderr 输出机器可读错误并返回规范退出码。"""
    payload: Dict[str, Any] = {
        "ok": False,
        "error": {
            "type": err.error_type,
            "message": err.message,
            "exit_code": err.exit_code,
        },
    }
    if err.details:
        payload["error"]["details"] = err.details
    print(json.dumps(payload, ensure_ascii=False, indent=2), file=sys.stderr)
    if debug:
        import traceback
        traceback.print_exc(file=sys.stderr)
    return err.exit_code


class ToolkitParser(argparse.ArgumentParser):
    """参数解析错误与业务参数校验共用 stderr JSON 和退出码。"""

    def error(self, message: str) -> None:
        self.exit(emit_error(ToolkitError(message, "usage_error", EXIT_USAGE_ERROR)))


def _canonical_path(path: Path) -> Path:
    """返回解析符号链接后的规范绝对路径（不要求目标已存在）。"""
    try:
        return path.expanduser().resolve(strict=False)
    except Exception:
        return Path(os.path.abspath(str(path.expanduser())))


def paths_refer_to_same_target(a: Path, b: Path) -> bool:
    """判断两个路径是否指向同一底层文件（兼容大小写不敏感文件系统、硬链接与符号链接）。"""
    ca = _canonical_path(a)
    cb = _canonical_path(b)
    if os.path.normcase(str(ca)) == os.path.normcase(str(cb)):
        return True
    try:
        if a.exists() and b.exists() and os.path.samefile(a, b):
            return True
    except OSError:
        pass
    return False


def validate_output_path(
    out_path: Path,
    input_paths: Iterable[Path] = (),
    other_output_paths: Iterable[Path] = (),
    overwrite: bool = False,
) -> Path:
    """校验输出路径，拒绝与输入文件相同、别名冲突、双输出冲突及未授权覆盖已有文件。"""
    canon_out = _canonical_path(out_path)
    if out_path.exists() and out_path.is_dir():
        raise ToolkitError(
            f"输出路径是目录而非文件: {out_path}",
            error_type="path_conflict",
            exit_code=EXIT_PATH_CONFLICT,
            details={"output": str(out_path)},
        )

    for inp in input_paths:
        if paths_refer_to_same_target(out_path, inp):
            raise ToolkitError(
                f"拒绝将输出写入输入原件（含别名/链接冲突）: {out_path}",
                error_type="path_conflict",
                exit_code=EXIT_PATH_CONFLICT,
                details={"input": str(inp), "output": str(out_path)},
            )

    for other in other_output_paths:
        if paths_refer_to_same_target(out_path, other):
            raise ToolkitError(
                f"多个输出参数指向同一目标路径: {out_path}",
                error_type="path_conflict",
                exit_code=EXIT_PATH_CONFLICT,
                details={"output": str(out_path), "conflict_with": str(other)},
            )

    if (out_path.exists() or out_path.is_symlink()) and not overwrite:
        raise ToolkitError(
            f"输出文件已存在，默认保留原文件（如需覆盖非输入文件请显式传 --overwrite）: {out_path}",
            error_type="output_exists",
            exit_code=EXIT_PATH_CONFLICT,
            details={"output": str(out_path)},
        )
    return canon_out


def atomic_write_bytes(
    out_path: Path,
    content: bytes,
    input_paths: Iterable[Path] = (),
    other_output_paths: Iterable[Path] = (),
    overwrite: bool = False,
    validator: Optional[Callable[[Path], None]] = None,
) -> Path:
    """先校验路径安全，再写入同目录临时文件并可选校验，全部通过后原子替换发布。"""
    validate_output_path(
        out_path,
        input_paths=input_paths,
        other_output_paths=other_output_paths,
        overwrite=overwrite,
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".ctf_tmp_", dir=str(out_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        if validator is not None:
            validator(tmp_path)
        # 预检后可能已有另一个任务写入同名结果，发布动作本身也必须拒绝覆盖。
        if overwrite:
            os.replace(tmp_path, out_path)
        else:
            try:
                if os.name == "nt":
                    os.rename(tmp_path, out_path)  # Windows rename refuses an existing target.
                else:
                    os.link(tmp_path, out_path)  # Same directory, exclusive publication.
            except FileExistsError as exc:
                raise ToolkitError(
                    f"输出文件已存在，已保留: {out_path}", "output_exists", EXIT_PATH_CONFLICT,
                    details={"output": str(out_path)},
                ) from exc
            except OSError as exc:
                raise ToolkitError(f"无法以不覆盖方式发布文件 {out_path}: {exc}", "output_publish_error") from exc
            if os.name != "nt":
                tmp_path.unlink()
        return out_path
    except Exception:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise


def atomic_write_text(
    out_path: Path,
    text: str,
    input_paths: Iterable[Path] = (),
    other_output_paths: Iterable[Path] = (),
    overwrite: bool = False,
) -> Path:
    """以 UTF-8 编码安全原子写入文本文件。"""
    return atomic_write_bytes(
        out_path,
        text.encode("utf-8"),
        input_paths=input_paths,
        other_output_paths=other_output_paths,
        overwrite=overwrite,
    )
