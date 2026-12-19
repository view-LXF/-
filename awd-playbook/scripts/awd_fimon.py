#!/usr/bin/env python3
"""AWD Web 目录版本化文件完整性监控工具（v5.0）：
- A02: 分离 init-baseline / approve-baseline / scan，按不可变版本保存基线与清单，重启绝不销毁旧基线或信任当前目录；
- A03: 默认 --mode observe（纯只读观察，零写入），仅显式 --mode enforce 时才对已批准不可变路径执行恢复，自动排除正常写入目录与维护锁；
- A04: 隔离命名包含时间戳+唯一ID+摘要+编码相对路径防重名，逐项捕获异常不中断扫描，严格拦截目录外符号链接。
"""
import argparse
import errno
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import time
import uuid
from contextlib import ExitStack
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, TextIO


def sha256_file(path: Path) -> str:
    """流式计算文件 SHA-256 摘要。"""
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def is_within_root(target: Path, root: Path) -> bool:
    """解析真实路径并验证 target 严格位于 root 目录内部（防符号链接越界）。"""
    try:
        real_root = root.resolve(strict=True)
        real_target = target.resolve(strict=True)
        real_target.relative_to(real_root)
        return True
    except Exception:
        return False


def _version_dir(state_dir: Path, version: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", version) or version.endswith("."):
        raise ValueError(f"非法基线版本号: {version!r}")
    return state_dir / "baselines" / version


def _web_directory(web_root: Path, state_dir: Path) -> Path:
    root = web_root.resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(root)
    state = state_dir.resolve()
    if state.is_relative_to(root) or root.is_relative_to(state):
        raise ValueError("站点目录与状态目录必须分开，不能相互包含")
    return root


def _relative_path(value: str) -> str:
    if not value.strip() or "\\" in value or ":" in value or any(
        part in ("", ".", "..") for part in value.split("/")
    ):
        raise ValueError(f"需要非空的相对路径: {value!r}")
    return value


def _prefixes(values: List[str]) -> List[str]:
    return [_relative_path(p.replace("\\", "/").rstrip("/")) for p in values]


def _matches(rel: str, prefixes: List[str]) -> bool:
    return any(Path(rel).is_relative_to(prefix) for prefix in prefixes)


def _linked(path: Path) -> bool:
    """Also skip Windows junctions on Python versions before Path.is_junction."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _plain_path(root: Path, rel: str) -> Path:
    target = root
    for part in _relative_path(rel).split("/"):
        target = target / part
        if _linked(target):
            raise ValueError(f"路径包含链接或重解析点: {rel}")
    return target


def _load_manifest(state_dir: Path, version: str) -> Dict[str, Any]:
    _version_dir(state_dir, version)
    path = _plain_path(state_dir, f"baselines/{version}/manifest.json")
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if manifest["version"] != version or manifest["file_count"] != len(manifest["files"]):
        raise ValueError("基线版本或文件数量与清单不一致")
    if "posix_modes" in manifest:
        modes = manifest["posix_modes"]
        if (not isinstance(modes, dict) or modes.keys() != manifest["files"].keys()
                or any(type(mode) is not int or not 0 <= mode <= 0o7777 for mode in modes.values())):
            raise ValueError("基线的文件权限记录不完整或无效")
    for rel in manifest["files"]:
        _relative_path(rel)
    return manifest


def _incomplete_paths(manifest: Dict[str, Any]) -> List[str]:
    """Legacy snapshots recorded copy errors in skipped instead of aborting."""
    return [
        _relative_path(item["path"]) for item in manifest.get("skipped", [])
        if item["reason"].startswith("read_error")
    ]


def _require_unchanged(web: Path, rel: str, observed: str) -> None:
    current = _plain_path(web, rel)
    if not current.is_file() or sha256_file(current) != observed:
        raise ValueError("文件在扫描后已变化，已保留现场，请重新核对")


def _remove_empty_parent(path: Path, created: os.stat_result) -> None:
    """Roll back our own mkdir only. A concurrent writer may now own the path."""
    try:
        if os.path.samestat(created, path.lstat()):
            path.rmdir()
    except FileNotFoundError:
        pass
    except OSError as exc:
        if exc.errno not in (errno.ENOTEMPTY, errno.EEXIST):
            raise


def _prepare_parents(web: Path, dst: Path, rollback: ExitStack) -> None:
    # Path.mkdir(parents=True) would apply the default mode to intermediate folders.
    for parent in reversed(dst.relative_to(web).parents):
        if not parent.parts:
            continue
        directory = web / parent
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError:
            if _linked(directory) or not directory.is_dir():
                raise
        else:
            rollback.callback(_remove_empty_parent, directory, directory.lstat())


def _discard_staged(staged: Path) -> None:
    try:
        staged.unlink(missing_ok=True)
    except PermissionError:
        if os.name != "nt" or _linked(staged):
            raise
        staged.chmod(stat.S_IWRITE)
        staged.unlink()


def _restore(files: Path, web: Path, rel: str, expected: str, observed: Optional[str],
             can_write: Callable[[], bool], expected_mode: Optional[int]) -> bool:
    source = _plain_path(files, rel)
    dst = _plain_path(web, rel)
    if not source.is_file() or not is_within_root(source, files):
        raise ValueError("基线副本不可用")
    info = source.stat()
    mode = stat.S_IMODE(info.st_mode)
    if expected_mode is not None and mode != expected_mode:
        raise ValueError("基线副本权限发生变化，中止恢复")
    # Always remove the staging file first. Keep new directories only on success.
    with ExitStack() as rollback, ExitStack() as cleanup:
        _prepare_parents(web, dst, rollback)
        with tempfile.NamedTemporaryFile(dir=dst.parent, delete=False) as tmp:
            staged = Path(tmp.name)
            cleanup.callback(_discard_staged, staged)
        # Apply permissions only after verification. In particular, a read-only
        # Windows backup must not leave an undeletable temporary file on failure.
        shutil.copyfile(source, staged)
        os.utime(staged, ns=(info.st_atime_ns, info.st_mtime_ns))
        if sha256_file(staged) != expected:
            raise ValueError("基线副本完整性不符，中止恢复")
        if observed is not None:
            _require_unchanged(web, rel, observed)
            if os.name == "posix":
                live = dst.stat()
                replacement = staged.stat()
                if (live.st_uid, live.st_gid) != (replacement.st_uid, replacement.st_gid):
                    raise PermissionError("替换会改变属主或属组，请人工恢复")
                mode &= live.st_mode
        if not can_write():
            return False
        os.chmod(staged, mode & 0o777)
        if observed is None:
            # Windows rename refuses an existing destination. A hard link there
            # would share the read-only attribute and block temporary cleanup.
            if os.name == "nt":
                os.rename(staged, dst)
            else:
                os.link(staged, dst)
        else:
            os.replace(staged, dst)
        rollback.pop_all()
        return True


def _safe_rel_token(rel: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", rel.replace("\\", "/"))[:80]


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix" and path.stat().st_mode & 0o077:
        raise PermissionError(f"请使用仅当前账户可访问的专用目录，现有权限未修改: {path}")


def init_baseline(web_root: Path, state_dir: Path, version: str, exclude_prefixes: List[str]) -> Dict[str, Any]:
    """创建新版本基线（放入暂存后原子切换），若版本已存在则拒绝覆盖旧基线（A02）。"""
    real_web = _web_directory(web_root, state_dir)
    ver_dir = _version_dir(state_dir, version)
    norm_excludes = _prefixes(exclude_prefixes)
    baselines_root = _plain_path(state_dir, "baselines")
    _ensure_private_dir(state_dir)
    _ensure_private_dir(baselines_root)

    if _linked(ver_dir) or ver_dir.exists():
        raise FileExistsError(f"基线版本 {version} 已存在，禁止覆盖历史基线，请使用新版本号")

    manifest_files: Dict[str, str] = {}
    posix_modes: Dict[str, int] = {}
    skipped: List[Dict[str, str]] = []

    def fail_walk(exc: OSError) -> None:
        raise exc

    # Keep the target of os.replace inside a uniquely owned temporary directory.
    # The context also cleans up read-only copies on cancellation (Ctrl+C).
    with tempfile.TemporaryDirectory(prefix=f".stage_{version}_", dir=baselines_root) as work:
        stage_dir = Path(work) / "snapshot"
        files_copy = stage_dir / "files"
        files_copy.mkdir(parents=True)
        for cur_root, dirnames, filenames in os.walk(real_web, followlinks=False, onerror=fail_walk):
            cur_path = Path(cur_root)
            rel_dir = "" if cur_path == real_web else cur_path.relative_to(real_web).as_posix()
            # 过滤排除目录及符号链接目录
            kept_dirs = []
            for d in dirnames:
                dp = cur_path / d
                rel_d = f"{rel_dir}/{d}" if rel_dir else d
                if _matches(rel_d, norm_excludes) or _linked(dp):
                    skipped.append({"path": rel_d, "reason": "excluded_or_symlink_dir"})
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for fname in filenames:
                fp = cur_path / fname
                rel_f = f"{rel_dir}/{fname}" if rel_dir else fname
                if _matches(rel_f, norm_excludes):
                    skipped.append({"path": rel_f, "reason": "excluded"})
                    continue
                if _linked(fp) or not fp.is_file() or not is_within_root(fp, real_web):
                    skipped.append({"path": rel_f, "reason": "symlink_or_outside_root"})
                    continue
                dst = files_copy / _relative_path(rel_f)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(fp, dst)
                manifest_files[rel_f] = sha256_file(dst)
                if os.name == "posix":
                    posix_modes[rel_f] = stat.S_IMODE(dst.stat().st_mode)

        manifest = {
            "version": version,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "web_root": str(real_web),
            "approved": False,
            "approved_at": None,
            "excluded_prefixes": norm_excludes,
            "file_count": len(manifest_files),
            "files": manifest_files,
            "skipped": skipped,
        }
        if os.name == "posix":
            manifest["posix_modes"] = posix_modes
        (stage_dir / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(str(stage_dir), str(ver_dir))
        return manifest


def approve_baseline(state_dir: Path, version: str) -> Dict[str, Any]:
    """显式审核并批准指定版本基线，校验副本摘要完整一致后写入批准标记（A02）。"""
    manifest = _load_manifest(state_dir, version)
    if _incomplete_paths(manifest):
        raise ValueError("基线含读取失败记录，无法批准，请先人工核对")
    ver_dir = _version_dir(state_dir, version)
    mpath = ver_dir / "manifest.json"
    files_dir = _plain_path(ver_dir, "files")
    for rel, expected_sha in manifest["files"].items():
        fp = _plain_path(files_dir, rel)
        if not fp.is_file() or sha256_file(fp) != expected_sha:
            raise RuntimeError(f"基线副本完整性校验失败，拒绝批准: {rel}")
        if "posix_modes" in manifest and stat.S_IMODE(fp.stat().st_mode) != manifest["posix_modes"][rel]:
            raise RuntimeError(f"基线副本权限不一致，拒绝批准: {rel}")
    manifest["approved"] = True
    manifest["approved_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    tmp = mpath.with_name(f".approve_{uuid.uuid4().hex}")
    try:
        tmp.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, mpath)
    finally:
        tmp.unlink(missing_ok=True)
    return manifest


def scan_once(
    web_root: Path,
    state_dir: Path,
    version: str,
    mode: str = "observe",
    immutable_prefixes: Optional[List[str]] = None,
    exclude_prefixes: Optional[List[str]] = None,
    maintenance_lock: Optional[Path] = None,
) -> Dict[str, Any]:
    """执行单轮完整性核查：默认 observe 纯只读；仅已批准基线且显式 enforce 时按范围恢复。"""
    if mode not in ("observe", "enforce"):
        raise ValueError(f"未知扫描模式: {mode}")
    norm_immut = _prefixes(immutable_prefixes or [])
    if mode == "enforce" and not norm_immut:
        raise ValueError("enforce 必须通过 --immutable 明确指定受管文件或目录")
    real_web = _web_directory(web_root, state_dir)
    manifest = _load_manifest(state_dir, version)
    if Path(manifest["web_root"]) != real_web:
        raise ValueError("站点目录与基线记录不一致，请核对 --web-root")
    if manifest.get("approved") is not True:
        raise PermissionError(f"基线版本 {version} 尚未批准，拒绝启用监控（请先核对并执行 approve-baseline）")

    files_backup = _plain_path(_version_dir(state_dir, version), "files")
    baseline_files: Dict[str, str] = manifest["files"]
    modes = manifest.get("posix_modes", {})
    # Only infer directories from listed files. Compare paths using native case rules.
    baseline_paths = {Path(name): name for name in baseline_files}
    baseline_dirs = {parent for name in baseline_paths for parent in name.parents}
    incomplete = _incomplete_paths(manifest)
    norm_excludes = _prefixes(manifest.get("excluded_prefixes", []) + (exclude_prefixes or [])) + incomplete

    lock = maintenance_lock or state_dir / ".maintenance.lock"
    in_maintenance = lock.exists() or _linked(lock)

    def _can_write() -> bool:
        nonlocal in_maintenance
        # Once maintenance is seen, keep this pass read-only even if the lock is removed.
        in_maintenance = in_maintenance or lock.exists() or _linked(lock)
        return mode == "enforce" and not in_maintenance and not incomplete

    def _is_excluded(rel: str) -> bool:
        return _matches(rel, norm_excludes)

    def _is_enforceable(rel: str) -> bool:
        return _matches(rel, norm_immut) and _can_write()

    events: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = [
        {"path": rel, "stage": "baseline", "error": "旧基线记录读取失败，整轮仅观察，请人工核对"}
        for rel in incomplete
    ]
    current_files = set()
    skipped_dirs = set()

    def type_conflict(rel: str) -> None:
        skipped_dirs.add(real_web / rel)
        errors.append({"path": rel, "stage": "type_conflict", "error": "文件和目录类型不一致，请人工复核"})
        events.append({"kind": "type_conflict", "path": rel, "action": "observed"})

    def walk_error(exc: OSError) -> None:
        path = Path(exc.filename or real_web)
        skipped_dirs.add(path)
        errors.append({"path": str(path), "stage": "walk", "error": str(exc)})

    # 1. 遍历当前目录（逐项异常隔离，拦截目录外符号链接）
    for cur_root, dirnames, filenames in os.walk(real_web, followlinks=False, onerror=walk_error):
        cur_path = Path(cur_root)
        rel_dir = "" if cur_path == real_web else cur_path.relative_to(real_web).as_posix()
        kept_dirs = []
        for d in dirnames:
            dp = cur_path / d
            rel_d = f"{rel_dir}/{d}" if rel_dir else d
            if _is_excluded(rel_d):
                continue
            try:
                linked = _linked(dp)
            except OSError as exc:
                skipped_dirs.add(dp)
                errors.append({"path": rel_d, "stage": "stat", "error": str(exc)})
                continue
            if linked:
                skipped_dirs.add(dp)
                events.append({"kind": "symlink_skipped", "path": rel_d, "action": "observed_only"})
                continue
            if Path(rel_d) in baseline_paths:
                type_conflict(rel_d)
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in filenames:
            fp = cur_path / fname
            rel_f = f"{rel_dir}/{fname}" if rel_dir else fname
            if _is_excluded(rel_f):
                continue
            baseline_name = baseline_paths.get(Path(rel_f))
            if baseline_name is not None:
                current_files.add(baseline_name)
            try:
                if _linked(fp) or not fp.is_file() or not is_within_root(fp, real_web):
                    events.append({"kind": "symlink_or_escape_blocked", "path": rel_f, "action": "blocked_no_follow"})
                    continue
                if Path(rel_f) in baseline_dirs:
                    type_conflict(rel_f)
                    continue
                cur_sha = sha256_file(fp)
                expected_mode = modes.get(baseline_name)
                actual_mode = stat.S_IMODE(fp.stat().st_mode) if expected_mode is not None else None
            except OSError as exc:
                errors.append({"path": rel_f, "stage": "hash", "error": str(exc)})
                continue

            if baseline_name is None:
                ev: Dict[str, Any] = {"kind": "new_file", "path": rel_f, "sha256": cur_sha, "action": "observed"}
                if _is_enforceable(rel_f):
                    q_name = f"{int(time.time())}_{uuid.uuid4().hex[:8]}_{cur_sha[:8]}_{_safe_rel_token(rel_f)}"
                    try:
                        quarantine_dir = _plain_path(state_dir, "quarantine")
                        _require_unchanged(real_web, rel_f, cur_sha)
                        if _can_write():
                            _ensure_private_dir(quarantine_dir)
                            q_dst = quarantine_dir / q_name
                            shutil.move(str(fp), str(q_dst))
                            ev["action"] = "quarantined"
                            ev["quarantine_path"] = str(q_dst)
                    except (OSError, ValueError) as exc:
                        errors.append({"path": rel_f, "stage": "quarantine", "error": str(exc)})
                events.append(ev)
            elif cur_sha != baseline_files[baseline_name]:
                expected = baseline_files[baseline_name]
                ev = {"kind": "modified", "path": rel_f, "expected_sha256": expected, "actual_sha256": cur_sha, "action": "observed"}
                if expected_mode != actual_mode:
                    ev.update(expected_mode=f"{expected_mode:04o}", actual_mode=f"{actual_mode:04o}")
                if _is_enforceable(rel_f):
                    try:
                        if _restore(files_backup, real_web, rel_f, expected, cur_sha, _can_write, expected_mode):
                            ev["action"] = "restored"
                    except (OSError, ValueError) as exc:
                        errors.append({"path": rel_f, "stage": "restore_modified", "error": str(exc)})
                events.append(ev)
            elif expected_mode != actual_mode:
                # Permissions may have been deliberately tightened since approval.
                events.append({"kind": "permissions_changed", "path": rel_f, "action": "observed",
                               "expected_mode": f"{expected_mode:04o}", "actual_mode": f"{actual_mode:04o}"})

    # 2. 检测基线中缺失的文件
    for rel_f, expected_sha in baseline_files.items():
        if _is_excluded(rel_f) or rel_f in current_files:
            continue
        if (real_web / rel_f) in skipped_dirs or skipped_dirs.intersection((real_web / rel_f).parents):
            continue
        ev = {"kind": "deleted", "path": rel_f, "expected_sha256": expected_sha, "action": "observed"}
        if _is_enforceable(rel_f):
            try:
                if _restore(files_backup, real_web, rel_f, expected_sha, None, _can_write,
                            modes.get(rel_f)):
                    ev["action"] = "restored"
            except (OSError, ValueError) as exc:
                errors.append({"path": rel_f, "stage": "restore_deleted", "error": str(exc)})
        events.append(ev)

    return {
        "ok": not errors,
        "baseline_version": version,
        "requested_mode": mode,
        "effective_mode": "observe" if in_maintenance or incomplete else mode,
        "in_maintenance_window": in_maintenance,
        "events_count": len(events),
        "errors_count": len(errors),
        "events": events,
        "errors": errors,
    }


def _report(payload: Dict[str, Any], stream: TextIO) -> None:
    # Escape non-ASCII only for legacy streams. A completed operation must not be
    # reported as failed just because the terminal cannot represent a file name.
    escape = (stream.encoding or "").lower() not in ("utf-8", "utf8")
    print(json.dumps(payload, ensure_ascii=escape, indent=2), file=stream)


def main() -> int:
    parser = argparse.ArgumentParser(description="AWD 版本化文件完整性监控工具（默认 observe 零写入，严禁重启重建基线）")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init-baseline", help="创建新版本基线（不覆盖已有版本）")
    p_init.add_argument("--web-root", type=Path, required=True)
    p_init.add_argument("--state-dir", type=Path, required=True)
    p_init.add_argument("--version", required=True)
    p_init.add_argument("--exclude", nargs="*", default=["uploads", "cache", "logs", "runtime"])

    p_app = sub.add_parser("approve-baseline", help="核验完整性并显式批准指定版本基线")
    p_app.add_argument("--state-dir", type=Path, required=True)
    p_app.add_argument("--version", required=True)

    p_scan = sub.add_parser("scan", help="基于已批准基线执行单轮核查")
    p_scan.add_argument("--web-root", type=Path, required=True)
    p_scan.add_argument("--state-dir", type=Path, required=True)
    p_scan.add_argument("--version", required=True)
    p_scan.add_argument("--mode", choices=["observe", "enforce"], default="observe")
    p_scan.add_argument("--immutable", nargs="+", default=[], help="enforce 必填，仅处理列出的相对路径")
    p_scan.add_argument("--exclude", nargs="*", default=None, help="在基线之外追加排除项")
    p_scan.add_argument("--maintenance-lock", type=Path, help="默认使用状态目录中的 .maintenance.lock")

    args = parser.parse_args()
    try:
        if args.cmd == "init-baseline":
            res = init_baseline(args.web_root, args.state_dir, args.version, args.exclude)
        elif args.cmd == "approve-baseline":
            res = approve_baseline(args.state_dir, args.version)
        else:
            res = scan_once(
                args.web_root,
                args.state_dir,
                args.version,
                mode=args.mode,
                immutable_prefixes=args.immutable,
                exclude_prefixes=args.exclude,
                maintenance_lock=args.maintenance_lock,
            )
        _report(res, sys.stdout)
        return 0 if res.get("ok", True) else 1
    except KeyboardInterrupt:
        _report({"ok": False, "cancelled": True, "error": "操作已中断，请核对已完成的操作"}, sys.stderr)
        return 130
    except Exception as exc:
        _report({"ok": False, "error": str(exc)}, sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
