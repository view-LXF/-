#!/usr/bin/env python3
"""AWD Web 目录版本化文件完整性监控工具（v5.0，满足 A02 / A03 / A04 / A05 全部安全要求）：
- A02: 分离 init-baseline / approve-baseline / scan，按不可变版本保存基线与清单，重启绝不销毁旧基线或信任当前目录；
- A03: 默认 --mode observe（纯只读观察，零写入），仅显式 --mode enforce 时才对已批准不可变路径执行恢复，自动排除正常写入目录与维护锁；
- A04: 隔离命名包含时间戳+唯一ID+摘要+编码相对路径防重名，逐项捕获异常不中断扫描，严格拦截目录外符号链接。
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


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


def _safe_rel_token(rel: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", rel.replace("\\", "/"))[:80]


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def init_baseline(web_root: Path, state_dir: Path, version: str, exclude_prefixes: List[str]) -> Dict[str, Any]:
    """创建新版本基线（放入暂存后原子切换），若版本已存在则拒绝覆盖旧基线（A02）。"""
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", version):
        raise ValueError(f"非法基线版本号: {version!r}")
    real_web = web_root.resolve(strict=True)
    baselines_root = state_dir / "baselines"
    _ensure_private_dir(state_dir)
    _ensure_private_dir(baselines_root)

    ver_dir = baselines_root / version
    if ver_dir.exists():
        raise FileExistsError(f"基线版本 {version} 已存在，禁止覆盖历史基线，请使用新版本号")

    stage_dir = baselines_root / f".stage_{version}_{uuid.uuid4().hex[:8]}"
    files_copy = stage_dir / "files"
    files_copy.mkdir(parents=True, exist_ok=True)

    manifest_files: Dict[str, str] = {}
    skipped: List[Dict[str, str]] = []
    norm_excludes = [p.strip("/\\").replace("\\", "/") for p in exclude_prefixes if p.strip()]

    try:
        for cur_root, dirnames, filenames in os.walk(real_web, followlinks=False):
            cur_path = Path(cur_root)
            rel_dir = "" if cur_path == real_web else cur_path.relative_to(real_web).as_posix()
            # 过滤排除目录及符号链接目录
            kept_dirs = []
            for d in dirnames:
                dp = cur_path / d
                rel_d = f"{rel_dir}/{d}" if rel_dir else d
                if dp.is_symlink() or any(rel_d == ex or rel_d.startswith(ex + "/") for ex in norm_excludes):
                    skipped.append({"path": rel_d, "reason": "excluded_or_symlink_dir"})
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for fname in filenames:
                fp = cur_path / fname
                rel_f = f"{rel_dir}/{fname}" if rel_dir else fname
                if any(rel_f == ex or rel_f.startswith(ex + "/") for ex in norm_excludes):
                    skipped.append({"path": rel_f, "reason": "excluded"})
                    continue
                if fp.is_symlink() or not is_within_root(fp, real_web):
                    skipped.append({"path": rel_f, "reason": "symlink_or_outside_root"})
                    continue
                try:
                    digest = sha256_file(fp)
                    dst = files_copy / rel_f
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(fp, dst)
                    manifest_files[rel_f] = digest
                except OSError as exc:
                    skipped.append({"path": rel_f, "reason": f"read_error:{exc}"})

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
        (stage_dir / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(str(stage_dir), str(ver_dir))
        return manifest
    except Exception:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise


def approve_baseline(state_dir: Path, version: str) -> Dict[str, Any]:
    """显式审核并批准指定版本基线，校验副本摘要完整一致后写入批准标记（A02）。"""
    ver_dir = state_dir / "baselines" / version
    mpath = ver_dir / "manifest.json"
    if not mpath.exists():
        raise FileNotFoundError(f"基线版本不存在: {version}")
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    files_dir = ver_dir / "files"
    for rel, expected_sha in manifest["files"].items():
        fp = files_dir / rel
        if not fp.exists() or sha256_file(fp) != expected_sha:
            raise RuntimeError(f"基线副本完整性校验失败，拒绝批准: {rel}")
    manifest["approved"] = True
    manifest["approved_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    mpath.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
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
    ver_dir = state_dir / "baselines" / version
    mpath = ver_dir / "manifest.json"
    if not mpath.exists():
        raise FileNotFoundError(f"找不到指定基线版本 {version}（绝不自动从当前目录重建基线）")
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    if not manifest.get("approved"):
        raise PermissionError(f"基线版本 {version} 尚未批准，拒绝启用监控（请先核对并执行 approve-baseline）")

    real_web = web_root.resolve(strict=True)
    files_backup = ver_dir / "files"
    baseline_files: Dict[str, str] = manifest["files"]
    norm_excludes = [p.strip("/\\").replace("\\", "/") for p in (exclude_prefixes or manifest.get("excluded_prefixes", [])) if p.strip()]
    norm_immut = [p.strip("/\\").replace("\\", "/") for p in (immutable_prefixes or []) if p.strip()]

    in_maintenance = bool(maintenance_lock and maintenance_lock.exists())
    effective_mode = "observe" if (mode != "enforce" or in_maintenance) else "enforce"

    def _is_excluded(rel: str) -> bool:
        return any(rel == ex or rel.startswith(ex + "/") for ex in norm_excludes)

    def _is_enforceable(rel: str) -> bool:
        if _is_excluded(rel):
            return False
        if not norm_immut:
            return True
        return any(rel == im or rel.startswith(im + "/") for im in norm_immut)

    events: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    current_files = set()
    quarantine_dir = state_dir / "quarantine"
    if effective_mode == "enforce":
        _ensure_private_dir(quarantine_dir)

    # 1. 遍历当前目录（逐项异常隔离，拦截目录外符号链接）
    for cur_root, dirnames, filenames in os.walk(real_web, followlinks=False):
        cur_path = Path(cur_root)
        rel_dir = "" if cur_path == real_web else cur_path.relative_to(real_web).as_posix()
        kept_dirs = []
        for d in dirnames:
            dp = cur_path / d
            rel_d = f"{rel_dir}/{d}" if rel_dir else d
            if dp.is_symlink():
                events.append({"kind": "symlink_skipped", "path": rel_d, "action": "observed_only"})
                continue
            if _is_excluded(rel_d):
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in filenames:
            fp = cur_path / fname
            rel_f = f"{rel_dir}/{fname}" if rel_dir else fname
            if _is_excluded(rel_f):
                continue
            if fp.is_symlink() or not is_within_root(fp, real_web):
                events.append({"kind": "symlink_or_escape_blocked", "path": rel_f, "action": "blocked_no_follow"})
                continue
            current_files.add(rel_f)
            try:
                cur_sha = sha256_file(fp)
            except OSError as exc:
                errors.append({"path": rel_f, "stage": "hash", "error": str(exc)})
                continue

            if rel_f not in baseline_files:
                ev: Dict[str, Any] = {"kind": "new_file", "path": rel_f, "sha256": cur_sha, "action": "observed"}
                if effective_mode == "enforce" and _is_enforceable(rel_f):
                    q_name = f"{int(time.time())}_{uuid.uuid4().hex[:8]}_{cur_sha[:8]}_{_safe_rel_token(rel_f)}"
                    q_dst = quarantine_dir / q_name
                    try:
                        shutil.move(str(fp), str(q_dst))
                        ev["action"] = "quarantined"
                        ev["quarantine_path"] = str(q_dst)
                    except OSError as exc:
                        errors.append({"path": rel_f, "stage": "quarantine", "error": str(exc)})
                events.append(ev)
            elif cur_sha != baseline_files[rel_f]:
                ev = {"kind": "modified", "path": rel_f, "expected_sha256": baseline_files[rel_f], "actual_sha256": cur_sha, "action": "observed"}
                if effective_mode == "enforce" and _is_enforceable(rel_f):
                    src_bak = files_backup / rel_f
                    try:
                        if not is_within_root(src_bak, files_backup) or sha256_file(src_bak) != baseline_files[rel_f]:
                            raise RuntimeError("基线副本完整性不符，中止恢复")
                        shutil.copy2(src_bak, fp)
                        ev["action"] = "restored"
                    except Exception as exc:
                        errors.append({"path": rel_f, "stage": "restore_modified", "error": str(exc)})
                events.append(ev)

    # 2. 检测基线中缺失的文件
    for rel_f, expected_sha in baseline_files.items():
        if _is_excluded(rel_f) or rel_f in current_files:
            continue
        ev = {"kind": "deleted", "path": rel_f, "expected_sha256": expected_sha, "action": "observed"}
        if effective_mode == "enforce" and _is_enforceable(rel_f):
            src_bak = files_backup / rel_f
            dst = real_web / rel_f
            try:
                if not is_within_root(src_bak, files_backup) or sha256_file(src_bak) != expected_sha:
                    raise RuntimeError("基线副本完整性不符，中止恢复")
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_bak, dst)
                ev["action"] = "restored"
            except Exception as exc:
                errors.append({"path": rel_f, "stage": "restore_deleted", "error": str(exc)})
        events.append(ev)

    return {
        "ok": True,
        "baseline_version": version,
        "requested_mode": mode,
        "effective_mode": effective_mode,
        "in_maintenance_window": in_maintenance,
        "events_count": len(events),
        "errors_count": len(errors),
        "events": events,
        "errors": errors,
    }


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

    p_scan = sub.add_parser("scan", help="基于已批准基线执行单轮（或循环）核查")
    p_scan.add_argument("--web-root", type=Path, required=True)
    p_scan.add_argument("--state-dir", type=Path, required=True)
    p_scan.add_argument("--version", required=True)
    p_scan.add_argument("--mode", choices=["observe", "enforce"], default="observe")
    p_scan.add_argument("--immutable", nargs="*", default=[], help="enforce 模式下限定仅对这些受管不可变前缀生效")
    p_scan.add_argument("--exclude", nargs="*", default=None)
    p_scan.add_argument("--maintenance-lock", type=Path, default=None)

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
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
