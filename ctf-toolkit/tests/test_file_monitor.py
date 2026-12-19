"""Regression tests for the single-pass defensive file monitor."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[2] / "awd-playbook" / "scripts"
sys.path.insert(0, str(SCRIPTS))
import awd_fimon as monitor


class MonitorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.site, self.state = root / "site", root / "state"
        self.page = self.site / "app" / "page.txt"
        self.page.parent.mkdir(parents=True)
        self.page.write_bytes(b"original")
        monitor.init_baseline(self.site, self.state, "v1", ["app/uploads"])
        monitor.approve_baseline(self.state, "v1")

    def enforce(self, **kwargs):
        return monitor.scan_once(self.site, self.state, "v1", "enforce", ["app"], **kwargs)

    def test_enforce_needs_explicit_relative_scope(self):
        self.page.write_bytes(b"edit")
        for scope in (None, [], [""], ["/"], ["."], ["../app"], ["/app"], ["C:/app"]):
            with self.subTest(scope=scope), self.assertRaises(ValueError):
                monitor.scan_once(self.site, self.state, "v1", "enforce", scope)
        self.assertEqual(self.page.read_bytes(), b"edit")
        self.assertFalse((self.state / "quarantine").exists())

    def test_scan_adds_to_exclusions_and_respects_sibling(self):
        for folder in ("app/uploads", "app/logs", "apple", "app/lib"):
            sub = self.site / folder
            sub.mkdir()
            (sub / "new.txt").write_bytes(b"new")
        result = self.enforce(exclude_prefixes=["app/logs/"])
        self.assertTrue(result["ok"])
        self.assertEqual({e["path"]: e["action"] for e in result["events"]},
                         {"app/lib/new.txt": "quarantined", "apple/new.txt": "observed"})
        for folder in ("app/uploads", "app/logs", "apple"):
            self.assertEqual((self.site / folder / "new.txt").read_bytes(), b"new")
        self.assertFalse((self.site / "app/lib/new.txt").exists())

    def test_locks_and_observe_leave_files_untouched(self):
        self.page.unlink()
        self.assertEqual(monitor.scan_once(self.site, self.state, "v1")["events"][0]["action"], "observed")
        for lock in (None, self.state / "custom.lock"):
            marker = lock or self.state / ".maintenance.lock"
            marker.touch()
            result = self.enforce(maintenance_lock=lock)
            self.assertEqual(result["effective_mode"], "observe")
            self.assertTrue(result["in_maintenance_window"])
            self.assertFalse(self.page.exists())
            self.assertFalse((self.state / "quarantine").exists())
            marker.unlink()
        self.assertTrue(self.enforce()["ok"])
        self.assertEqual(self.page.read_bytes(), b"original")
        self.page.write_bytes(b"modified")
        self.assertEqual(self.enforce()["events"][0]["action"], "restored")
        self.assertEqual(self.page.read_bytes(), b"original")

    def test_refuse_wrong_root_or_nested_state(self):
        other = self.site.parent / "other"
        other.mkdir()
        with self.assertRaises(ValueError):
            monitor.scan_once(other, self.state, "v1", "enforce", ["app"])
        with self.assertRaises(ValueError):
            monitor.init_baseline(self.site, self.site / "data", "v2", [])
        self.assertEqual(list(other.iterdir()), [])
        self.assertFalse((self.site / "data").exists())

    def test_bad_backup_returns_partial_failure_and_preserves_file(self):
        self.page.write_bytes(b"edit")
        (self.state / "baselines/v1/files/app/page.txt").write_bytes(b"damaged")
        args = [sys.executable, str(SCRIPTS / "awd_fimon.py"), "scan", "--web-root", str(self.site),
                "--state-dir", str(self.state), "--version", "v1", "--mode", "enforce"]
        self.assertEqual(subprocess.run(args, capture_output=True).returncode, 2)
        result = subprocess.run(args + ["--immutable", "app"], capture_output=True)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertFalse(report["ok"])
        self.assertEqual(report["errors"][0]["stage"], "restore_modified")
        self.assertEqual(self.page.read_bytes(), b"edit")
        self.assertEqual(list(self.page.parent.iterdir()), [self.page])

    def test_copy_failure_cannot_publish_incomplete_baseline(self):
        with patch.object(monitor.shutil, "copy2", side_effect=OSError("copy failed")):
            with self.assertRaises(OSError):
                monitor.init_baseline(self.site, self.state, "v2", [])
        self.assertEqual([p.name for p in (self.state / "baselines").iterdir()], ["v1"])

    def test_unreadable_directory_is_not_a_deletion(self):
        original = os.scandir

        def read(path):
            if Path(path) == self.page.parent:
                raise PermissionError(13, "denied", str(path))
            return original(path)

        self.page.write_bytes(b"edit")
        with patch.object(os, "scandir", read):
            result = self.enforce()
        self.assertFalse(result["ok"])
        self.assertEqual(result["errors"][0]["stage"], "walk")
        self.assertEqual(result["events"], [])
        self.assertEqual(self.page.read_bytes(), b"edit")

    def test_skipped_directory_is_not_restored(self):
        self.page.unlink()
        self.page.parent.rmdir()
        other = self.site.parent / "other"
        other.mkdir()
        if os.name == "nt":
            # Junctions work on ordinary Windows accounts without symlink privileges.
            import _winapi
            _winapi.CreateJunction(str(other), str(self.page.parent))
        else:
            self.page.parent.symlink_to(other, target_is_directory=True)
        self.assertEqual([e["kind"] for e in self.enforce()["events"]], ["symlink_skipped"])
        self.assertEqual(list(other.iterdir()), [])
