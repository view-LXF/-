"""Regression tests for the single-pass defensive file monitor."""
import json
import io
import os
import stat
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

    def test_file_replaced_by_directory_preserves_contents(self):
        self.page.unlink()
        self.page.mkdir()
        note = self.page / "draft.txt"
        note.write_bytes(b"unpublished")
        result = self.enforce()
        self.assertTrue(note.is_file())
        self.assertEqual(note.read_bytes(), b"unpublished")
        self.assertFalse((self.state / "quarantine").exists())
        self.assertFalse(result["ok"])
        self.assertEqual([event["kind"] for event in result["events"]], ["type_conflict"])

    def test_directory_replaced_by_file_is_left_for_review(self):
        self.page.unlink()
        self.page.parent.rmdir()
        self.page.parent.write_bytes(b"work in progress")
        result = self.enforce()
        self.assertTrue(self.page.parent.is_file())
        self.assertEqual(self.page.parent.read_bytes(), b"work in progress")
        self.assertFalse(result["ok"])
        self.assertEqual([event["kind"] for event in result["events"]], ["type_conflict"])

    def during_restore(self, callback):
        copy = monitor.shutil.copyfile

        def copy_then_change(source, staged, **kwargs):
            result = copy(source, staged, **kwargs)
            callback()
            return result

        with patch.object(monitor.shutil, "copyfile", copy_then_change):
            return self.enforce()

    def test_lock_appears_after_staging(self):
        self.page.write_bytes(b"edit")
        result = self.during_restore((self.state / ".maintenance.lock").touch)
        self.assertEqual(self.page.read_bytes(), b"edit")
        self.assertEqual(result["effective_mode"], "observe")
        self.assertTrue(result["in_maintenance_window"])
        self.assertEqual(result["events"][0]["action"], "observed")
        self.assertEqual(list(self.page.parent.iterdir()), [self.page])

    def test_concurrent_edit_or_recreation_is_not_overwritten(self):
        for missing in (False, True):
            with self.subTest(missing=missing):
                if missing:
                    self.page.unlink()
                else:
                    self.page.write_bytes(b"edit")
                result = self.during_restore(lambda: self.page.write_bytes(b"new work"))
                self.assertEqual(self.page.read_bytes(), b"new work")
                self.assertFalse(result["ok"])
                self.assertEqual(result["events"][0]["action"], "observed")
                self.assertEqual(list(self.page.parent.iterdir()), [self.page])

    def test_lock_during_hash_prevents_quarantine(self):
        extra = self.page.parent / "notes.txt"
        extra.write_bytes(b"notes")
        digest = monitor.sha256_file

        def start_maintenance(path):
            value = digest(path)
            if path == extra:
                (self.state / ".maintenance.lock").touch()
            return value

        with patch.object(monitor, "sha256_file", start_maintenance):
            result = self.enforce()
        self.assertTrue(extra.exists())
        self.assertFalse((self.state / "quarantine").exists())
        self.assertTrue(result["in_maintenance_window"])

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

    def test_previous_incomplete_snapshot_cannot_quarantine_skipped_file(self):
        # Earlier snapshots retained a read_error entry instead of aborting creation.
        note = self.page.parent / "notes.txt"
        note.write_bytes(b"previously unreadable")
        manifest = self.state / "baselines/v1/manifest.json"
        data = json.loads(manifest.read_text(encoding="utf-8"))
        data["skipped"].append({"path": "app/notes.txt", "reason": "read_error:unavailable"})
        manifest.write_text(json.dumps(data), encoding="utf-8")
        self.page.write_bytes(b"pending review")
        report = monitor.scan_once(self.site, self.state, "v1")
        self.assertFalse(report["ok"])
        self.assertEqual(report["errors"][0]["stage"], "baseline")
        result = self.enforce()
        self.assertFalse(result["ok"])
        self.assertEqual(result["effective_mode"], "observe")
        self.assertEqual(self.page.read_bytes(), b"pending review")
        self.assertEqual(note.read_bytes(), b"previously unreadable")
        self.assertFalse((self.state / "quarantine").exists())
        with self.assertRaises(ValueError):
            monitor.approve_baseline(self.state, "v1")

    def test_missing_file_when_exclusive_publication_fails(self):
        self.page.unlink()
        method = "rename" if os.name == "nt" else "link"
        with patch.object(os, method, side_effect=OSError("unsupported")):
            result = self.enforce()
        self.assertFalse(result["ok"])
        self.assertEqual(result["errors"][0]["stage"], "restore_deleted")
        self.assertEqual(list(self.page.parent.iterdir()), [])

    def test_snapshot_without_mode_map_remains_readable(self):
        manifest = self.state / "baselines/v1/manifest.json"
        data = json.loads(manifest.read_text(encoding="utf-8"))
        data.pop("posix_modes", None)
        manifest.write_text(json.dumps(data), encoding="utf-8")
        monitor.approve_baseline(self.state, "v1")
        self.page.write_bytes(b"edit")
        self.assertTrue(self.enforce()["ok"])
        self.assertEqual(self.page.read_bytes(), b"original")

    @unittest.skipUnless(os.name == "nt", "Windows read-only attribute")
    def test_read_only_restore_cleans_up_staging_file(self):
        self.page.chmod(stat.S_IREAD)
        monitor.init_baseline(self.site, self.state, "v2", [])
        monitor.approve_baseline(self.state, "v2")
        self.page.chmod(stat.S_IWRITE)
        self.page.unlink()
        result = monitor.scan_once(self.site, self.state, "v2", "enforce", ["app"])
        self.assertTrue(result["ok"], result["errors"])
        self.assertEqual(list(self.page.parent.iterdir()), [self.page])
        self.assertEqual(self.page.read_bytes(), b"original")
        self.assertFalse(self.page.stat().st_mode & stat.S_IWRITE)

    @unittest.skipUnless(os.name == "nt", "Windows read-only attribute")
    def test_bad_read_only_backup_leaves_no_temp_file(self):
        self.page.write_bytes(b"changed")
        backup = self.state / "baselines/v1/files/app/page.txt"
        backup.write_bytes(b"damaged")
        backup.chmod(stat.S_IREAD)
        result = self.enforce()
        self.assertFalse(result["ok"])
        self.assertEqual(self.page.read_bytes(), b"changed")
        self.assertEqual(list(self.page.parent.iterdir()), [self.page])

    def test_copy_failure_cannot_publish_incomplete_baseline(self):
        with patch.object(monitor.shutil, "copy2", side_effect=OSError("copy failed")):
            with self.assertRaises(OSError):
                monitor.init_baseline(self.site, self.state, "v2", [])
        self.assertEqual([p.name for p in (self.state / "baselines").iterdir()], ["v1"])

    def test_cancelled_snapshot_removes_only_its_own_stage(self):
        root = self.state / "baselines"
        other = root / ".stage_other_run"
        other.mkdir()
        (other / "note").write_bytes(b"keep")
        original = monitor.shutil.copy2

        def interrupt_after_copy(source, destination):
            original(source, destination)
            destination.chmod(stat.S_IREAD)
            raise KeyboardInterrupt

        with patch.object(monitor.shutil, "copy2", interrupt_after_copy):
            with self.assertRaises(KeyboardInterrupt):
                monitor.init_baseline(self.site, self.state, "v2", [])
        self.assertEqual(set(root.iterdir()), {root / "v1", other})
        self.assertEqual((other / "note").read_bytes(), b"keep")
        self.assertEqual(monitor.scan_once(self.site, self.state, "v1")["events"], [])

    def test_interrupt_reports_cancellation_without_traceback(self):
        args = ["awd_fimon.py", "init-baseline", "--web-root", str(self.site),
                "--state-dir", str(self.state), "--version", "v2"]
        with patch.object(sys, "argv", args), patch.object(sys, "stderr", io.StringIO()) as err, \
                patch.object(monitor.shutil, "copy2", side_effect=KeyboardInterrupt):
            try:
                status = monitor.main()
            except KeyboardInterrupt:
                self.fail("CLI did not report cancellation")
        self.assertEqual(status, 130)
        self.assertTrue(json.loads(err.getvalue())["cancelled"])
        self.assertFalse((self.state / "baselines/v2").exists())

    def test_cli_output_is_readable_after_a_successful_write_in_legacy_locales(self):
        note = self.page.with_name("复盘-🌱.txt")
        note.write_bytes(b"example")
        for encoding in ("gbk", "ascii", "utf-8"):
            with self.subTest(encoding=encoding):
                version = f"test-{encoding}"
                args = [sys.executable, str(SCRIPTS / "awd_fimon.py"), "init-baseline",
                        "--web-root", str(self.site), "--state-dir", str(self.state), "--version", version]
                env = {**os.environ, "PYTHONIOENCODING": encoding}
                result = subprocess.run(args, capture_output=True, env=env, timeout=10)
                manifest = self.state / "baselines" / version / "manifest.json"
                self.assertTrue(manifest.is_file())
                self.assertEqual(result.returncode, 0, result.stderr)
                payload = json.loads(result.stdout)
                self.assertEqual(payload, json.loads(manifest.read_text(encoding="utf-8")))
                self.assertIn("app/" + note.name, payload["files"])
                failed = subprocess.run(args, capture_output=True, env=env, timeout=10)
                self.assertEqual(failed.returncode, 2)
                self.assertFalse(json.loads(failed.stderr)["ok"])

    def test_failed_restore_rolls_back_only_new_empty_parents(self):
        nested = self.page.parent / "section" / "notes" / "item.txt"
        nested.parent.mkdir(parents=True)
        nested.write_bytes(b"saved")
        monitor.init_baseline(self.site, self.state, "v2", [])
        monitor.approve_baseline(self.state, "v2")
        nested.unlink()
        nested.parent.rmdir()
        nested.parent.parent.rmdir()
        backup = self.state / "baselines/v2/files/app/section/notes/item.txt"
        backup.write_bytes(b"damaged")
        result = monitor.scan_once(self.site, self.state, "v2", "enforce", ["app"])
        self.assertFalse(result["ok"])
        self.assertEqual(result["errors"][0]["stage"], "restore_deleted")
        self.assertEqual(list(self.page.parent.iterdir()), [self.page])

    def test_lock_during_missing_tree_restore_leaves_no_new_directories(self):
        self.page.unlink()
        self.page.parent.rmdir()
        result = self.during_restore((self.state / ".maintenance.lock").touch)
        self.assertTrue(result["in_maintenance_window"])
        self.assertEqual(list(self.site.iterdir()), [])

    def test_cleanup_keeps_a_concurrent_writers_file(self):
        self.page.unlink()
        self.page.parent.rmdir()
        sibling = self.page.parent / "live.txt"

        def other_writer():
            sibling.write_bytes(b"in progress")
            (self.state / ".maintenance.lock").touch()

        result = self.during_restore(other_writer)
        self.assertTrue(result["in_maintenance_window"])
        self.assertEqual(list(self.page.parent.iterdir()), [sibling])
        self.assertEqual(sibling.read_bytes(), b"in progress")

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_permission_only_change_is_reported_without_writing(self):
        self.page.chmod(0o600)
        monitor.init_baseline(self.site, self.state, "v2", [])
        monitor.approve_baseline(self.state, "v2")
        self.page.chmod(0o640)
        for mode in ("observe", "enforce"):
            with self.subTest(mode=mode):
                report = monitor.scan_once(self.site, self.state, "v2", mode, ["app"])
                self.assertTrue(report["ok"])
                self.assertEqual(report["events_count"], 1)
                event = report["events"][0]
                self.assertEqual(event["kind"], "permissions_changed")
                self.assertEqual(event["path"], "app/page.txt")
                self.assertEqual((event["expected_mode"], event["actual_mode"]), ("0600", "0640"))
                self.assertEqual(event["action"], "observed")
                self.assertEqual(stat.S_IMODE(self.page.stat().st_mode), 0o640)
        self.page.chmod(0o600)
        self.assertEqual(monitor.scan_once(self.site, self.state, "v2")["events"], [])

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_restore_does_not_widen_existing_permissions(self):
        self.page.chmod(0o644)
        monitor.init_baseline(self.site, self.state, "v2", [])
        monitor.approve_baseline(self.state, "v2")
        self.page.write_bytes(b"new data")
        self.page.chmod(0o600)
        result = monitor.scan_once(self.site, self.state, "v2", "enforce", ["app"])
        self.assertTrue(result["ok"], result["errors"])
        self.assertEqual(self.page.read_bytes(), b"original")
        self.assertEqual(stat.S_IMODE(self.page.stat().st_mode), 0o600)

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_rejected_init_does_not_chmod_existing_state(self):
        self.state.chmod(0o750)
        with self.assertRaises((FileExistsError, PermissionError)):
            monitor.init_baseline(self.site, self.state, "v1", [])
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o750)
        with self.assertRaises(PermissionError):
            monitor.init_baseline(self.site, self.state, "v2", [])
        self.assertFalse((self.state / "baselines/v2").exists())

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_recreated_parent_is_private(self):
        self.page.unlink()
        self.page.parent.rmdir()
        result = self.enforce()
        self.assertTrue(result["ok"], result["errors"])
        self.assertEqual(stat.S_IMODE(self.page.parent.stat().st_mode), 0o700)
        self.assertEqual(self.page.read_bytes(), b"original")

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_backup_permission_change_cannot_broaden_restoration(self):
        self.page.chmod(0o600)
        monitor.init_baseline(self.site, self.state, "v2", [])
        backup = self.state / "baselines/v2/files/app/page.txt"
        backup.chmod(0o644)
        with self.assertRaises(RuntimeError):
            monitor.approve_baseline(self.state, "v2")
        backup.chmod(0o600)
        monitor.approve_baseline(self.state, "v2")
        self.page.unlink()
        backup.chmod(0o644)
        result = monitor.scan_once(self.site, self.state, "v2", "enforce", ["app"])
        self.assertFalse(result["ok"])
        self.assertFalse(self.page.exists())
        self.assertEqual(list(self.page.parent.iterdir()), [])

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
