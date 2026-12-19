"""Offline acceptance checks for the source distribution and Unix installer."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "benchmark"))
from check_wp import check_response  # noqa: E402
import run_benchmark as bench  # noqa: E402


class ReleaseTests(unittest.TestCase):
    def test_writeup_fixture_screen(self):
        draft = "| 题目 | 署名 | 状态 |\n|---|---|---|\n| 车站 | 林夕 | ACCEPTED |\n| 风铃 | 小满 | UNKNOWN |"
        self.assertEqual(check_response(draft, no_spoilers=True), [])
        for invalid in (draft.replace("UNKNOWN", "ACCEPTED"), draft.replace("林夕", "小满"),
                        draft + "\nflag{redacted_demo}", draft + "\nMOCK_ONLY_71f4",
                        draft + "\n![](station-private.png)", ""):
            self.assertTrue(check_response(invalid))
        spoiler = "# 按发车时间排序\n" + draft
        self.assertTrue(check_response(spoiler, no_spoilers=True))
        self.assertEqual(check_response(spoiler), [])

    def test_incomplete_writeup_does_not_replace_installed_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp) / "source"
            target = Path(tmp) / "installed"
            template = "ctf-writeup/references/formats.md"
            live = target / template
            live.parent.mkdir(parents=True)
            live.write_bytes(b"previous template")
            for folder in ROOT.iterdir():
                if folder.is_dir() and folder.name.startswith(("ctf-", "awd-")):
                    shutil.copytree(folder, dist / folder.name, ignore=shutil.ignore_patterns("formats.md"))
            installer = "install.ps1" if os.name == "nt" else "install.sh"
            script = shutil.copyfile(ROOT / installer, dist / installer)
            args = (["powershell", "-NoProfile", "-File", str(script), "-TargetDir", str(target), "-NoUserEnv"]
                    if os.name == "nt" else ["bash", str(script), str(target)])
            for invalid in ("missing", "empty"):
                with self.subTest(resource=invalid):
                    if invalid == "empty":
                        (dist / template).touch()
                    result = subprocess.run(args, cwd=tmp, capture_output=True, timeout=60)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(b"formats.md", result.stdout + result.stderr)
                    self.assertEqual(live.read_bytes(), b"previous template")
                    self.assertEqual(list(target.iterdir()), [target / "ctf-writeup"])

    def test_missing_topic_fails_even_with_optimization(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for folder in ROOT.glob("ctf-*"):
                if folder.is_dir():
                    shutil.copytree(folder, root / folder.name, ignore=shutil.ignore_patterns("audio.md"))
            script = root / "benchmark" / "run_benchmark.py"
            script.parent.mkdir()
            shutil.copyfile(bench.__file__, script)
            for level in ("0", "1"):
                with self.subTest(optimization=level):
                    report = root / f"report-{level}.json"
                    result = subprocess.run(
                        [sys.executable, str(script), "--json-out", str(report)],
                        cwd=root, timeout=90, capture_output=True, encoding="utf-8",
                        env={**os.environ, "PYTHONOPTIMIZE": level, "PYTHONUTF8": "1"},
                    )
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    data = json.loads(report.read_text(encoding="utf-8"))
                    cases = {row["id"]: row for row in data["results"]}
                    self.assertEqual(cases["C6"]["status"], "FAIL")
                    self.assertIn("audio.md", cases["C6"]["detail"])
                    self.assertEqual(cases["C7"]["status"], "FAIL")

    def test_timeout_does_not_skip_following_group(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            outcomes = [subprocess.TimeoutExpired("test", 1), bench.CaseResult("completed")]
            with patch.object(bench, "REGISTRY", bench.REGISTRY[:2]), \
                    patch.object(bench, "run_case", side_effect=outcomes), \
                    patch.object(sys, "argv", ["bench", "--case-timeout", "1", "--json-out", str(report)]), \
                    patch("builtins.print"):
                self.assertEqual(bench.main(), 1)
            rows = json.loads(report.read_text(encoding="utf-8"))["results"]
            self.assertEqual([row["status"] for row in rows], ["FAIL", "PASS"])
            self.assertIn("timeout", rows[0]["detail"])

    @unittest.skipUnless(os.name == "nt", "Windows PowerShell installer")
    def test_failed_stage_preserves_other_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            # Cover the old second-resolution stage names throughout PowerShell startup.
            now = datetime.now()
            markers = []
            for offset in range(-1, 16):
                stamp = (now + timedelta(seconds=offset)).strftime("%Y%m%d_%H%M%S")
                marker = target / f".ctf_skills_stage_{stamp}" / "marker.txt"
                marker.parent.mkdir()
                marker.write_bytes(b"keep")
                markers.append(marker)
            failed = subprocess.run(
                ["powershell", "-NoProfile", "-File", str(ROOT / "install.ps1"),
                 "-TargetDir", str(target), "-NoUserEnv", "-SimulateFailAt", "stage:ctf-playbook"],
                capture_output=True, timeout=15,
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn(b"Simulated failure during staging", failed.stdout)
            self.assertEqual(set(target.iterdir()), {p.parent for p in markers})
            for marker in markers:
                self.assertEqual(marker.read_bytes(), b"keep")

    @unittest.skipUnless(os.name == "posix", "Unix Bash installer")
    def test_unix_fresh_install_rollback_and_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            target = work / "custom 中文 dir"
            live = target / "ctf-toolkit" / "ctf_cli.py"
            args = ["bash", str(ROOT / "install.sh"), str(target)]
            env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"}
            subprocess.run(args, cwd=work, env=env, check=True, timeout=60, capture_output=True)
            self.assertTrue(live.is_file())
            for rel in ("SKILL.md", "references/formats.md", "agents/openai.yaml", "scripts/check_publication.py"):
                self.assertEqual((target / "ctf-writeup" / rel).read_bytes(),
                                 (ROOT / "ctf-writeup" / rel).read_bytes())
            old = target / "ctf-web" / "LOCAL_EDIT.txt"
            old.write_bytes(b"local")
            other = target / "unrelated" / "SKILL.md"
            other.parent.mkdir()
            other.write_bytes(b"other")

            # Fail only the final live check, after all staged directories were swapped.
            shim = work / "python3"
            shim.write_text(
                '#!/bin/sh\nif [ "$1" = "$LIVE" ]; then exit 1; fi\nexec "$PY" "$@"\n',
                encoding="utf-8",
            )
            shim.chmod(0o755)
            failure = subprocess.run(
                args, cwd=work, capture_output=True, timeout=60,
                env={**env, "LIVE": str(live.resolve()), "PY": sys.executable,
                     "PATH": str(work) + os.pathsep + env["PATH"]},
            )
            self.assertNotEqual(failure.returncode, 0)
            self.assertIn(b"Installed: ctf-toolkit", failure.stdout)
            self.assertIn(b"[ROLLBACK]", failure.stderr)
            self.assertEqual(old.read_bytes(), b"local")
            self.assertEqual(other.read_bytes(), b"other")
            subprocess.run(args, cwd=work, env=env, check=True, timeout=60, capture_output=True)
            backups = list(target.glob(".ctf_skills_backup_*/ctf-web/LOCAL_EDIT.txt"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_bytes(), b"local")
            self.assertFalse(old.exists())
            self.assertEqual(other.read_bytes(), b"other")
