"""Check public documentation and installation refusal using inert fixture files."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class DistributionSafetyTests(unittest.TestCase):
    def test_documented_skill_inventory(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        rows = re.findall(r"^\| \[?`([a-z0-9-]+)/`[^|]*\|[^|]*\| (\d+) \|", text, re.M)
        entries = {p.parent.name: p for p in ROOT.glob("*/SKILL.md")
                   if p.parent.name.startswith(("ctf-", "awd-"))}
        self.assertTrue(entries)
        self.assertCountEqual([name for name, _ in rows], entries.keys())
        for name, size in rows:
            with self.subTest(name=name):
                content = entries[name].read_text(encoding="utf-8")
                self.assertEqual(len(content.splitlines()), int(size))
                metadata = content.split("---", 2)[1]
                self.assertIn("name: " + name, metadata.splitlines())
                self.assertIn("license: MIT", metadata.splitlines())

    def make_distribution(self, root):
        dist, target = root / "source", root / "installed"
        target.mkdir()
        for entry in ROOT.glob("*/SKILL.md"):
            if entry.parent.name.startswith(("ctf-", "awd-")):
                copy = dist / entry.relative_to(ROOT)
                copy.parent.mkdir(parents=True)
                copy.write_bytes(b"sample")
        for rel in ("ctf-writeup/agents/openai.yaml", "ctf-writeup/references/formats.md",
                    "ctf-writeup/scripts/check_publication.py", "ctf-toolkit/ctf_cli.py"):
            path = dist / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"sample")
        return dist, target

    def test_rejected_upgrade_leaves_target_intact(self):
        cases = [
            ("ctf-writeup/SKILL.md", b"Missing or empty skill entry"),
            ("ctf-writeup/scripts/check_publication.py", b"check_publication.py"),
            (None, b"Refusing to replace a non-directory"),
        ]
        for empty, reason in cases:
            with self.subTest(empty=empty), tempfile.TemporaryDirectory() as tmp:
                dist, target = self.make_distribution(Path(tmp))
                old = target / "ctf-writeup"
                if empty:
                    (dist / empty).write_bytes(b"")
                    old.mkdir()
                    old = old / "SKILL.md"
                old.write_bytes(b"keep")
                if os.name == "nt":
                    script = shutil.copyfile(ROOT / "install.ps1", dist / "install.ps1")
                    cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                           str(script), "-TargetDir", str(target), "-NoUserEnv"]
                else:
                    script = shutil.copyfile(ROOT / "install.sh", dist / "install.sh")
                    cmd = ["bash", str(script), str(target)]
                result = subprocess.run(cmd, capture_output=True, cwd=tmp, timeout=30)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(reason, result.stdout + result.stderr)
                self.assertEqual(old.read_bytes(), b"keep")
                self.assertEqual(list(target.iterdir()), [target / "ctf-writeup"])
