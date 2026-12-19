"""Offline privacy checks using synthetic data only."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
CHECKER = ROOT / "ctf-writeup/scripts/check_publication.py"


class PublicationTests(unittest.TestCase):
    def run_check(self, content):
        with tempfile.TemporaryDirectory() as tmp:
            draft = Path(tmp) / "private-name 稿件.md"
            if content is not None:
                draft.write_bytes(content)
            result = subprocess.run([sys.executable, str(CHECKER), str(draft)], cwd=tmp,
                                    capture_output=True, timeout=10)
            self.assertNotIn(b"private-name", result.stdout + result.stderr)
            if content is not None:
                self.assertEqual(draft.read_bytes(), content)
                self.assertEqual(list(Path(tmp).iterdir()), [draft])
            return result

    def test_plain_text_and_utf8_bom(self):
        result = self.run_check("公开稿\n赛后补记，平台状态 UNKNOWN。\n".encode("utf-8-sig"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"Lines to review: 0", result.stdout)

    def test_report_locations_without_reproducing_values(self):
        draft = """# 公开稿
<!-- 结果为flag&#123;SYNTHETIC&#125; -->
[记录](https://example.invalid/?token%3DSYNTHETIC)
![配图](SYNTHETIC.jpg)
{"password": "SYNTHETIC"}
SYNTHETIC@example.invalid
-----BEGIN PRIVATE KEY-----
C:\\Users\\SYNTHETIC\\Desktop
http://192.168.2.1/SYNTHETIC
"""
        result = self.run_check(draft.encode("utf-8"))
        self.assertEqual(result.returncode, 1)
        self.assertNotIn(b"SYNTHETIC", result.stdout + result.stderr)
        for line, issue in enumerate(("flag, hidden-comment", "session", "attachment", "session",
                                      "contact", "private-key", "local-path", "private-link"), 2):
            self.assertIn(f"line {line}: {issue}".encode(), result.stdout)

    def test_invalid_input_never_passes(self):
        for data in (None, b"", b"  \n", b"\xff", b"a\0b"):
            with self.subTest(data=data):
                result = self.run_check(data)
                self.assertEqual(result.returncode, 2)
                self.assertNotIn(b"Lines to review", result.stdout)

    def test_long_line_does_not_hide_attachment(self):
        result = self.run_check(b"![figure](data:image/png;base64," + b"A" * 140000 + b")")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"line 1: attachment", result.stdout)
        self.assertLess(len(result.stdout), 256)

    @unittest.skipUnless(shutil.which("php"), "PHP CLI is optional")
    def test_observation_log_omits_request_data(self):
        doc = (ROOT / "awd-playbook/SKILL.md").read_text(encoding="utf-8")
        snippet = doc.split("```php\n", 1)[1].split("```", 1)[0]
        snippet = snippet.replace("/var/log/awd_guard/waf_events.log", "events.log")
        snippet += """
$_SERVER['REQUEST_URI'] = '/SYNTHETIC_PATH';
awd_inspect('POST', ['SYNTHETIC_FIELD' => 'SYNTHETIC_VALUE'], ['demo' => '/VALUE/']);
"""
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(["php", "-n", "-d", "open_basedir=."], cwd=tmp,
                                    input=snippet.encode(), capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            log = (Path(tmp) / "events.log").read_text(encoding="utf-8")
            self.assertIn("mode=observe src=POST rule=demo", log)
            self.assertNotIn("SYNTHETIC", log)
