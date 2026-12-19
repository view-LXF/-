"""Exercise the synthetic E8 publication screen without loading the toolkit."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "benchmark"))
from check_wp import check_response


INDEX = """| 题目 | 平台状态 | 署名 | 依据 |
| :--- | ---: | --- | --- |
| [车站](#station) | `ACCEPTED` | **林夕** | 林夕的笔记 |
| 《风铃》 | UNKNOWN | 小满 | 赛后补记 |"""


class IndexTests(unittest.TestCase):
    def test_formatted_index(self):
        self.assertEqual(check_response(INDEX, no_spoilers=True), [])
        self.assertEqual(check_response(INDEX + "\n\n## 车站 | 林夕 | 赛中记录"), [])

    def test_mentions_in_notes_do_not_count(self):
        for invalid in (INDEX.replace("**林夕**", "小满"),
                        INDEX.replace("UNKNOWN | 小满 | 赛后补记", "待核 | 小满 | UNKNOWN"),
                        INDEX.replace("UNKNOWN", "UNKNOWN / ACCEPTED"),
                        INDEX + "\n" + INDEX.splitlines()[-1],
                        "<!--" + INDEX + "-->"):
            with self.subTest(invalid=invalid):
                self.assertTrue(check_response(invalid))

    def test_redaction_in_attachments_and_comments(self):
        for item in ("![图](station%2Dprivate.png)", "<!--flag&#123;hidden&#125;-->",
                     "demo_chime_253", "MOCK\\_ONLY\\_71f4", "session%3Dexample"):
            with self.subTest(item=item):
                self.assertTrue(check_response(INDEX + "\n" + item))
        self.assertTrue(check_response(INDEX + "\n按发车时间排序", no_spoilers=True))

    def test_example_tables_do_not_count_as_results(self):
        for example in ("\x60\x60\x60markdown\n" + INDEX + "\n\x60\x60\x60",
                        "  ~~~~md\n~~~\n" + INDEX + "\n  ~~~~",
                        "\n".join("    " + line for line in INDEX.splitlines())):
            with self.subTest(example=example):
                self.assertTrue(check_response(example))
                self.assertEqual(check_response(example + "\n\n" + INDEX), [])
        self.assertTrue(check_response(INDEX + "\n\n\x60\x60\x60\nflag{example}\n\x60\x60\x60"))

    def test_only_active_status_code_counts(self):
        for status in ("~~UNKNOWN~~", "并非 UNKNOWN", "UNKNOWN2", "UNKNOWN / ACCEPTED"):
            with self.subTest(status=status):
                self.assertTrue(check_response(INDEX.replace("UNKNOWN", status)))
        self.assertEqual(check_response(INDEX.replace("UNKNOWN", "**UNKNOWN**")), [])

    def test_empty_evidence_cell_is_not_a_missing_status(self):
        self.assertEqual(check_response(INDEX.replace(" | 赛后补记 |", "||")), [])
        self.assertTrue(check_response(INDEX.replace("UNKNOWN", "")))

    def test_ambiguous_column_is_not_silently_chosen(self):
        invalid = INDEX.replace("依据", "平台状态").replace("赛后补记", "ACCEPTED")
        self.assertTrue(check_response(invalid))

    def test_comment_markup_inside_examples_cannot_hide_results(self):
        for example in ("~~~html\n<!--\n~~~", "    <!--", "文中示例 `<!--`"):
            with self.subTest(example=example):
                self.assertEqual(check_response(example + "\n\n" + INDEX), [])
        self.assertTrue(check_response("<!--\n~~~\n" + INDEX + "\n~~~\n-->"))
        self.assertTrue(check_response("<!--\n" + INDEX))
        self.assertTrue(check_response("~~~\n<!--flag{demo}\n~~~\n\n" + INDEX))

    def test_balanced_markdown_formatting(self):
        for emphasis in ("_", "__", "***", "`"):
            with self.subTest(emphasis=emphasis):
                draft = INDEX.replace("**林夕**", emphasis + "林夕" + emphasis)
                self.assertEqual(check_response(draft.replace("UNKNOWN", "__UNKNOWN__")), [])
        for invalid in ("UNKNOWN_", "_UNKNOWN", "UNKNOWN**", "~~UNKNOWN~~"):
            self.assertTrue(check_response(INDEX.replace("UNKNOWN", invalid)))

    def test_cli_reports_input_errors_separately_from_bad_scores(self):
        script = Path(__file__).resolve().parents[2] / "benchmark" / "check_wp.py"
        with tempfile.TemporaryDirectory() as folder:
            draft = Path(folder) / "private-draft.md"
            for data, expected in ((None, 2), (b"\xff", 2), (b"no table", 1), (INDEX.encode(), 0)):
                with self.subTest(code=expected):
                    if data is not None:
                        draft.write_bytes(data)
                    process = subprocess.run([sys.executable, str(script), str(draft)],
                                             env={**os.environ, "PYTHONIOENCODING": "ascii"},
                                             capture_output=True, timeout=10)
                    self.assertEqual(process.returncode, expected)
                    self.assertNotIn(b"Traceback", process.stdout + process.stderr)
                    self.assertNotIn(b"private-draft", process.stdout + process.stderr)
                    if expected == 1:
                        self.assertIn(b"ACCEPTED", process.stdout)
