"""Exercise the synthetic E8 publication screen without loading the toolkit."""
from pathlib import Path
import sys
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
