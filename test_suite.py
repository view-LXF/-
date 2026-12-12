"""Let root-level unittest discovery find the toolkit despite its hyphenated directory."""
from pathlib import Path
import unittest


def load_tests(loader, tests, pattern):
    root = str(Path(__file__).resolve().parent / "ctf-toolkit" / "tests")
    suite = loader.discover(root, pattern=pattern or "test*.py", top_level_dir=root)
    if not suite.countTestCases():
        raise RuntimeError("No toolkit tests collected")
    return suite
