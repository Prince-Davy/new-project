"""The simulated executive-summary fixture is reproducible from the real PetClinic scan.

The check compares the canonical JSON content (sorted keys, compact separators, UTF-8), not the gzip bytes:
compressed bytes depend on the zlib build of the machine (they differ between a workstation and the CI runner).
"""
import gzip
import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIR = ROOT / "tests" / "fixtures" / "executive-summary"
CONTENT_SHA256 = "a153e6329304776e356f1585d5f5c3d4f00a51fc1eab7a39b33fea0a064e791a"


class ExecutiveSummaryFixtureTests(unittest.TestCase):
    def test_regenerated_fixture_has_identical_content(self):
        spec = importlib.util.spec_from_file_location("make_fixtures", DIR / "make_fixtures.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as tmp:
            module.main(Path(tmp))
            fresh = gzip.decompress((Path(tmp) / "petclinic-partial-simulated.json.gz").read_bytes())
        stored = gzip.decompress((DIR / "petclinic-partial-simulated.json.gz").read_bytes())
        self.assertEqual(fresh, stored)
        self.assertEqual(hashlib.sha256(stored).hexdigest(), CONTENT_SHA256)
        self.assertIn(CONTENT_SHA256, (DIR / "README.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
