"""The simulated executive-summary fixture is reproducible byte for byte from the real PetClinic scan."""
import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIR = ROOT / "tests" / "fixtures" / "executive-summary"
SHA256 = "a854c837757970bef2c137c73f36e0140212619af2e50418ebcbbcf56c0f58a5"


class ExecutiveSummaryFixtureTests(unittest.TestCase):
    def test_regenerated_fixture_is_identical(self):
        spec = importlib.util.spec_from_file_location("make_fixtures", DIR / "make_fixtures.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as tmp:
            module.main(Path(tmp))
            fresh = (Path(tmp) / "petclinic-partial-simulated.json.gz").read_bytes()
        stored = (DIR / "petclinic-partial-simulated.json.gz").read_bytes()
        self.assertEqual(fresh, stored)
        self.assertEqual(hashlib.sha256(stored).hexdigest(), SHA256)
        self.assertIn(SHA256, (DIR / "README.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
