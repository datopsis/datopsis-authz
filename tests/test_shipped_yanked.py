"""Native image yank gate selects shipped identities, independent of advisories."""
import importlib.util
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
spec = importlib.util.spec_from_file_location('shipped', Path(__file__).resolve().parents[1] / 'scripts/shipped-rustsec.py')
shipped = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shipped)


class ShippedYanked(unittest.TestCase):
    def test_shipped_yanks_block_but_build_only_or_other_versions_do_not(self):
        row = {'package': {'name': 'serde', 'version': '1.0.229'}}
        report = {'warnings': {'yanked': [row]}}
        self.assertEqual(shipped.shipped_yanked(report, {('serde', '1.0.229')}), [row])
        self.assertEqual(shipped.shipped_yanked(report, {('serde', '1.0.230')}), [])
        self.assertEqual(shipped.shipped_yanked(report, set()), [])

    def test_no_yanks_pass_and_missing_evidence_errors(self):
        self.assertEqual(shipped.shipped_yanked({'warnings': {}}, {('serde', '1.0.230')}), [])
        with self.assertRaises(KeyError):
            shipped.shipped_yanked({}, set())
