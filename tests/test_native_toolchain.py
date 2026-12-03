import copy
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
spec = importlib.util.spec_from_file_location('native_toolchain', ROOT / 'scripts/native-toolchain.py')
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)


class NativeToolchain(unittest.TestCase):
    def test_both_native_architectures_use_the_existing_reviewed_archive(self):
        lock = json.loads((ROOT / 'artifacts/images.lock.json').read_text())
        for arch, machine in [('amd64', 'x86_64'), ('arm64', 'aarch64')]:
            self.assertEqual(native.select(lock, arch, machine, '1.94.1'),
                             lock['architectures'][arch]['downloads']['rust'])

    def test_wrong_architecture_version_or_missing_checksum_never_selects_an_input(self):
        lock = json.loads((ROOT / 'artifacts/images.lock.json').read_text())
        for arch, machine, version in [('arm64', 'x86_64', '1.94.1'),
                                       ('amd64', 'x86_64', 'stable'),
                                       ('amd64', 'x86_64', '1.94.0')]:
            with self.assertRaises(ValueError):
                native.select(lock, arch, machine, version)
        changed = copy.deepcopy(lock)
        changed['architectures']['arm64']['downloads']['rust']['sha256'] = ''
        with self.assertRaises(ValueError):
            native.select(changed, 'arm64', 'aarch64', '1.94.1')
