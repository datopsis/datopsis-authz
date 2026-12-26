#!/usr/bin/env python3
"""CI-only host bootstrap from the already reviewed native Rust archive."""
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

from locked_download import download


def select(lock, arch, machine, version):
    targets = {'amd64': 'x86_64', 'arm64': 'aarch64'}
    if arch not in targets or machine != targets[arch]:
        raise ValueError('Native architecture mismatch')
    item = lock['architectures'][arch]['downloads']['rust']
    expected = f'https://static.rust-lang.org/dist/rust-{version}-{machine}-unknown-linux-gnu.tar.xz'
    if not re.fullmatch(r'\d+\.\d+\.\d+', version) or item['url'] != expected:
        raise ValueError('Rust toolchain must match the exact reviewed archive')
    if not re.fullmatch(r'[0-9a-f]{64}', item['sha256']) or item['filename'] != 'rust.tar.xz':
        raise ValueError('Missing reviewed Rust archive identity')
    return item


def main():
    if os.environ.get('GITHUB_ACTIONS') != 'true':
        raise RuntimeError('Native toolchain acquisition is CI-only')
    version = tomllib.loads(Path('rust-toolchain.toml').read_text())['toolchain']['channel']
    item = select(json.loads(Path('artifacts/images.lock.json').read_text()),
                  sys.argv[1], platform.machine(), version)
    task_root = Path(tempfile.mkdtemp(prefix='authz-native-rust-', dir=os.environ['RUNNER_TEMP']))
    if shutil.disk_usage(task_root).free < 4 * 1024 ** 3:
        raise RuntimeError('Insufficient native toolchain disk space')
    # Reuse the existing size/SHA-256 verifier and bounded transient retries.
    # image-inputs.py subsequently reuses and re-verifies the same archive.
    archive = download(item, Path('.image-bundle/tools/rust.tar.xz'))
    unpack = task_root / 'unpack'
    prefix = task_root / 'installed'
    unpack.mkdir()
    subprocess.run(['tar', '-xf', str(archive.resolve()), '-C', str(unpack),
                    '--strip-components=1'], check=True)
    subprocess.run(['sh', str(unpack / 'install.sh'), '--prefix=' + str(prefix),
                    '--without=rust-docs', '--disable-ldconfig'], cwd=unpack, check=True)
    for name in ('cargo', 'rustc', 'rustdoc', 'rustfmt', 'cargo-clippy'):
        if not os.access(prefix / 'bin' / name, os.X_OK):
            raise RuntimeError('Incomplete verified native toolchain')
    actual = subprocess.check_output([str(prefix / 'bin/rustc'), '--version'], text=True)
    if not actual.startswith('rustc ' + version + ' '):
        raise RuntimeError('Native compiler version mismatch')
    with Path(os.environ['GITHUB_PATH']).open('a') as path:
        path.write(str(prefix / 'bin') + '\n')
    with Path(os.environ['GITHUB_ENV']).open('a') as env:
        env.write('AUTHZ_NATIVE_RUST_BIN=' + str(prefix / 'bin') + '\n')
    shutil.rmtree(unpack)  # Only this invocation's freshly created directory.
    print(actual.strip())


if __name__ == '__main__':
    main()
