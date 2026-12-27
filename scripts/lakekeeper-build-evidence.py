#!/usr/bin/env python3
"""Record native dependency selection and SQLite evidence without changing the build."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


def run(*command):
    return subprocess.check_output(command, text=True)


def collect_build(out, packages):
    out.mkdir(parents=True)
    rust = run('rustc', '-vV')
    host = next(line.split(': ', 1)[1] for line in rust.splitlines() if line.startswith('host: '))
    (out/'lakekeeper-graph.json').write_text(
        run('cargo', 'metadata', '--format-version', '1', '--locked', '--offline', '--filter-platform', host))
    tree = ['cargo', 'tree', '--locked', '--offline', '--target', host, '-e', 'normal,build', *packages]
    selected = run(*tree)
    inverse = {}
    for crate in ('libsqlite3-sys', 'sqlx-sqlite'):
        command = [*tree, '-i', crate]
        result = subprocess.run(command, capture_output=True, text=True)
        inverse[crate] = {'command': command, 'exit_code': result.returncode,
                          'stdout': result.stdout, 'stderr': result.stderr,
                          'in_forward_tree': bool(re.search(rf'\b{crate} v\d', selected))}
    target = Path('target/release')
    if not (target/'lakekeeper-bin-datopsis').is_file() or not (target/'.fingerprint').is_dir():
        raise ValueError('Missing catalog build target or fingerprints')
    hits = sorted(str(path) for path in target.rglob('*')
                  if any(name in path.name.lower().replace('_', '-')
                         for name in ('sqlx-sqlite', 'libsqlite3-sys')))
    data = {'host': host, 'rustc': rust, 'target_directory': str(target),
            'inverse_trees': inverse, 'sqlite_artifact_or_fingerprint_paths': hits}
    (out/'sqlite-build.json').write_text(json.dumps(data, indent=2)+'\n')


def collect_binary(directory):
    binary = directory/'binary'
    matches = {}
    for name, command in [('nm', ['nm', str(binary)]), ('nm_dynamic', ['nm', '-D', str(binary)]),
                          ('strings', ['strings', '-a', str(binary)])]:
        result = subprocess.run(command, capture_output=True, text=True, errors='replace')
        matches[name] = {'command': command, 'exit_code': result.returncode, 'stderr': result.stderr,
                         'sqlite3_names': sorted(set(re.findall(r'\bsqlite3_[A-Za-z0-9_]+', result.stdout)))}
        if result.returncode:
            raise RuntimeError(f'{name} failed: {result.stderr}')
    data = {'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(), 'probes': matches}
    (directory/'sqlite-binary.json').write_text(json.dumps(data, indent=2)+'\n')
    print(json.dumps(data, indent=2))


if __name__ == '__main__':
    if sys.argv[1] == 'binary':
        collect_binary(Path(sys.argv[2]))
    else:
        collect_build(Path(sys.argv[1]), sys.argv[2:])
