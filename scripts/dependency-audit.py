#!/usr/bin/env python3
"""Gate authz runtime dependencies and report the Lakekeeper test tree."""
import json
from pathlib import Path
import subprocess

from rustsec_policy import classify, parse_runtime_tree, selected_yanked, write_summary, write_yank_summary


def runtime_tree(*packages):
    command = ['cargo', 'tree', '--locked', '--edges', 'normal,no-proc-macro',
               '--prefix', 'none', '--format', '{p}']
    for name in packages:
        command.extend(['-p', name])
    return subprocess.check_output(command, text=True)


def main():
    out = Path('reports/audit')
    out.mkdir(parents=True, exist_ok=True)
    # All authz roles are entry points of authz-serve. The test binary also
    # links the adapter crate, so its root covers the adapter's runtime tree.
    authz_tree = runtime_tree('authz-serve')
    test_tree = runtime_tree('lakekeeper-bin-datopsis')
    (out/'runtime-tree.txt').write_text(authz_tree + '\n' + test_tree)
    (out/'authz-runtime-tree.txt').write_text(authz_tree)
    (out/'lakekeeper-runtime-tree.txt').write_text(test_tree)
    authz = parse_runtime_tree(authz_tree)
    test_only = parse_runtime_tree(test_tree) - authz
    audit = subprocess.run(['cargo', 'audit', '--json'], text=True, capture_output=True)
    if audit.returncode not in (0, 1):
        raise RuntimeError('cargo audit failed to execute')
    report = json.loads(audit.stdout)
    (out/'full-lock.json').write_text(json.dumps(report, indent=2)+'\n')
    classification = classify(report, authz, lakekeeper_test_only=test_only)
    authz_yanked = selected_yanked(report, authz)
    test_yanked = selected_yanked(report, test_only)
    result = {'database': report['database'],
              'blocking_runtime': classification['blocking'],
              'blocking_runtime_yanked': authz_yanked,
              'report_only_lakekeeper_test': classification['report_only_lakekeeper_test'],
              'report_only_lakekeeper_test_yanked': test_yanked,
              'report_only_runtime_no_patch': classification['report_only_no_patch'],
              'nonblocking_build_or_unselected': classification['report_only_build_or_unselected'],
              'report_only_non_advisory_warnings': classification['report_only_non_advisory_warnings'],
              'warnings': report['warnings']}
    (out/'classification.json').write_text(json.dumps(result, indent=2)+'\n')
    write_summary(out/'summary.md', 'Selected source runtime', classification)
    write_yank_summary('authz runtime (blocking)', authz_yanked)
    write_yank_summary('Lakekeeper-only test runtime (report-only)', test_yanked)
    return int(bool(classification['blocking'] or authz_yanked))


if __name__ == '__main__':
    raise SystemExit(main())
