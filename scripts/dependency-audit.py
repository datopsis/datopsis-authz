#!/usr/bin/env python3
"""Gate runtime dependencies in the exact workspace feature set. No advisory ignores."""
import json
from pathlib import Path
import subprocess

from rustsec_policy import classify, parse_runtime_tree, write_summary
from rustsec_upstream import classify_upstream, validate_report

out = Path('reports/audit')
out.mkdir(parents=True, exist_ok=True)
# The two packages are precisely the shipped binaries. Resolve together, just as
# cargo build --workspace does; exclude dev and build edges for the runtime gate.
tree = subprocess.run(['cargo','tree','--locked','-p','authz-serve','-p','lakekeeper-bin-datopsis',
    '--edges','normal,no-proc-macro','--prefix','none','--format','{p}'],text=True,capture_output=True,check=True).stdout
(out/'runtime-tree.txt').write_text(tree)
audit = subprocess.run(['cargo','audit','--json'],text=True,capture_output=True)
if audit.returncode not in (0,1):
    raise RuntimeError('cargo audit failed to execute')
report = json.loads(audit.stdout)
(out/'full-lock.json').write_text(json.dumps(report,indent=2)+'\n')
runtime = parse_runtime_tree(tree)
authz_tree = subprocess.check_output(['cargo', 'tree', '--locked', '-p', 'authz-serve',
    '--edges', 'normal,no-proc-macro', '--prefix', 'none', '--format', '{p}'], text=True)
host = next(line.split(': ', 1)[1] for line in subprocess.check_output(['rustc', '-vV'], text=True).splitlines()
            if line.startswith('host: '))
graph = json.loads(subprocess.check_output(['cargo', 'metadata', '--locked', '--format-version', '1',
                                           '--filter-platform', host], text=True))
classification = classify_upstream(classify(report, runtime), graph, parse_runtime_tree(authz_tree))
result = {'database':report['database'],
          'blocking_runtime':classification['blocking'],
          'upstream_only_lakekeeper':classification['upstream_only'],
          'report_only_runtime_no_patch':classification['report_only_no_patch'],
          'nonblocking_build_or_unselected':classification['report_only_build_or_unselected'],
          'report_only_non_advisory_warnings':classification['report_only_non_advisory_warnings'],
          'warnings':report['warnings']}
(out/'classification.json').write_text(json.dumps(result,indent=2)+'\n')
write_summary(out/'summary.md', 'Selected source runtime', classification)
validate_report(classification['upstream_only'])
raise SystemExit(bool(classification['blocking']))
