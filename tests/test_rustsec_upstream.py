import copy
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from rustsec_upstream import LAKEKEEPER, REGISTRY, badge, classify_upstream, render, validate_report


def graph():
    lakekeeper = f'{LAKEKEEPER}?rev={"a"*40}'
    azure = f'git+https://github.com/lakekeeper/azure-sdk-for-rust.git?rev={"b"*40}'
    packages = [
        ('lakekeeper-bin-datopsis', None, {}, []),
        ('lakekeeper', f'{lakekeeper}#{"a"*40}', {}, []),
        ('azure_storage', f'{azure}#{"b"*40}', {}, []),
        ('azure_core', f'{azure}#{"b"*40}', {'xml': ['quick-xml']}, ['xml']),
        ('quick-xml', REGISTRY, {}, []),
    ]
    metadata = {'packages': [], 'workspace_members': ['lakekeeper-bin-datopsis'], 'resolve': {'nodes': []}}
    for index, (name, source, features, enabled) in enumerate(packages):
        dependencies, edges = [], []
        if index + 1 < len(packages):
            child = packages[index + 1][0]
            declared_source = [lakekeeper, azure, None, REGISTRY][index]
            dependencies.append({'name': child, 'source': declared_source,
                                 'req': '^0.40' if child == 'quick-xml' else '^0.21',
                                 'kind': None, 'target': None, 'rename': None,
                                 'optional': child == 'quick-xml', 'uses_default_features': False,
                                 'features': ['xml'] if child == 'azure_core' else []})
            edges.append({'name': child.replace('-', '_'), 'pkg': child, 'dep_kinds': [{'kind': None}]})
        metadata['packages'].append({'id': name, 'name': name, 'source': source,
                                     'version': '0.40.1' if name == 'quick-xml' else '0.21.0',
                                     'features': features, 'dependencies': dependencies})
        metadata['resolve']['nodes'].append({'id': name, 'features': enabled, 'deps': edges})
    return metadata


FINDING = {'package': {'name': 'quick-xml', 'version': '0.40.1'},
           'advisory': {'id': 'RUSTSEC-2026-0194'}, 'versions': {'patched': ['>=0.41.0']}}


class UpstreamPolicy(unittest.TestCase):
    def test_pinned_feature_forces_incompatible_requirement(self):
        result = classify_upstream({'blocking': [FINDING]}, graph())
        self.assertEqual(result['blocking'], [])
        proof = result['upstream_only'][0]['upstream_proof']
        self.assertEqual(proof['requirement'], '^0.40')
        self.assertEqual([edge[0] for edge in proof['path']], ['lakekeeper', 'azure_storage', 'azure_core'])
        self.assertEqual(proof['path'][-1][2], ['xml'])

    def test_selectable_fix_remains_blocking(self):
        metadata = graph()
        metadata['packages'][3]['dependencies'][0]['req'] = '>=0.40'
        self.assertEqual(classify_upstream({'blocking': [FINDING]}, metadata)['blocking'], [FINDING])
        row = copy.deepcopy(FINDING)
        row['versions']['patched'].append('>=0.40.2')
        self.assertEqual(classify_upstream({'blocking': [row]}, graph())['blocking'], [row])

    def test_unknown_or_unforced_path_remains_blocking(self):
        unforced = graph()
        unforced['packages'][2]['dependencies'][0]['features'] = []
        unpinned = graph()
        unpinned['packages'][1]['dependencies'][0]['source'] = None
        for metadata in (None, {}, unforced, unpinned):
            with self.subTest(metadata=metadata):
                self.assertEqual(classify_upstream({'blocking': [FINDING]}, metadata)['blocking'], [FINDING])

    def test_authz_finding_cannot_be_reclassified_by_source_lint(self):
        result = classify_upstream({'blocking': [FINDING]}, graph(), {('quick-xml', '0.40.1')})
        self.assertEqual(result['blocking'], [FINDING])

    def test_badge_and_report_drift_fail(self):
        rows = classify_upstream({'blocking': [FINDING]}, graph())['upstream_only']
        with tempfile.TemporaryDirectory() as temp:
            readme, report = Path(temp)/'README.md', Path(temp)/'upstream.md'
            readme.write_text(badge(1)+'\n')
            report.write_text(render(rows))
            validate_report(rows, readme, report)
            readme.write_text(badge(2)+'\n')
            with self.assertRaisesRegex(ValueError, 'badge drift'):
                validate_report(rows, readme, report)
            readme.write_text(badge(1)+'\n')
            report.write_text(render(rows).replace('^0.40', '^0.41'))
            with self.assertRaisesRegex(ValueError, 'report drift'):
                validate_report(rows, readme, report)
