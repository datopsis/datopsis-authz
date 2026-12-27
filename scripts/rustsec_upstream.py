"""Prove that a pinned Lakekeeper dependency excludes every published fix."""
import re
from pathlib import Path

LAKEKEEPER = 'git+https://github.com/lakekeeper/lakekeeper'
REGISTRY = 'registry+https://github.com/rust-lang/crates.io-index'
BADGE = r'\[!\[upstream advisories: [0-9]+\]\([^\n]+\)\]\(docs/RUSTSEC-UPSTREAM\.md\)'
PIN = re.compile(r'(git\+https://github\.com/[^?#]+)\?rev=([0-9a-f]{40})#\2')


def normal_dependency(parent, child, edge):
    """Tie a resolved normal edge to a unique declaration, including its source."""
    source = child['source']
    if not any(kind['kind'] is None for kind in edge['dep_kinds']):
        return None
    declarations = [dep for dep in parent['dependencies']
                    if dep['kind'] is None and dep['target'] is None
                    and dep['name'] == child['name']
                    and (dep['rename'] or dep['name']).replace('-', '_') == edge['name'].replace('-', '_')
                    and (dep['source'] == source
                         or (source and dep['source'] == source.split('#', 1)[0])
                         or (parent['source'] == source and dep['source'] is None))]
    return declarations[0] if len(declarations) == 1 else None


def excludes_patches(requirement, selected, patches):
    """Prove disjoint ranges for stable Cargo caret and RustSec lower bounds."""
    caret = re.fullmatch(r'\^(\d+)\.(\d+)(?:\.(\d+))?', requirement)
    version = re.fullmatch(r'(\d+)\.(\d+)\.(\d+)', selected)
    bounds = [re.fullmatch(r'>= *(\d+)\.(\d+)\.(\d+)', patch) for patch in patches]
    if not caret or not version or not bounds or not all(bounds):
        return False
    major, minor, patch = (int(n or 0) for n in caret.groups())
    lower = (major, minor, patch)
    if major:
        upper = (major + 1, 0, 0)
    elif minor or caret[3] is None:
        upper = (0, minor + 1, 0)
    else:
        upper = (0, 0, patch + 1)
    return (lower <= tuple(map(int, version.groups())) < upper
            and all(tuple(map(int, bound.groups())) >= upper for bound in bounds))


def prove(metadata, row):
    """Follow unconditional, same-source or exact git-rev edges from the image root."""
    try:
        return pinned_path(metadata, row)
    except (KeyError, TypeError, ValueError, IndexError):
        return None


def feature_closure(package, requested):
    enabled = set(requested)
    pending = list(requested)
    for feature in pending:
        for child in package['features'].get(feature, []):
            if child not in enabled:
                enabled.add(child)
                pending.append(child)
    return enabled


def pinned_path(metadata, row):
    packages = {package['id']: package for package in metadata['packages']}
    nodes = {node['id']: node for node in metadata['resolve']['nodes']}
    roots = [member for member in metadata['workspace_members']
             if packages[member]['name'] == 'lakekeeper-bin-datopsis'
             and packages[member]['source'] is None]
    if len(roots) != 1:
        return None
    finding = row['package']
    paths = [(roots[0], [], frozenset({'default'}))]
    visited = set()
    for parent_id, path, requested in paths:
        state = (parent_id, requested)
        if state in visited:
            continue
        visited.add(state)
        parent = packages[parent_id]
        enabled = feature_closure(parent, requested)
        for edge in sorted(nodes[parent_id]['deps'], key=lambda dep: packages[dep['pkg']]['name']):
            child = packages[edge['pkg']]
            declaration = normal_dependency(parent, child, edge)
            if declaration is None:
                continue
            dependency = declaration['rename'] or declaration['name']
            if declaration['optional'] and not {dependency, f'dep:{dependency}'} & enabled:
                continue
            source = child['source'] or ''
            pin = PIN.fullmatch(source)
            if not path and (not pin or pin[1] != LAKEKEEPER):
                continue
            if pin:
                child_features = set(declaration['features'])
                if declaration['uses_default_features'] and 'default' in child['features']:
                    child_features.add('default')
                if child_features <= set(nodes[child['id']]['features']):
                    paths.append((child['id'], path + [[child['name'], pin[2], sorted(child_features)]],
                                  frozenset(child_features)))
            if (path and source == REGISTRY
                    and (child['name'], child['version']) == (finding['name'], finding['version'])
                    and excludes_patches(declaration['req'], child['version'], row['versions']['patched'])):
                return {'path': path, 'requirement': declaration['req']}
    return None


def classify_upstream(classification, graph, also_blocks_elsewhere=()):
    upstream, blocking = [], []
    for row in classification['blocking']:
        identity = (row['package']['name'], row['package']['version'])
        proof = prove(graph, row) if identity not in also_blocks_elsewhere else None
        if proof:
            upstream.append({**row, 'upstream_proof': proof})
        else:
            blocking.append(row)
    return {**classification, 'blocking': blocking, 'upstream_only': upstream}


def badge(count):
    return (f'[![upstream advisories: {count}]'
            f'(https://img.shields.io/badge/upstream%20advisories-{count}-orange)]'
            '(docs/RUSTSEC-UPSTREAM.md)')


def render(rows):
    lines = ['# Lakekeeper upstream RustSec advisories', '',
             'Generated by `scripts/rustsec_upstream.py` from the resolved native graph.',
             'Both native jobs independently verify this report and the README badge.',
             'The existing [GitHub tracking issue](https://github.com/datopsis/datopsis-authz/issues/10)',
             'tracks these findings alongside advisories without a published patch.', '',
             '| Advisory | Crate | Shipped version | Patched versions | Pinned dependency path | Cargo requirement |',
             '| --- | --- | --- | --- | --- | --- |']
    for row in sorted(rows, key=lambda row: (row['advisory']['id'], row['package']['name'], row['package']['version'])):
        chain = ' → '.join(f'`{name}@{revision}`' + (' (`xml` enabled)' if 'xml' in features else '')
                           for name, revision, features in row['upstream_proof']['path'])
        advisory = row['advisory']['id']
        patched = ', '.join(row['versions']['patched'])
        lines.append(f'| [{advisory}](https://rustsec.org/advisories/{advisory}.html) | '
                     f"{row['package']['name']} | {row['package']['version']} | `{patched}` | "
                     f"{chain} | `{row['upstream_proof']['requirement']}` |")
    return '\n'.join(lines) + '\n'


def validate_report(rows, readme=Path('README.md'), report=Path('docs/RUSTSEC-UPSTREAM.md')):
    count = len({row['advisory']['id'] for row in rows})
    if re.findall(BADGE, readme.read_text()) != [badge(count)]:
        raise ValueError('README upstream RustSec badge drift')
    if report.read_text() != render(rows):
        raise ValueError('Upstream RustSec report drift')
