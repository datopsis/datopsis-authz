#!/usr/bin/env python3
"""Reject registry publishing from workflows and their checked-in helpers.

CI builds both images together with dynamic names and local aliases. Reject
registry exporters and push commands before an alias can reach a registry.
"""
import re
from pathlib import Path

PUBLICATION = re.compile(
    r'docker/build-push-action@|redhat-actions/push-to-registry@|'
    r'\b(?:docker|podman|nerdctl|buildah|crane|oras|regctl)\b[^\n]*\bpush\b|'
    r'\b(?:skopeo|crane|regctl)\b[^\n]*\bcopy\b|'
    r'--push\b|\btype\s*=\s*registry\b|\bpush-to-registry\s*:',
    re.IGNORECASE,
)


def main():
    files = [path for path in Path('.github').rglob('*') if path.suffix in {'.yml', '.yaml', '.sh'}]
    files += [path for root in ('scripts', 'evaluation') for path in Path(root).rglob('*')
              if path.suffix in {'.sh', '.py'} and path.resolve() != Path(__file__).resolve()]
    for path in sorted(files):
        text = path.read_text().replace('\\\n', ' ')
        if PUBLICATION.search(text):
            raise SystemExit(f'Container publication is forbidden in test image CI: {path}')


if __name__ == '__main__':
    main()
