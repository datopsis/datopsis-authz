#!/usr/bin/env python3
"""Freeze the reviewed coordinator-approved slice-4a lock without exemptions."""
import hashlib
import json
import tomllib
from pathlib import Path

# SQLite removal reuses existing core/Postgres identities, changing only authz dependency edges.
# Reviewed Lakekeeper 0.13.9 / SQLx fork / Azure bump; full identity diff in
# docs/evals/slice-4a-lock-review.md. Axum-server 0.9.2 refresh approved 2026-11-27.
# D2 coordinator approval 2026-11-30: authz-serve adds only existing base64
# 0.22.1 and sha2 0.10.9 edges; all package identities/checksums unchanged.
BASE = "08ea3cc60932a5198834a5a16c22d0504f8981a359f3ecf29fd7bc74e780c10c"
lock = tomllib.loads(Path('Cargo.lock').read_text())
actual = hashlib.sha256(json.dumps(lock,sort_keys=True,separators=(',',':')).encode()).hexdigest()
assert actual == BASE, 'Additional Cargo.lock changes need coordinator approval'
print('Cargo.lock matches the reviewed coordinator-approved slice-4a baseline.')
