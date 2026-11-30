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
# Approved Parquet/Arrow patch 2026-11-30: exactly seven 58.4.1 -> 58.4.2 identities.
BASE = "5c156710c5d29b5616e08fa8722d027a8d9ca1000c93746e405fbf4d6022f3ad"
lock = tomllib.loads(Path('Cargo.lock').read_text())
actual = hashlib.sha256(json.dumps(lock,sort_keys=True,separators=(',',':')).encode()).hexdigest()
assert actual == BASE, 'Additional Cargo.lock changes need coordinator approval'
print('Cargo.lock matches the reviewed coordinator-approved slice-4a baseline.')
