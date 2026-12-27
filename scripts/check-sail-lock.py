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
# CI follow-up: compatible serde_json 1.0.154 -> 1.0.157 fixes patched advisories.
# Coordinator-approved targeted serde/core/derive 1.0.229 -> 1.0.230 (yanked fix).
# Owner-approved 2026-12-25 Lakekeeper 0.15.3 upgrade; coordinator-approved
# Rust 1.95 / upstream SQLx fork. Complete records: docs/evals/lakekeeper-0153-lock-changes.json.
BASE = "ea32d82ad8aa0f603a3cf5ea9432ec784d1fd4a290320d817afc7cba0fcd62be"
lock = tomllib.loads(Path('Cargo.lock').read_text())
actual = hashlib.sha256(json.dumps(lock,sort_keys=True,separators=(',',':')).encode()).hexdigest()
assert actual == BASE, 'Additional Cargo.lock changes need coordinator approval'
assert hashlib.sha256(Path('Cargo.lock').read_bytes()).hexdigest() == json.loads(
    Path('artifacts/images.lock.json').read_text())['cargo_lock_sha256'], 'Image manifest Cargo.lock digest is stale'
print('Cargo.lock matches the reviewed coordinator-approved slice-4a baseline.')
