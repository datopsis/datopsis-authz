# Catalog refusal diagnostics

Based on PR #17 (`f8abc6b1a78e2b88c840c52705dcab2c1aadd0ae`), stacked on #16/#15/#14.

Every refusal before `Admission.principal` is populated now carries a fixed
`result.refusal_code` in the existing `catalog_request_refused` audit row.
The principal remains `unauthenticated`. The decision, reason, action, resource,
policy IDs and HTTP response are unchanged. No token, arbitrary error text,
headers, URLs or upstream body is copied into the code. Codes are a Rust enum;
arbitrary errors cannot masquerade as codes.

Checks keep their original order: capacity, route, query, header ambiguity and
identity overrides, Bearer extraction, JWT header, cached-key precheck and refresh
throttle, fresh authoritative JWKS, JWT validation, client binding. The precheck
still refuses cached invalid claims/bindings without fetching, and a bad signature
still consumes the existing refresh budget. A throttled unknown/bad-signature token
reports `token_refresh_throttled`: further checks are deliberately not performed.
The unauthenticated audit bucket, suppression, limits and timeouts are unchanged.
Fresh JWKS are still mandatory for admission. No new dependency or route exists.

Body collection is **after** identity admission. Oversized/read-failed and malformed
JSON bodies also get codes, while preserving the verified principal and G2's
independent audit path. Other post-admission failures retain their existing audit
behavior; the generic handler fallback is `request_failed`. A three-second handler
timeout reports `request_timeout` and retains whatever principal was already admitted.

Allowlist (enum in `crates/authz-serve/src/catalog/refusal.rs`):

- `catalog_saturated`
- `path_invalid`
- `path_segment_invalid`
- `path_encoding_ambiguous`
- `noncatalog_api`
- `warehouse_uuid_required`
- `method_route_disallowed`
- `query_disallowed`
- `authorization_missing`
- `authorization_ambiguous`
- `authorization_encoding`
- `authorization_scheme`
- `token_oversized`
- `identity_override`
- `token_malformed`
- `token_algorithm`
- `kid_missing`
- `kid_unknown`
- `signing_key_invalid`
- `token_signature`
- `token_issuer`
- `token_audience`
- `token_expired`
- `token_not_yet_valid`
- `token_claim_missing`
- `token_invalid`
- `token_refresh_throttled`
- `jwks_unavailable`
- `jwks_redirect`
- `jwks_oversized`
- `jwks_refused`
- `jwks_malformed`
- `client_binding_conflicting`
- `client_binding_missing`
- `client_binding_unrecognized`
- `request_timeout`
- `body_too_large`
- `body_read_failed`
- `body_json_invalid`
- `request_failed`

Validation uses lightweight local unit/lint checks and the existing native CI jobs.
Unit tests exercise real route/header, JWT/JWKS (ephemeral key and local mock),
client binding, cached refusal/throttle and body-limit paths, plus allowlist
serialization and secret exclusion. The new D2 harness contract freezes the old
403/body bytes and audit fields, permitting only the added `refusal_code`, and
checks a successful control. Existing #15/#16 adversarial cases are unchanged.
The existing native unit step now includes all serve unit tests, including these
contracts, on both native architectures. Full engine/storage qualification is
limited to what those existing jobs actually execute; mocks do not qualify Sail
or storage. No architecture change or diagram follow-up is required.

The existing locked artifact downloader already implements three attempts,
backoff for connection/timeouts/429/5xx, size/SHA-256 verification before publish,
and mocked-network tests; it is unchanged.

Local validation before opening the PR: 19 core and 72 serve tests passed with
`--include-ignored` (including the existing adversarial unit cases); all 38 Python
repository tests passed. Formatting, LF, YAML `safe_load`, Python compilation and
`git diff --check` passed. Native runtime evidence must come from this PR's CI.
