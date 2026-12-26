# Phase D D2: adversarial review of the catalog gateway

Independent security review of the D2 catalog gateway ([design](../CATALOG-GATEWAY.md),
[evidence](phase-d-d2.md)), written as tests of the **required secure behaviour**,
as in [slice 4c](slice-4c-adversarial-review.md). Where the gateway is not secure the
test still asserts the secure outcome, so it fails. A failing test is a finding for
owner triage; it is not fixed, skipped or relaxed here. Production code is unchanged;
the only production-file edit is one `#[cfg(test)]` module declaration.

Reviewed source: #14 head `e9289f0` (qualified gateway code `3ca5532`), pinned
Lakekeeper `a8e013b`. Upstream-only observations are kept out of this repository.
Per-architecture CI verdicts for every case are recorded in the pull request that
adds this review, from the actual native runs.

**Status:** G1-G4 and the issuance lock contention are fixed in the follow-up
fix PR (see [CATALOG-GATEWAY.md](../CATALOG-GATEWAY.md#adversarial-review-fixes-owner-decision-2026-11-30)); this
review's tests are unchanged.

## Where the checks run

No new CI job or step. Both suites run in the existing native jobs on both CPUs,
after every existing step, and report under `reports/s4c/`.

| Suite | Source | Existing step |
| --- | --- | --- |
| Unit: real gateway functions | `crates/authz-serve/src/catalog/adversarial.rs` (`#[ignore]`d) | Slice 4c adversarial unit tests (`--ignored adversarial`) |
| Harness: shipped `catalog-gateway` binary, TLS PostgreSQL with the runtime login, mock Rauthy, mocked Lakekeeper/STS | `evaluation/d2/adversarial.py`, called from `evaluation/d2/contracts.py` | Slice 4c adversarial serve harness (`reports/s4c/serve-harness.json`) |

The harness reuses the D2 contract fixture. Its mock catalog gained two hooks
(observe/override one reply; decorate a reply). Every existing contract and
assertion is unchanged and runs in the same order; the new cases restore all state
they change. Mocks are not evidence of real storage, engines, network isolation or
Lakekeeper behaviour.

## Findings (this repository only)

| ID | Area | Severity | Required secure behaviour | Actual | Tests |
| --- | --- | --- | --- | --- | --- |
| G1 | Location containment | Low | A table whose metadata references a file location that cannot be proven inside its canonical root stays keyless (design: "layouts whose containment cannot be established stay keyless") | `validate_locations` is a string-prefix check over `s3://` values and a fixed key list. It accepts dot-segment traversal (`<root>/../<other>/…` in `manifest-list`, `metadata-location`, `write.data.path`) and does not check non-`s3://` schemes (`s3a://`, `S3://`) in unlisted fields such as Iceberg's still-honoured legacy `write.folder-storage.path` or v1 `manifests`. Such tables remain eligible for a direct credential. The credential itself stays bound to `<root>/*` by the exact session policy | `adversarial_d2_file_locations_outside_the_canonical_root_never_count_as_contained` |
| G2 | Audit | Medium | Every refused request from a verified principal is durably audited under that principal; only invalid-token refusals use the rate-limited budget (docs/SAIL.md) | Every refusal outside the issuance path (set-location commit, caller-chosen create location, Lakekeeper denial, malformed body, upstream failure) goes through the generic handler: audited as `unauthenticated`, best-effort (500 ms, errors ignored) and drawn from the shared invalid-token bucket (burst 50, 20/s). An unauthenticated flood therefore suppresses the audit of verified relocation attempts | harness `D2_adversarial_authenticated_refusals_are_durably_audited_with_the_verified_principal` |
| G3 | Audit / diagnostics | Low | Issuance refusal codes distinguish policy, lifetime, clock and dependency failures; `issuance_failed` only for genuinely unmatched failures (design) | All post-acquisition failures map to `issuance_failed`: catalog re-read unavailable or slower than the 1 s upstream timeout, catalog identity change, live-membership re-check failure, stale final clock evidence, scope change, expiry before release, plus pre-acquisition `warehouse not owned`, UUID/root shape and DB errors. This is why the 5/64 contention refusals could not be localized | `adversarial_d2_every_reachable_issuance_failure_has_a_specific_refusal_code`; harness `D2_adversarial_post_acquisition_failures_have_specific_refusal_codes` |
| G4 | Clock evidence | Low | Duplicate security-relevant JSON keys are refused (design) | The signed evidence's `nodes` map is a `BTreeMap`: a duplicated `gateway` observation is accepted and the last value wins, even when an earlier one is out of bound (4 s offset). Requires the collector key, so impact is limited to collector bugs | `adversarial_d2_clock_evidence_with_duplicate_observations_is_refused` |

## Root cause of the 5/64 `issuance_failed` refusals (amd64, cache on, concurrency 32)

Run [46404444010](https://github.com/datopsis/lakehouse-integration/actions/runs/46404444010),
amd64 artifact (sanitized logs only; nothing re-run).

1. **Which requests.** The catalog proxy access log shows the 32-concurrency cell
   began with one synchronized burst at about 11:01:00.4 UTC. Its 27 fastest
   requests succeeded (0.92–2.16 s); the **5 slowest of that first burst** were the
   only refusals (403 at 2.241, 2.274, 2.303, 2.320, 2.356 s), continuing the same
   ~30 ms completion cadence. Every later request in the cell succeeded. The gateway
   log has exactly 5 `issuance_failed` lines and no other code for that cell, so
   all 5 failed inside `issue()` (a pre-issuance failure would carry no issuance code).
2. **Excluded by retained evidence.** Authz PostgreSQL logs every connection and
   warning but has no ERROR in the window: no statement-timeout lock waits, no
   ledger/audit insert or commit failure. Both pools (gateway and serve) sat at
   their 8-connection maximum from the concurrency-8 cell on, but a gateway pool
   wait long enough to time out (2 s) would also have produced `stale_authorization`
   (>500 ms) refusals; there were none. Clock evidence flips validity only at whole
   seconds, and the refusals completed *after* successes in the same second.
   Lifetime/policy/storage/membership-first-call/clock-first-read failures have
   specific codes; the 3 s handler timeout and saturation produce no issuance code.
3. **Sub-cause.** The remaining unmapped site with an elapsed-time failure mode is
   the **post-acquisition catalog metadata re-read** (`catalog/mod.rs` `final_meta`,
   `GET` with the caller JWT, 1 s `upstream_http` timeout, error not wrapped in a code).
   Lakekeeper authorizes that call through serve `/decide`, which takes the same
   singleton `authz_state … FOR UPDATE` lock and commits an audit row. In the final
   phase that lock queue also holds the gateway's own final issuance transactions
   (multiple statements, clock re-read, Cedar evaluation, two inserts, commit) and
   refusal audits. With the cache on, the vended step is fast, so the burst stays
   synchronized and converges on that phase; the last requests' re-reads exceed 1 s.
   With the cache off, slower, jittered STS calls de-synchronize the burst (0/64).
   arm64 cache-on passed 64/64 at similar latency, consistent with a marginal tail.
   The second live-membership call is the only other unmapped dependency site; it
   is a cache-backed HTTP call that never takes the lock, and its first call never
   failed, so it is the less likely candidate.
4. **Confidence and reproduction.** The retained artifacts do not name the failing
   step (that is G3), so this is the best-supported cause, not an observed log line.
   The harness case `catalog_reread_exceeds_upstream_timeout` reproduces the exact
   mechanism: a 1.3 s re-read yields a keyless refusal with `issuance_failed` after
   ~1 s. The behaviour fails closed; it is an availability limit, not a credential leak.

## Observations without a failing test

- O1 (availability): the gateway admits 32 concurrent requests with 8 database
  connections, and every refusal audit (`refusal`/`refuse_table`) takes the global
  singleton lock that also serializes every Lakekeeper decision via serve `/decide`.
  Authenticated refusal floods therefore contend with platform-wide decisions; this
  is the self-contention behind the root cause above. No load test was added.
- O2 (info): `scrub_properties` is a denylist covering S3 and generic credential
  names. GCS/ADLS FileIO names (`gcs.oauth2.token`, `adls.sas-token.*`,
  `adls.auth.shared-key.account.key`) pass through table/namespace properties.
  Not reachable in the S3-only pinned deployment, where vended values appear only
  in the rebuilt `config`/`storage-credentials`.
- O3 (info, audit correlation): the issuance ledger records the clock evidence ID
  of the final re-read, while the `catalog_credential_issued` audit records the
  first read; they can differ for one issuance.
- O4 (info): keyless routes forward any warehouse-UUID path, not only configured
  warehouses. Lakekeeper authorization still applies and no credential is issued.
- O5 (info): the initial `revision` is read after the unlocked snapshot, so the
  ledger's `policy_revision` can name a later revision than the initial decision
  used. The locked final re-evaluation is authoritative; no issuance impact.
- O6 (low): user-JWT `iat` is not checked (a future `iat` is accepted); `exp`/`nbf`
  use zero leeway.

## Secure behaviour confirmed by the passing cases (local unit run)

Route allowlist: 66 path/method tricks never classify to a route, including
encoded slashes/dots, double/trailing slashes, dot segments to management,
`;params`, case changes, upper-case warehouse UUIDs, Unicode look-alikes, `%1F`
outside the namespace slot, double encoding, NUL, scan-planning, signer, OAuth,
generic-table, management, health/metrics/OpenAPI, oversize, and PUT/PATCH/OPTIONS/
TRACE/CONNECT/lower-case methods. The `snapshots=all|refs` allowance is exact and
load-only (22 near-miss queries refused). Credential responses refuse future `iat`,
zero/901 s lifetimes, expiry, millisecond and cross-form expiry mismatches, a
different top-level token, entry `region`, disagreeing alias, boolean path style,
8 signing/static/near-miss fields, float claims, malformed tokens, duplicate policy
keys, extra statements, missing policy, parent/child prefixes, empty lists,
unknown response fields, empty keys and Read/RWD scope swaps. Rebuilt public
responses never relay credentials or private config on any route. An enforcing
identity cannot share a listener or use another client name; config cannot carry a
management credential, non-HTTPS/userinfo/query endpoints or malformed bindings.
Clock evidence refuses wrong keys, replay, future `iat`/measurement, user-token
issuer, catalog audience, 4 s lifetime, unknown or duplicate top-level claims, a
fifth node, minimum offset, oversize, HS256 keyed with the RSA public key, and
`alg=none`.

The harness additionally asserts: caller method-override, forwarding, cookie,
project and delegation headers never reach Lakekeeper (caller JWT forwarded
unchanged); 11 forged/ambiguous/spoofed tokens never vend (HS256/none, unknown kid,
`nbf`, azp/client_id conflict, spoofed `trino-catalog`, string expiry, duplicate
`sub`/`azp`, oversize, lower-case scheme) with a `client_id` control; wire-level
absolute-form, dot-segment, encoded, matrix, method and selector tricks plus
duplicate Authorization never reach Lakekeeper or management, and a CL+TE
smuggled request does not either; HTTP/2 duplicate headers, dot segments and
method changes when HTTP/2 is negotiated; credential-bearing upstream bodies never
leak on keyless/view/config/create/register routes; a protected table stays keyless
on every load form and delegation; the restriction lifecycle is idempotent, does
not activate early or without clock evidence, and never relaxes or shortens its
drain after tag removal or invalidate/rebind; the issuance ledger and revision are
append-only/monotonic under the runtime login; audit, ledger, state and gateway log
contain no credential, key or JWT. Harness verdicts come only from CI.

## Not verified

Real Lakekeeper, STS, SeaweedFS, Trino and network isolation (mocks only); the
storage layer's handling of dot-segment keys against the root-scoped policy (G1
impact); exact identification of the failing step for the 5/64 refusals beyond the
evidence above; HTTP/2 framing attacks beyond curl's header/path cases; enforcing
(mTLS) listener behaviour at runtime; `check-profile.py` beyond its existing tests;
`client.region` agreement (checked by the provider's private storage validator,
not reachable from this test module without a production change); load beyond the
existing measurements.
