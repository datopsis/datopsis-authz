# Phase D2 evidence

## Native qualification — 2026-11-30

**All seven real D2 cases passed on native amd64 and arm64.** The complete
[evidence summary](phase-d-d2-native.json) contains the extracted measurements
and fixed status fields only; no credentials or tokens.

- [Real D2 run 46404444010](https://github.com/datopsis/lakehouse-integration/actions/runs/46404444010):
  integration `52a9d714daaa6f8671c599ab77ecb0d1b8a6b794`, exact authz
  `3ca5532aa7087c4c1f98eed1a1eefbdf223c23d1`.
- [Source run 46395346433](https://github.com/datopsis/datopsis-authz/actions/runs/46395346433):
  the same authz source, both native CPUs. Hardened images/inventories/TLS,
  C1-C8, S2, S3, all **35 serve adversarial cases**, and all **11 slice 4c engine
  cases passed**. D2 contracts include zero management calls, original caller
  JWT, obsolete-setting startup refusal, exact query/region checks, audit and
  dependency outages, unhealthy clocks and concurrent classification changes.
  These catalog/STS mocks remain separate from real D2 evidence.
- Required Integration at `f08491e` passed both CPUs in run 46386267656;
  subsequent Integration checks keep their actual per-head provenance.

| Real D2 secure behavior | amd64 | arm64 |
| --- | --- | --- |
| D04 private catalog listener: PyIceberg, Sail-a, Sail-b, Trino refused before HTTP/JWT; no published listener; real Trino/PyIceberg controls | PASS | PASS |
| D04 all 11 issuance inventory routes, four delegation variants; protected direct and unqualified Trino keyless; register refused | PASS | PASS |
| D05 real expiry and tampered token/policy refusal, fresh control | PASS | PASS |
| D06 refresh grant/live-group revocation with old JWT | PASS | PASS |
| D06 restrict-first pending/draining/effective and old credential expiry | PASS | PASS |
| Cache/contention measurements, both modes at 1/8/32 | PASS | PASS |
| Operator profile before/after; live 3600 s drift refused; 900 s restored control; gateway has no operator credential | PASS | PASS |

| Bound | amd64 | arm64 |
| --- | ---: | ---: |
| Grant revocation to new-issuance refusal (s) | 0.04466 | 0.04557 |
| Live-group revocation to refusal (s) | 0.34902 | 0.35188 |
| Measured old-credential residual (s) | 905.624 | 905.515 |
| Pairwise measured clock bound at expiry (ms) | 131.110 | 132.640 |

The residual is the observed refusal after waiting at the actual credential
expiry plus the clock allowance, not a continuous measurement of the exact last
accepted storage request. It is below the ~910 s acceptance bound.

### Cache and singleton-path contention

Workload alternates two principals with the same table permission. Samples per
cell are 8/16/64 attempts at concurrency 1/8/32. Latencies include **all attempts,
including refusals**; throughput counts successful issuances. The measurements
cover the whole gateway path, not isolated row-lock hold time. Warm-cache STS
counts exclude the explicit warm-up. Cache-off creates fresh sessions per
issuance; it does not implement issuer B or promise a persistent per-user session.

**amd64**

| Cache | Concurrent | Success/attempts | Issued/s | p95 ms | Max ms | STS calls | STS/s | Sessions |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| on | 1 | 8/8 | 8.75 | 241.0 | 241.0 | 0 | 0.00 | 1 |
| on | 8 | 16/16 | 12.83 | 698.7 | 698.7 | 0 | 0.00 | 1 |
| on | 32 | 59/64 | 15.12 | 2306.2 | 2365.2 | 0 | 0.00 | 1 |
| off | 1 | 8/8 | 8.99 | 141.7 | 141.7 | 8 | 8.99 | 8 |
| off | 8 | 16/16 | 15.44 | 487.7 | 487.7 | 16 | 15.44 | 16 |
| off | 32 | 64/64 | 16.97 | 1897.6 | 1937.7 | 64 | 16.97 | 64 |

**arm64**

| Cache | Concurrent | Success/attempts | Issued/s | p95 ms | Max ms | STS calls | STS/s | Sessions |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| on | 1 | 8/8 | 9.58 | 119.5 | 119.5 | 0 | 0.00 | 1 |
| on | 8 | 16/16 | 14.87 | 650.5 | 650.5 | 0 | 0.00 | 1 |
| on | 32 | 64/64 | 15.88 | 2073.9 | 2176.2 | 0 | 0.00 | 1 |
| off | 1 | 8/8 | 8.30 | 136.0 | 136.0 | 8 | 8.30 | 8 |
| off | 8 | 16/16 | 15.66 | 558.4 | 558.4 | 16 | 15.66 | 16 |
| off | 32 | 64/64 | 16.11 | 2006.0 | 2076.6 | 64 | 16.11 | 64 |

Cache-on retained one shared session and made zero STS calls during each
measured cell. Cache-off made one STS call per attempt and produced 8/16/64
distinct sessions. Small samples and shared CI resources do not establish
production capacity or a statistically stable percentile.

**Contention limitation reported to the coordinator before any redesign:**
amd64 cache-on at concurrency 32 refused 5/64 requests without credentials,
with fixed `issuance_failed` diagnostics; the exact subcause is not localized by
that code. All other cells had zero refusals. Maximum observed latency was
2.365 s, below 5 s, but revocation was measured separately from these load cells.
This does **not** prove R <=5 s during concurrent saturation or larger loads.
No serialization redesign or weakened freshness/security assertion was applied.

### Gates and remaining scope

Security gates remain honestly **RED**, without exemptions, on inherited
quick-xml 0.40.1 (RUSTSEC-2026-0194/0195), libsqlite3-sys 0.37.0
(RUSTSEC-2026-0459, shipped Lakekeeper), and thrift 0.23.0
(CVE-2026-82458, Lakekeeper Grype/UBI). Parquet's finding is absent after the
approved seven-package 58.4.2 patch; the lint advisory inventory is unchanged.
Lint passes the exact lock verifier and 38 Python tests, but blocks on quick-xml.
The native aggregate/required test therefore stays red despite passing secure
behavior. No source or required-check result is represented as wholly green.

Qualification does not authorize main vending cutover. Protected Trino bypass
isolation and Sail credential consumption remain D3; issuer B, token broker,
production gateway/Rauthy HA, multi-host production clock operations, extended
load qualification, and the separate local Claude review are not verified here.
The operator check is deploy/scheduled drift detection with alerts, not continuous
attestation or a <=5 s profile-drift guarantee. Gateway outage is catalog outage;
HA is a production prerequisite. Diagrams in both PRs include the gateway and
operator boundary. Only sanitized Actions reports/logs were downloaded; all
image builds, native runtimes and security scans ran in Actions.

## Earlier qualification attempts

The following history records failed/blocked attempts at their original pins;
its pending statements describe those attempts and are superseded by the native
qualification above.

Initial status: **not qualified**. Source PR #14 is stacked on #12; the separate
[integration PR #31](https://github.com/datopsis/lakehouse-integration/pull/31)
contains the on-demand real-storage profile and topology. The gateway's design,
owner/runtime login split, route inventory and production limits are in
[CATALOG-GATEWAY.md](../CATALOG-GATEWAY.md).

## Initial source qualification

[Run 46353789124](https://github.com/datopsis/datopsis-authz/actions/runs/46353789124)
tested source `2223cfd03745db8775e0ef4957cbe0d5f47d6ddd`.

| Evidence | amd64 | arm64 |
| --- | --- | --- |
| Hardened image build, inventories and TLS smoke | PASS | PASS |
| C1–C8 | PASS | PASS |
| Trino S2 and Sail S3 | PASS | PASS |
| D2 mocked-catalog gateway contracts | PASS | PASS |
| Slice 4c engine runtime (11 cases) | PASS | PASS |
| Serve adversarial harness | 29 PASS, 1 FAIL | 29 PASS, 1 FAIL |

The serve failure is `sql_injection_strings_are_inert`: its exact table inventory
still expected two tables after D2 added `authz_credential_issuance`. Its hostile
values were preserved verbatim and all three tables survived. The correction
requires exactly those three tables and retains both original injection checks;
native rerun evidence is required.

The D2 contracts use the shipped gateway and serve binaries, TLS PostgreSQL and
mocked identity/catalog dependencies. Their pass is not evidence of real
storage expiry, engine credential use or client-network bypass refusal.

## Dependency gates

The initial Lakekeeper image gates remain red on both native CPUs:

| Package | Finding | Gate |
| --- | --- | --- |
| quick-xml 0.40.1 | RUSTSEC-2026-0194 / 0195 | Shipped RustSec; owner wait decision |
| parquet 58.4.1 | RUSTSEC-2026-0595 | Shipped RustSec; patched after this run; requalification pending |
| libsqlite3-sys 0.37.0 | RUSTSEC-2026-0459 | Shipped RustSec; reported to coordinator |
| thrift 0.23.0 | CVE-2026-82458 | Grype / UBI gate; reported to coordinator |

All four package versions/checksums are identical on #12. No exemption or
unapproved refresh is applied. The approved separate Parquet/Arrow 58.4.2 patch addresses the finding inherited
by the #12 stack, including lakekeeper-authz. Its exact seven-package lock diff
is in [the lock review](slice-4a-lock-review.md#approved-parquet-patch-2026-11-30);
compilation and post-patch security gates require new native CI evidence.

## Real-storage qualification

[Integration run 46353926724](https://github.com/datopsis/lakehouse-integration/actions/runs/46353926724)
passed exact image provenance, authenticated setup and fixture seeding on both
CPUs, then failed its first issuance valid control: keyless metadata was returned.
All six D2 cases remain blocked; no latency, throughput, cache-session or STS-call
measurements were reached. The stored endpoint was `https://s3:8333/`, whereas
the gateway fixture pinned `https://s3:8333`. The integration correction pins
the exact stored value after checking the intended service; strict gateway
comparisons are unchanged. A new native run must establish successful issuance
and the full secure-behavior cases before any D2 acceptance claim.

## Post-patch qualification

At authz `93347a669c4cf27e64ccb1f610757bbda151dffa`,
[source run 46362542716](https://github.com/datopsis/datopsis-authz/actions/runs/46362542716)
passed the exact lock verifier and all 30 Python tests. Dependency-audit blocks
only quick-xml's two expected advisories; Parquet no longer appears. Both native
hardened image builds, inventory and TLS smoke stages passed. Remaining native
regressions and shipped-image gates require completion of that run.

The matching [integration run 46362662167](https://github.com/datopsis/lakehouse-integration/actions/runs/46362662167)
still failed its initial issuance valid control on both CPUs after the canonical
endpoint correction. Therefore the endpoint difference was a real fixture defect
but did not fully explain the refusal. All six D2 cases remain blocked; no
performance or real-storage acceptance evidence was reached. Required Integration
run 46362580917 passed. Fixed allowlisted refusal codes now distinguish issuance
failure classes in durable audit and code-only logs without copying arbitrary
errors or upstream data; the next profile captures clock/count diagnostics too.
No authorization or provider checks were relaxed.

## Refusal diagnosis

The [diagnostic run 46366763505](https://github.com/datopsis/lakehouse-integration/actions/runs/46366763505)
refused the initial valid issuance on both CPUs with `credential_policy`:
109 amd64 / 111 arm64 observations. Measured pairwise clock bounds were
133.652 / 100.408 ms; this was not a clock failure. D1's retained native
[run 46323576530](https://github.com/datopsis/lakehouse-integration/actions/runs/46323576530)
shows the bound `spol` normalizes singleton actions/resources to arrays, while
the Lakekeeper input template contains scalar strings. The gateway compared
against the input template and therefore rejected the bound representation.
The correction requires the observed array representation, keeping exact policy
equality and identical actions/roots/conditions. The D2 mocked policy now uses
that real bound form, and an independent sanitized D1 policy control checks
extra action/resource and missing-condition refusals. Native requalification
is required; all six real D2 cases and measurements remain blocked.

Post-Parquet source run 46362542716 completed on both native CPUs: all 30 serve
adversarial cases (including the exact schema correction and D2 contracts),
C1–C8, S2/S3 and the 11 slice 4c engine cases passed. Shipped-image RustSec no
longer reports Parquet. Only the known SQLite/quick-xml/thrift gates remain red.

## Real issuance control and config bootstrap

[Real D2 run 46372042625](https://github.com/datopsis/lakehouse-integration/actions/runs/46372042625),
source `f3c6777`, passed its initial credential issuance control on both native
CPUs after the bound-policy representation correction. The next required case
failed during Trino's config bootstrap, before private-listener assertions ran.
The pinned Lakekeeper config implementation resolves `warehouse` as a name
(optionally prefixed by project UUID); the gateway sent its configured warehouse
UUID as that name. The correction resolves the canonical project/name via
private management, checks the warehouse UUID, encodes a single query parameter,
and requires the returned keyless prefix to equal that UUID. A native contract
models name-based resolution and rejects a mismatched prefix while ignoring
caller query substitution; the unit covers malformed identities and query
encoding. Real client-network proof, storage cases and performance numbers
remain unverified until a new native run completes.

## Coordinator correction: static config identity

The config-name resolution uses a reviewed static project/name/warehouse-UUID
triple, with exact map-key/UUID and returned-prefix checks. `/config` never calls
management, forwards the original JWT byte-identical, and fails closed after an
upstream rename until the config is updated. The native contract verifies this
even while management is unavailable, including fixed refusal codes for prefix
mismatch and upstream refusal. Provider A's existing operator profile-read
credential remains an explicit qualification gap; the separate
[profile-check mapping](phase-d-d2-profile-checks.md) is reported to the coordinator
before removing that gate or granting broader metadata access.

## Approved profile-check guarantee split

The coordinator refined the initial lifetime mechanism on 2026-11-30. Gateway
management access and its operator-token mount are removed entirely. Every
response now requires exact endpoint/region/path-style bindings, exact policy,
actual total lifetime <=900 s and a known temporary credential envelope; unknown
response/config/entry fields and signing/static alternatives refuse issuance.
The former unknown-field stripping test is strengthened to require refusal.
The old management-outage issuance test becomes a zero-management-call positive
control; dependency/audit outage tests remain, and operator-check outages fail
closed separately. Config retains its original-caller and zero-management tests.

Requested validity, STS endpoint and stored profile flags are checked by the
operator-only `scripts/check-profile.py` command before/after D2 and at deployment
on a scheduled alerting path. A deliberately drifted live validity must fail in
CI, then restoration must pass. Its own token file is never mounted in the
gateway. Requested duration in issuance audit is explicitly the reviewed target,
not claimed as a per-request observation. [The mapping](phase-d-d2-profile-checks.md)
details this accepted split. Local 38 regular Rust units, all 36 Python tests,
clippy and targeted integration D1/D2 units pass; native evidence remains pending.

The amd64 leg of [run 46376751846](https://github.com/datopsis/lakehouse-integration/actions/runs/46376751846)
advanced past issuance and config bootstrap, then Trino's view-before-table
probe hit a legitimate missing-view 404 that the gateway had mapped to 403.
The correction preserves only that trusted upstream status on known routes,
constructs a fixed keyless Iceberg 404 error, and audits before response; no
upstream error bytes are forwarded and no issuance runs. Unknown routes and
config rename remain refused. A native contract supplies a credential canary
in the upstream 404 body and requires the sanitized NoSuchView response with
no canary or private error detail. Full native D2 acceptance remains pending.

## Native host toolchain infrastructure

Source run 46381038055's arm64 job failed before image compilation because
runner Rustup could not replace `clippy-preview-aarch64` (`bin/cargo-clippy`
conflict); its host adversarial unit step hit the same prerequisite failure.
This is not gateway or Parquet compilation evidence. The approved bootstrap
uses the exact existing reviewed Rust 1.94.1 native archive/checksum from
images.lock.json, the existing verified downloader/retries, and a fresh
RUNNER_TEMP prefix. It never modifies global Rustup. Audit/host units explicitly
use that prefix's matching cargo/rustc/rustdoc; later image acquisition reuses
and re-verifies the archive. Toolchain versions, both CPUs, gates and required
check names are unchanged. Two lightweight selector tests cover both native
architectures and refuse wrong machine/version/missing checksum; all 38 Python
tests pass locally. Acquisition/unpacking and native validation run only in CI.
The running real D2 profile remains pinned to application source `8708438`; this
CI-only change does not relabel its artifacts or trigger an unchanged profile
rerun. Evidence must report each actual source revision explicitly.

## Strict table-config region alias

Real profile run 46381828124 at application `8708438` failed its amd64 initial
issuance control with fixed `unknown_credential_config` (115 refusals). All seven
D2 cases remained blocked; there are no acceptance or benchmark results from
that job. Measured clock pairwise bound was 111.014 ms and aggregate STS calls 5.
Pinned Lakekeeper `service/storage/s3.rs` emits a legacy `region` alias into the
top-level table config, in addition to `s3.region` and `client.region`; the
credential entry itself has no such alias. The strict validator now recognizes
that exact table-config field only and requires equality with the credential's
`s3.region`, which must equal reviewed configuration. The credential-entry
allowlist is unchanged. Wrong/type-mismatched aliases, unknown fields, and an
alias injected into the credential entry are refused. Native fixtures now model
the pinned top-level alias; renewed native qualification remains pending.

## Pinned Iceberg table-load snapshot selector

Run 46386610319 at source `5e5c8ff` / integration `f08491e` passed initial
credential issuance on both CPUs, then failed the Trino table-load control in
`D04_private_catalog_listener` (before its network assertions). The remaining six
cases and all measurements were blocked. The gateway rejected every non-config
query before issuance; hence there was no credential-validation refusal code.
Trino 484's reviewed source selects Iceberg 1.12.0, whose
`RESTSessionCatalog.loadInternal` always sends its snapshot-mode query parameter.
Pinned Lakekeeper supports `snapshots=all|refs`. The gateway now admits only
those exact single selectors on load-table, normalizing to its full-metadata
load; caller query strings still never reach upstream. Unknown, duplicate,
encoded, extra-key and non-load selectors refuse. Native controls exercise both
valid selectors with unchanged caller authorization and explicitly assert no
upstream query forwarding. This does not add a route or credential permission.

Required Integration 46386267656 passed on both CPUs at `f08491e`; this is separate
from the failing on-demand D2 acceptance. Final source-native regressions and
real D2 acceptance/measurements remain pending.
