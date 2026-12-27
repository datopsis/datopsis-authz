# Lakekeeper 0.15.3 adapter review (in progress)

Base: `room/catalog-unreserved-paths` (PR #20). No upstream issues or comments posted.

## Upstream identities

- Lakekeeper v0.15.3: `b347211addeb40ff50755776f79ab45e48bc8210`.
- Previous Lakekeeper: `a8e013b30e99e5a184486fe166c3ffb3781a7c36` (0.13.9).
- Upstream Cargo.toml requires Rust **1.95**, while this repository pins 1.94.1
  and declares MSRV 1.94. Coordinator approved updating the MSRV and toolchain to 1.95. Official channel metadata resolves to 1.95.0; both full archive SHA-256 values are pinned.
- Retain all seven SQLx crate patches, advancing from
  `2018fe72a7d64b34e7da99f13642a6a61d2af082` to
  `ceb524ae286122155c3d58b33bfad6a58a3af267`. The latter is the peeled commit of
  upstream's annotated tag `v0.9.0-lakekeeper.2` (tag object
  `906048715b8bdb95bc55484afd81b6428ed1d5b9`). This matches upstream's fork,
  including both cancelled-BEGIN cleanup and rustls trust-store isolation fixes.
  Root patches must be repeated here because Cargo does not inherit dependency
  workspace patches. Use full commit pins rather than the upstream tag spelling.
- Azure remains `bbdb4946ff486feec05506240358a8e4e9a074e8`, matching all five
  upstream Azure workspace git dependencies exactly. No local Azure patch needed.

Sources: [upstream Cargo.toml](https://github.com/lakekeeper/lakekeeper/blob/b347211addeb40ff50755776f79ab45e48bc8210/Cargo.toml),
[SQLx fork tag](https://github.com/lakekeeper/sqlx/releases/tag/v0.9.0-lakekeeper.2).

## Authorizer diff

The complete trait declaration diff is [lakekeeper-0153-trait.diff](lakekeeper-0153-trait.diff).
The earlier three-method estimate is insufficient for this release. C3 retains its documented direct-claim adaptation in docs/spikes/S1-lakekeeper-adapter.md; no C1–C8 acceptance assertion is relaxed.

New required items:

- Associated `TagAction` type.
- `are_allowed_tag_actions_impl`.
- `create_tag` and `delete_tag` lifecycle hooks.

New default methods requiring explicit review:

- `are_projects_included_in_list_impl`: delegates to IncludeInList project checks.
- `detach_namespace_parent` and `attach_namespace_parent`: upstream defaults are
  no-ops, unsuitable for our Cedar hierarchy. Must update the graph and preserve
  fail-closed SQL-name invalidation during moves.
- `are_allowed_grants_impl`: upstream default denies. Native grant storage must
  not become a second effective permission store beside Cedar.
- `grants`, `grantable_privileges`, `bootstrap_grants`, `is_grantable_privilege`,
  `validate_grant_privilege`: native grant facet and vocabulary defaults.
- `api_role_providers`: defaults to AnyUnmanaged; our role operations already deny.
- `read_only_post_paths`: defaults empty; our grants POST writes permissions.

Existing method signatures remain unchanged. Role create/delete and tabular
reparenting ordering contracts have clarified transaction/compensation behavior.
Beyond the trait declaration, `CatalogAction` becomes `EventAction`, and descriptor
`action_name` becomes `AnyWireStr` rather than `&str`. All adapter action-name
extraction needs API adaptation. Action enums gain tag/grant and other operations;
review each against Cedar's existing owner/read behavior before enabling it.

## Validation status

No runtime, image, scanner or architecture checks run locally. Existing CI gates are preserved. The existing Containerfile workspace test step already runs the new adapter tests on both architectures; no additional CI job or duplicate test step is needed. Existing `scripts/locked_download.py` already has
three bounded attempts with backoff for transient transport failures, HTTP 429
and 5xx, per-attempt size/SHA-256 verification, and mocked tests in
`tests/test_locked_download.py`.

Cargo.lock has been regenerated with targeted Lakekeeper and pin-project-lite
updates. The full before/after record of every changed package (including dependency
edges and checksums) is in `lakekeeper-0153-lock-changes.json`. pin-project-lite is
0.2.19; the yanked 0.2.17 is gone. Azure revisions are unchanged.

Actual trait delta: 14 new methods plus one associated type, not three methods.
Eight explicit overrides cover project listing, tag actions/create/delete,
namespace detach/attach, native grant denial, and restrictive role providers.
Remaining defaults grant no privileges, bootstrap grants or maintenance POST access.
Native grants remain unsupported and audited; the existing Cedar permissions API
continues to be the sole effective grant writer. Revised effort: 8–12 engineer-days
including security review and native qualification.

Test changes: `tests/test_native_toolchain.py` only updates three positive/current
version literals and the wrong-architecture fixture from 1.94.1 to 1.95.0. This is
forced by the approved toolchain upgrade; negative assertions remain intact.
Existing Rust test assertions are unchanged. A new authz-core test covers namespace detach removing descendant SQL bindings and inherited access. New adapter unit tests exercise real Cedar decisions over a loopback mock service,
mutation success/403/503 propagation, and native grant refusal/backend failure.
The D2 route inventory revision follows the dependency pin; its eleven route
contracts are retained. Native qualification and shipped RustSec remain pending.

Architecture follow-up: update lakehouse-integration/docs/diagrams/ with the new
upstream source/toolchain versions and Tag entity under Project. The catalog remains
a separate binary; no service topology or team-identity change is introduced.


## Local checks

- `cargo check --workspace`: PASS (Rust 1.95.0).
- `cargo check -p lakekeeper-authz --tests --locked`: PASS. Adapter runtime unit execution is pending CI.
- Python tests: 38 PASS; S1 fixture unit tests: 12 PASS.
- rustfmt, LF validation, YAML safe_load, diff whitespace and lock baseline: PASS.
- Lock records after serde_json follow-up: 89 added, 50 removed, 20 modified at unchanged identity.
  A version/source update appears as a removed record and an added record.
- Runtime tests, images, RustSec and architecture evidence are CI-only and pending.

## CI run 51885020032 (f969cef)

[Actions evidence](https://github.com/datopsis/datopsis-authz/actions/runs/51885020032).
Lint reached the RustSec gate; prior lint steps passed. FIDO metadata failed
closed on a live-feed SHA-256 mismatch after a cache miss. No retry: this is not
a transient transport failure. Do not refresh the approved Rauthy source pin or
accept new feed bytes without coordinator approval.

Native amd64: BLOCKED / not run. Native arm64: BLOCKED / not run.
On **each** architecture, C1–C8, S1/S2/S3, slices 1–4, 4c adversarial,
D2/gateway/adversarial, D09, unreserved paths, image build/hardening/scanners,
authz image gate and lakekeeper-authz shipped RustSec are NOT VERIFIED.
RustSec advisory tracking failed because the complete two-image/two-architecture
evidence was absent; the aggregate test gate failed as required.

Source-runtime RustSec artifact (not shipped image evidence):

- quick-xml 0.40.1: blocking RUSTSEC-2026-0194 and RUSTSEC-2026-0195; patched >=0.41.0.
  Azure at the mandated upstream revision requires ^0.40, so Cargo rejects 0.41.0.
  No patch, fork edit, feature removal or exemption applied.
- serde_json 1.0.154: blocking RUSTSEC-2026-0649, -0650, -0659.
  Follow-up lock update selects compatible 1.0.157 (patched for all three).
- chrono 0.4.45: RUSTSEC-2026-0543 unmaintained, no patch; report-only.
- libsqlite3-sys RUSTSEC-2026-0459 and paste RUSTSEC-2024-0436: build/unselected,
  report-only.
- serde, serde_core, serde_derive 1.0.229: yanked registry warnings, report-only.
  pin-project-lite 0.2.17 is absent; selected 0.2.19 has no yank warning here.

Coordinator blockers: an approved refreshed Rauthy fixture pin/feed or availability
of the exact originally pinned bytes (still fully verified); an approved upstream
Lakekeeper/Azure fix for quick-xml's ^0.40 constraint. No upstream posts made.

Follow-up validation: workspace cargo check --locked PASS after serde_json 1.0.157; 38 Python tests, YAML, LF, whitespace and lock baseline PASS. GitHub cache metadata lists no FIDO feed cache in this repository. No local scanners or runtime checks run.

## Final follow-up evidence: 51885828970

Tested PR head: `781dd55b285a49646be172cbdfd1238583566584`.
[Actions run](https://github.com/datopsis/datopsis-authz/actions/runs/51885828970).
This report update is retained locally and in the PR description; no further push
or rerun of unchanged checks is requested.

- FIDO metadata: FAIL, live feed SHA-256 mismatch at the same pinned endpoint.
- lint: FAIL at source-runtime RustSec only. Earlier LF, rustfmt, lock baseline,
  38 Python tests and YAML safe_load steps PASS.
- Source-runtime audit artifact: only quick-xml 0.40.1 remains blocking,
  RUSTSEC-2026-0194 and RUSTSEC-2026-0195 (patched >=0.41.0).
  serde_json 1.0.157 has no reported advisory; its three prior blockers are gone.
- Report-only: chrono 0.4.45 / RUSTSEC-2026-0543 (no patch); libsqlite3-sys
  0.37.0 / RUSTSEC-2026-0459 and paste 1.0.15 / RUSTSEC-2024-0436
  (build/unselected). Yank warnings: serde, serde_core, serde_derive 1.0.229.
  pin-project-lite 0.2.17 is absent; no pin-project-lite yank warning.
- RustSec advisory tracking: FAIL, missing complete native image evidence.
- Aggregate test: FAIL, FIDO failed and native jobs were skipped.
- amd64: BLOCKED / native job not run.
- arm64: BLOCKED / native job not run.

For **each architecture**, C1–C8, S1/S2/S3, slice 1–4 regressions, 4c adversarial,
D2 gateway and adversarial (#15/#16), D09 broker and unreserved-path runtime tests
are NOT VERIFIED. Runtime unit execution is NOT VERIFIED. Hardened image builds,
authz image gate, lakekeeper-authz image gate and shipped RustSec results are
NOT VERIFIED. Source-runtime RustSec is not a substitute for shipped-image results.

Both coordinator blockers remain: verified pinned FIDO bytes or an approved
fixture refresh; and an approved upstream Lakekeeper/Azure fix admitting patched
quick-xml. No external source changes, gate exemptions, upstream posts, merges,
or unchanged-check reruns were made.

## Coordinator-approved FIDO refresh (2026-12-26)

The earlier blocked-run reports above remain historical evidence. Coordinator
identified the executable fixture pin as serial 304 and approved Rauthy main
`f101a6264cff9160b53bdb414017ce98abc1ea0f` to refresh it to serial 312.
Both upstream architecture locks name SHA-256
`afc95fe9b0509c8c4b6cd235a44a2b40fcde4e6c7272f6c9048f79adb4796cb5`
and nextUpdate 2027-01-01. These are upstream lock metadata, not a claim of local
feed verification; artifact acquisition remains CI-only.

The existing Actions workflow already implements the approved cache pattern:
key from the locked digest (both architecture digests must match), restore only
raw bytes, always invoke the pinned full verifier (JWT/x5c, root path, freshness
and fresh CRLs), and save only after successful verification. Native jobs restore
the same key and verify again. No workflow change or feed bytes are needed.
Current Rauthy documentation pins are aligned; historical evidence is retained.
The pending report update and fixture refresh are committed together for one push.
No test assertions change. Quick-xml stays honestly RED without patch/exemption;
its expected failure does not authorize skipping the native runtime qualification.
New native results are pending Actions for the refreshed fixture.

## Native run 51906231496: provenance failure and correction

Tested head `d756a6ad133974554752c3089fc607cf87b1af05`.
[Actions run](https://github.com/datopsis/datopsis-authz/actions/runs/51906231496).
FIDO metadata and full fixture verification PASS on amd64 and arm64 with serial 312.
Official checksum-pinned Rust 1.95.0 host acquisition and locked UBI inputs PASS.

Both native builds FAIL before cargo fetch: `artifacts/images.lock.json` still
carried the previous raw Cargo.lock digest. The canonical frozen-lock baseline
was current, but the separate image provenance digest had been missed. The
existing Containerfile assertion correctly failed. Corrected only that digest to
`e55e34f001b9546ceb2aa4fc137059b44a9051f7dcf803a8bda716e234cd5705`
and added its equality assertion to the existing lightweight lock validator so
this inconsistency is caught before expensive builds. No Cargo.lock package or
external source changed, and the image assertion remains intact.

Per architecture (amd64 AND arm64):

- Fixture unit checks PASS (12 tests).
- Serve contracts PASS (43 tests, 30 ignored), including D09 broker, D2 catalog
  contracts and unreserved-path unit regressions. These are unit evidence only.
- 4c adversarial unit checks PASS: 8 authz-core tests and 30 authz-serve tests.
- C1–C8 and S1/S2/S3 harness results remain BLOCKED in initialized artifacts.
- Slice 1–4 container/runtime regressions, 4c serve/image/runtime harnesses,
  D2 gateway/adversarial runtime and D09 runtime evidence NOT VERIFIED.
- Both hardened image builds FAIL at provenance; hardening assertions, scanners,
  authz image gate, lakekeeper-authz image gate and shipped RustSec NOT RUN.
- Adapter's new unit tests in the image workspace suite NOT RUN (build stopped
  before that stage). Unreserved-path native units PASS; runtime checks not run.

Lint remains expected RED on quick-xml; tracking and aggregate test gates FAIL
on missing native image evidence. No exemption or upstream patch applied.
Local correction validation: 38 Python checks, LF, whitespace, YAML safe_load and
both canonical/raw lock validations PASS. A changed provenance manifest requires
new native build evidence; no unchanged failed-job rerun requested.

## Coordinator-approved targeted serde yank fix

Executed exactly `cargo update -p serde -p serde_core --precise 1.0.230`.
Only serde, serde_core and coupled serde_derive changed from 1.0.229 to 1.0.230;
all dependency edges are unchanged. The exact checksum transitions follow:

- serde: `4148590afebada386688f18773da617792bf2ef03ffc1e4cbd2b1d45b023e0ba` → `8437a8b4601ee770ce0c773480d21c760ee62f8fd64acfa662c4ab70a984f7a9`.
- serde_core: `67dca2c9c51e58a4791a4b1ed58308b39c64224d349a935ab5039aa360942a48` → `10d1b8f4d9b0d838d1d99669695e4f1624eee663c864b8082bf19e9ee97d9d28`.
- serde_derive: `e7a5d71263a5a7d47b41f6b3f06ba276f10cc18b0931f1799f710578e2309348` → `b0ae7ca74a3d1f19b1f0505dd53c9be96d8f4b54175516764124da7422cfb85e`.

Updated both canonical and raw image Cargo.lock digests and the complete lock
inventory. No other dependency updates. Existing RustSec report-only yank handling
was insufficient to enforce the owner's rule. The existing shipped-image audit
now separately blocks any yanked (name, version) found in each ELF's runtime
inventory and emits `yanked_check` and `blocking_shipped_yanked` in rustsec.json
plus an explicit job summary. This is the shipped-inventory equivalent of
`cargo audit --deny yanked`; unrelated build-only identities do not establish
shipped evidence. All existing advisory gates remain unchanged (quick-xml RED).
Two new lightweight mocked-report tests exercise detection, version selection,
non-shipped identities, empty warnings and missing evidence. Existing tests are
unchanged. 40 Python tests, YAML safe_load, LF, whitespace and lock checks PASS.
Per-image/per-architecture yank results remain pending native CI; no pass is
claimed from source lock inspection alone.

## Completed native qualification: run 51909681154

Tested head `1d3821bc1c8941d8445c2d47145e7be052a73fd4`.
[Actions run](https://github.com/datopsis/datopsis-authz/actions/runs/51909681154).
Image build-hardening.json revision fields match this exact head on both arches.
The results below supersede pending/not-run statements from earlier attempts.
This report update is local and retained in the PR description without another
push/rerun of unchanged expensive checks.

Results are identical on native **amd64** and native **arm64**:

- FIDO serial312 verification PASS; checksum-pinned Rust1.95 and provenance PASS.
- C1–C8 PASS, S1 20 result entries PASS. C3 keeps the documented direct-claim
  adaptation, with C3-direct-claims.json evidence.
- S2 harness PASS (16 result entries); S3 PASS (22 cases).
- Slice1–4 functional regressions and all configured TLS/loader/schema checks PASS.
- Release workspace unit tests PASS: authz-core12, authz-serve43,
  lakekeeper-authz6 (all new adapter tests included).
- Native serve contracts PASS (43); adversarial core8 and serve30 PASS.
- 4c shipped serve, image filesystem/configuration and runtime harness steps PASS;
  runtime artifact has 11 PASS cases.
- D2 gateway/contracts and adversarial tests PASS in the existing native unit and
  shipped-serve harnesses. No assertion modified to obtain these results.
- D09 broker contracts PASS (5 cases in d09/contracts.json), including expiry,
  outage, team, revocation, dependency/path and no-disclosure checks.
- Unreserved-path tests PASS in native units and shipped gateway checks.
- Both hardened images build and hardening assertions PASS.
- **authz yanked_check PASS**, blocking_shipped_yanked empty.
- **lakekeeper-authz yanked_check PASS**, blocking_shipped_yanked empty.
  Both images' embedded inventories select serde/core/derive1.0.230 and
  pin-project-lite0.2.19. No yanked0.229 or pin-project-lite0.2.17 ships.
- authz shipped RustSec advisories PASS (blocking_shipped empty).
- lakekeeper-authz shipped RustSec FAIL: libsqlite3-sys0.37.0
  RUSTSEC-2026-0459 (patched>=0.39.0), quick-xml0.40.1
  RUSTSEC-2026-0194/-0195 (patched>=0.41.0). The inventory includes SQLite as
  runtime despite the source normal-edge report previously classifying it as
  build/unselected; the shipped inventory gate correctly blocks it.
- **Both image UBI gates FAIL** with complete scanner/repository evidence,
  no execution errors: glibc/glibc-common/glibc-minimal-langpack2.34-290.el9_9
  (CVE-2026-136270, CVE-2026-146838; UBI fix2.34-290.el9_9.3 available) and
  openssl-libs1:3.5.9-1.el9_9 (CVE-2026-107494, CVE-2026-124709;
  UBI fix1:3.5.10-1.el9_9 available).

Lint remains expected RED on quick-xml; RustSec tracking PASS; aggregate test
FAIL because native security gates fail. The required fully-green authz image
security gate is NOT achieved. No release/merge qualification claimed.

No listed runtime suite is still missing evidence. Remaining work is security
remediation/approval of the UBI RPM snapshot and lakekeeper-authz SQLite finding,
plus the known upstream Azure quick-xml constraint and architecture diagram
follow-up. Cross-version/per-user identity and production qualification beyond
these configured harnesses were not tested. No scanners, builds or containers
run locally; no exemptions, upstream posts, merges or unchanged-job reruns.

## Coordinator-approved UBI RPM snapshot refresh

Followed the existing docs/IMAGES.md procedure: copy the explicit architecture
RPM snapshots from rauthy-ubi, now at the already-approved full commit
`f101a6264cff9160b53bdb414017ce98abc1ea0f`. Runtime closure: four updated
records per architecture (glibc, glibc-common, glibc-minimal-langpack and
openssl-libs). Build closure: 32 updated records on amd64 and 31 on arm64,
including coherent glibc headers/devel and OpenSSL tools/devel versions.
No package names are added or removed; base image digests, tool archives,
Cargo.lock, policies, tests and security gates are unchanged.

Runtime glibc moves 2.34-290.el9_9 → 2.34-290.el9_9.3, OpenSSL moves
1:3.5.9-1.el9_9 → 1:3.5.10-1.el9_9. Complete before/after identities, URLs,
sizes and SHA-256 values for all 71 changed closure records are retained in
`lakekeeper-0153-rpm-changes.json`. Local checks compare both closures exactly
to upstream pinned lock metadata, validate architecture, official UBI URL,
positive size and full hash. Actual downloaded-byte hashes, exact NEVRAs and
Red Hat signatures remain mandatory in existing native Actions acquisition/build
steps. No artifact downloads, resolver execution, image builds or scans run
locally. Current-head security-gate results remain pending; historical results
above do not qualify the refreshed images. The pending native evidence report
edit is committed in the same push as this lock-only refresh.

RPM refresh local checks: 40 Python tests and 12 S1 fixture unit checks PASS; YAML safe_load, LF, whitespace and canonical/raw Cargo.lock validators PASS. No existing test file or assertion changed.
