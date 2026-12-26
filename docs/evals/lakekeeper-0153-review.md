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
