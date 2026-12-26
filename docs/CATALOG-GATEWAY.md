# Catalog gateway: Phase D slice D2 design

Status: **design approved; native D2 secure behavior qualified on both CPUs**.
[Evidence and performance limits](evals/phase-d-d2.md) retain the inherited red
security gates; this is not production deployment approval.
Stacked on [authz #12](https://github.com/datopsis/datopsis-authz/pull/12),
`42276dd6ad2b6518960acf96a52d1e4f204f958a`; PR target is main.
Scope: STS credential vending. Only coordinator-approved existing dependency edges. Lakekeeper stays
unpatched; token broker and engine bypass qualification are separate slices.

Inputs read: [Phase D plan, section 9](https://github.com/datopsis/lakehouse-integration/blob/7700ea91e2b640fdb428d655c9f6917b5951a521/docs/PHASE-D-PLAN.md#9-owner-decisions-2026-11-29)
and [merged D1 evidence/inventory](https://github.com/datopsis/lakehouse-integration/blob/d896be3/docs/evals/phase-d-d1.md).
Qualification uses branch-only SeaweedFS 4.55 pin
`a4d465832872ef47e29e58d6bcda54ff751007c8`; all other pins remain as on #12.
Nothing here authorizes main-path vending. Native qualification is recorded
separately at exact tested source and fixture revisions.

## Boundary and route inventory

Add `catalog-gateway` to the existing authz binary, following the Sail role
pattern. All clients, including Trino and each Sail team, reach Lakekeeper's
catalog through this gateway over verified TLS. Lakekeeper's listener and
management API remain private to trusted infrastructure; no client can bypass
the gateway. Keep catalog authentication/authorization in Lakekeeper as well.
The gateway forwards the original verified bearer identity, never a privileged
replacement identity. Disable redirects, shared HTTP response caches and body
logging; bound request/response size, timeouts and concurrent requests.

The pinned Lakekeeper is `a8e013b30e99e5a184486fe166c3ffb3781a7c36`.
Paths below are relative to `/catalog/v1`, with
`N=/{prefix}/namespaces/{namespace}` and `T=N/tables/{table}`.
The actual config route is `/catalog/v1/config?warehouse=...`, not a route
under the warehouse prefix. Source:
[tables](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/api/iceberg/v1/tables.rs),
[views](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/api/iceberg/v1/views.rs),
[config](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/api/iceberg/v1/config.rs),
[router mounts](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/api/router.rs),
[generic tables](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/api/data/v1/generic_tables/mod.rs).

| Method/path | Pinned behavior | D2 gateway behavior |
| --- | --- | --- |
| GET `/config` | No credentials today; defaults/overrides configure clients | Rebuild allowed nonsecret config; never emit credential properties, alternate catalog URI or signing endpoint |
| GET `T` | Read or ReadWriteDelete, including absent delegation header | Metadata without credentials if metadata access is allowed but issuance is denied; otherwise return only a validated eligible credential envelope |
| GET `T/credentials` | Same scopes; ignores `client-managed`; refresh uses this endpoint | Fresh issuance decision every time; denied issuance returns no credential |
| POST `N/tables` | Create/stage-create; namespace check, always ReadWriteDelete | Direct callers cannot choose an external/custom location. Verify generated UUID/root, initialize classification conservatively, then decide; unknown stays keyless |
| POST `N/register` | Namespace check, always ReadWriteDelete; ignores delegation | Refuse all direct-client register in D2, including another table's location. Trusted administrative register remains keyless and cannot initialize `direct_allowed` from client properties |
| GET `N/views/{view}` | View-location Read credentials | Strip credentials; no table classification means no issuance |
| POST `N/views` | View creation can return Read credentials | Strip credentials |
| POST `N/views/{view}` | View commit can return credentials | Strip credentials |
| Generic-table routes | Mounted separately under `/lakekeeper/v1` | Deny this API in D2, including create, load and `/credentials`; no proxy escape |
| Other known catalog methods | Namespace/list, table commit, transaction commit, rename/drop, view rename/drop, HEAD, metrics | Explicit method/path and response schema allowlist; never credentials |
| Signer, OAuth, management, debug and unknown paths/methods | Separate APIs or non-vending functions | Not proxied; no redirect to a private endpoint |

Generic paths denied explicitly: GET/POST
`/lakekeeper/v1/{prefix}/namespaces/{namespace}/generic-tables`,
GET/DELETE the same plus `/{table}`, GET the same plus
`/{table}/credentials`, and POST `/{prefix}/generic-tables/rename`.
Any unlisted method there also denies. There is no separate refresh method in
the pinned table API: refresh is GET `T/credentials`; aliases are unknown routes.

Do not depend on delegation headers for security: D1 proved omitted headers
vend, `remote-signing` falls back to vending, and register ignores
`client-managed`. Strip caller identity override headers. Reject ambiguous path
encodings and duplicate security-relevant headers/JSON keys. Buffer upstream
responses, including errors, and construct public responses from typed allowed
fields; never blindly relay `config`, `storage-credentials`, defaults/overrides,
headers or error bodies. Preserve only validated nonsecret configuration.
Emit `Cache-Control: no-store` on public responses. A source-pin inventory test
must enumerate every route above, compare the implementation manifest with the
reviewed pinned source inventory, and fail on an uncovered issuance route.

## Decision and delivery flow

1. Validate token signature, issuer, audience, expiry and authenticated client
   binding with the existing verified-JWKS pattern. Resolve current groups via
   the existing live membership path (250 ms cache, no stale-on-error). Bind
   client/team/principal on the server; headers and token group claims cannot
   select them. Unknown identity denies issuance.
2. Resolve canonical table UUID, warehouse and location from trusted catalog
   metadata, never the name or request properties alone. The credentials
   endpoint needs a keyless metadata lookup. Require exact UUID/location-version
   agreement through final delivery; missing metadata denies.
3. Check ordinary Cedar permissions and whole-table classification across all
   applicable/inherited filters, masks and restrictive tags. Missing/unsupported
   rule information is unknown. `direct_allowed` needs a complete server-side
   derivation, not an administrator flag overriding existing restrictions.
4. Request credentials through the provider interface below. Validate scope and
   lifetime. Read permission cannot receive a write session. Existing credentials
   cannot be narrowed by editing JSON properties: either accept the exact
   authorized Lakekeeper scope or remove the entire credential. ReadWriteDelete
   requires explicit permission for its full operation set; otherwise deny.
5. In a final database transaction, lock the policy/classification serialization
   row used by every mutation; recheck revision, UUID/location, classification,
   token/clock validity and live authorization freshness. If upstream work made
   the live result stale, resolve again before finalization or refuse. No allow
   decision cache. Keep a bounded final-decision-to-response deadline within R.
6. Append issuance audit and commit before any credential bytes leave. A failed
   commit means no credential. Treat every committed issuance as delivered for
   draining even if the connection subsequently fails. Bound buffered delivery;
   on deadline discard the response. Refresh repeats all steps.

Only an explicitly configured isolated Trino connector binding (issuer, subject,
audience and authenticated client, plus the private deployment path) may be
eligible for `enforcing_engine_only`; subject text or `X-Client: trino` is
insufficient. Deny this exception by default until isolation is configured and
D3 bypass qualification passes. D2 tests enforce the distinction with verified
identity controls and forged-header/token negatives. Sail/PyIceberg are direct.

Canonical roots must be disjoint and warehouse-owned, with no traversal,
prefix-sibling, relocation or cross-table overlap. Validate referenced metadata,
data and delete-file locations before eligibility; layouts whose containment
cannot be established stay keyless. A create can succeed without credentials;
catalog side effects cannot be rolled back by refusing a response. Rename,
drop/recreate, register and relocation invalidate bindings before reuse; compare
UUIDs and location versions again, including after catalog mutations.

## Durable state and restrict-first ordering

Use a new owner-run migration `0003_catalog_gateway.sql`; runtime roles run no
DDL. Extend `authz_state.graph` with serde-defaulted, versioned maps keyed by
table UUID: classification and derivation revision, warehouse/root/location
version, rule state (`pending`, `draining`, `effective`) and drain deadline.
Include a monotonic policy revision in the same serialized state. Existing
grant/filter/mask mutations must use this protocol, including inherited rules;
there must be no alternate write path that leaves classification stale.

A restriction mutation atomically increments revision, marks affected tables
`enforcing_engine_only` and records `pending`, denying direct issuance at that
commit. A subsequent locked transaction reads the latest durably recorded
direct expiry and records `draining` with deadline `max(expiry) + 5 s` (or now
if no prior issuance). After the deadline, a locked transition makes the rule
`effective`. Restart/retry is idempotent; absent clock health prevents activation.
Drain status does not claim admitted operations have settled. Explanations must
disclose that already admitted work/copied data are outside the expiry bound.
Removing a rule never relaxes eligibility until a complete recomputation proves
no other restriction applies.

Final issuance and restriction publication share the existing singleton
`SELECT ... FOR UPDATE` lock. If issuance wins, its expiry is included in the
drain; if restriction wins, issuance fails its revision/classification recheck.
Never hold a database lock across an unbounded upstream request. Expose revision,
classification, rule state and deadline in admin API, explanations and audit.

Add an append-only `authz_credential_issuance` table and index on
`(table_uuid, expires_at)` for durable expiry accounting. Columns: issuance ID,
server timestamp, table UUID, warehouse/location version, canonical root,
scope, principal, authenticated client/team, direct-or-enforcing identity kind,
policy/classification revisions, correlation ID, route, provider, requested
duration, issued-at and expiry, clock evidence ID, and a one-way access-key ID
fingerprint for shared-session correlation. Never store credentials, raw access
key IDs, bearer/session tokens or authorization headers. Audit refusals and
state transitions through `authz_audit` with sanitized reasons/status/deadline.
Issuance refusals include a fixed allowlisted `refusal_code` in the audit result
and a code-only service diagnostic. Arbitrary error text or upstream response
data is never copied into either diagnostic; unmatched failures use
`issuance_failed`. This distinguishes policy, profile, lifetime, clock and
dependency failures while retaining keyless fail-closed responses.

`migrate` owns all tables/triggers and grants runtime only state SELECT/UPDATE
and audit/issuance SELECT/INSERT. Extend #12's privilege checks to the new table:
refuse owner/superuser/BYPASSRLS/CREATEROLE, writable audit or schema CREATE;
append-only trigger and no UPDATE/DELETE/TRUNCATE on issuance. Check inherited
privileges as well. No secrets in graph, audit or artifacts.

## Lifetime, dependencies and fail-closed behavior

Require trusted, fresh clock-health evidence for gateway/catalog/STS/storage,
with maximum lag S <= 5 s; a configured assertion without measured evidence is
insufficient. Qualification supplies bounded observations, timestamps and
evidence age; production needs the same authenticated health input. Unknown,
stale or out-of-bound health means no issuance.

Coordinator refinement 2026-11-30: the gateway holds no Lakekeeper management
credential and makes no management calls. Each credential response must prove
actual total lifetime <=900 s, exact bound policy, endpoint, region and path
style, temporary STS fields and the exact warehouse/table binding. Unknown,
signing or static-alternative credential fields refuse issuance.
Pinned Lakekeeper's top-level table-config `region` alias must agree with
`s3.region`; that alias is not allowed in credential entries.
The original caller JWT is forwarded unchanged. Stored requested duration (900 s), STS
endpoint and profile flags are checked outside the request path by the separate
operator `scripts/check-profile.py` command against a reviewed full profile.
A credential response does not expose those stored/requested settings. Profile
drift no longer invalidates an in-flight decision by itself; every returned
credential must still meet the actual lifetime/scope/storage checks. The
operator check runs before and after native qualification, with deliberately
changed live validity required to fail, and at production deployment and on a
scheduled alerting path. This is not continuous profile attestation.

Check returned issued-at/expiry and all expiration fields agree and show total
lifetime <= 900 s, not merely remaining lifetime <= 900 s. Shared cached sessions
may have 450–900 s remaining. Reject expired/missing/opaque/inconsistent expiry,
longer lifetimes, unexpected/static credentials, wrong prefix and broader scopes.
Trust the verified TLS Lakekeeper source, not unsigned client-supplied token
claims. If the pinned provider cannot supply enough evidence for an invariant,
deny rather than assume it. No new STS policy issuer is implemented in D2.

| Failure/condition | Public credential result |
| --- | --- |
| Unknown route, schema, classification, UUID, location or scope | None |
| Denied/wrong-team/forged/expired identity; protected direct table | None |
| Authz, IdP/JWKS, database, audit or clock outage/stale evidence | None; sanitized refusal |
| Lakekeeper/STS failure, malformed response, unsafe returned lifetime/scope/storage settings | None |
| Restriction or location revision changes during refresh | None; retry requires a new decision |
| Register from any direct client, including allowed namespace | Refused before forwarding |
| Issuance audit failure after catalog create | No credential; operation may already exist |

R <= 5 s is measured from acknowledged grant/live-group revocation to refusal
of new issuance, including refresh and in-flight requests. No retry may use a
stale decision. With L=900 s and S<=5 s the residual bound is R+L+S<=910 s for
new storage requests, conditional on healthy clocks. Old credentials are not
recalled by refresh refusal; admitted work can finish later.

## Provider seam, measurements and acceptance

Introduce an internal `CredentialProvider` interface: validated identity,
canonical UUID/root, authorized operation scope, revision, correlation ID and
900 s request in; secret-bearing envelope plus verifiable scope/storage/lifetime
evidence out. Secrets have no Debug/Serialize logging path. D2 implements only
`LakekeeperVended`; gateway owns eligibility, final revalidation, public response
construction and durable delivery accounting. Future B disables Lakekeeper
vending and implements per-user STS/session-policy generation behind this seam;
it is separately reviewed, not part of this implementation or token broker.

Keep Lakekeeper's default shared table+permission sessions. In the on-demand
qualification fixture compare cache-on with
`LAKEKEEPER__CACHE__STC__ENABLED=false`: identical two principals, tables, scopes,
warm/cold order and request counts; include refresh. Report sample count,
latency p50/p95/max and actual STS calls per load/second, separately per native
CPU, with sanitized session fingerprints. Cache-off gives a fresh session per
issuance, not stable per-user cached sessions and not implementation B. Record
numbers from CI only; no estimates presented as measurements.

Required existing `lint`/`test` jobs gain lightweight contracts and deterministic
mocked upstream/clock race tests. D04 enumerates the complete issuance manifest,
every identity/classification negative and a valid control, with each delegation
variant and response form. D05 covers expired/tampered credentials/policy/token
and valid controls. D06 covers refresh, grant/live-group revocation, all dependency
and audit outages, clock failure and concurrent restriction/refresh in both lock
orders. Include another-table register, view/generic/config leakage, oversized
responses and owner/runtime privilege checks. No live destructive tests.

Real STS expiry/residual timing and cache measurements belong in the existing
nightly/on-demand T13 path, identical assertions on native amd64/arm64; coordinate
its integration profile/pin change separately. Preserve C1–C8, S1–S3, all slice
4c assertions, MSRV and all image/security gates. Initialize unattempted cases
BLOCKED; unit/compile passes never count as native D acceptance. Also repair
existing artifact retry gaps during implementation: at most three attempts with
backoff for connection/timeout/429/5xx only, size+SHA-256 validation on each
attempt, mocked-network tests, no mirror or other-4xx retries.

Architecture follow-up in lakehouse-integration `docs/diagrams/`: show every
catalog client through the gateway, private Lakekeeper/management/vendor path,
verified enforcing Trino identity, clock-health input and durable issuance audit;
keep B and token broker labelled future. Update this repo's architecture/spike
record with implementation/evidence. No architecture runtime change in this
design-only commit. Coordinator OK was recorded before implementation.

## Approved implementation details and production prerequisites

Coordinator approved implementation on 2026-11-30, including direct-to-catalog
bypass tests and concurrency measurements. Create responses deliberately remain
keyless until the server binds the assigned UUID/root with `bind_catalog`.
`catalog_tag` adds a conservative restriction; ordinary `bind_trino` mask/filter
changes also restrict direct access immediately. `/snapshot` exposes per-table
policy revision, classification, rule state, expiry high-water mark and deadline.
Admin POST `/catalog/reconcile` advances pending → draining → effective under
the same serialization lock with fresh clock evidence. Trino applies new rules
immediately; the lifecycle describes outstanding direct-credential exposure,
not delayed engine enforcement. Admin `/catalog/explain` returns the same state; issuance refusals include classification/revision context in durable audit. Removing restrictions never automatically
restores direct eligibility. Relocation requires a separate migration; catalog
`set-location` updates are refused. Runtime services never run DDL.

The gateway is a new single point in the catalog path: when it is down, the
catalog is unavailable. Fail-closed behavior makes **HA a production
prerequisite**, as with Rauthy. Replicas share the same PostgreSQL state/ledger;
no replica-local allow cache or asynchronous audit is permitted. On-demand
qualification measures concurrency 1/8/32 with both Lakekeeper cache modes,
reporting throughput, p95/max latency and STS call rates on each native CPU.
If contention threatens R <= 5 s, report before redesigning the lock protocol.

Require `CATALOG_UPSTREAM_IDENTITY_FILE` (private PEM certificate/key) for the
private Lakekeeper mTLS listener. Its dedicated CA is configured with
`CATALOG_GATEWAY_CLIENT_CA_FILE` on Lakekeeper; client identities cannot obtain
this certificate. No host port may publish the catalog listener. D04 must try
Lakekeeper directly from PyIceberg, each Sail team and Trino with their ordinary
identities; refusal must occur at connection/TLS admission, not catalog authz.
The existing public static-profile fixture is unchanged; only the D2 profile
qualifies this topology. Network/listener isolation is not claimed from mocks.

An enforcing gateway listener has exactly one configured `trino-catalog` client
binding and requires mTLS against `CATALOG_TRINO_CLIENT_CA_FILE`, a dedicated
connector-only CA. Ordinary client listeners cannot configure that identity as
enforcing alongside direct clients. JWT issuer/audiences/subject/authenticated
client are still checked. The private connector's key/cert and token stay out
of user containers and mounts; D3 must prove engine bypass isolation before
protected-table vending is accepted. The default configuration has no exception.

Clock producer: tiny `scripts/catalog-clock-evidence.py`, run every second by
the trusted deployment supervisor's service timer. It queries `chronyc -c
tracking` over SSH using fixed host aliases, a private SSH key and pinned host
keys (`BatchMode`, `StrictHostKeyChecking`, no ambient SSH config). The four
observations bind gateway, Lakekeeper, STS and storage hosts to the same UTC
reference. Hosts need qualified chrony polling fast enough that reference age
is <=2 s; the collector refuses unsynchronised, older or non-finite readings.
The conservative bound is abs(system offset) + root delay/2 + root dispersion
+ SSH round-trip time, rounded outward, <=2.5 s per host (pairwise <=5 s).
Missing synchronization is an outage, never a fabricated zero offset.

The collector signs RS256 with its private key and atomically replaces a
read-only-mounted JWT file. Fixed issuer `datopsis-clock-collector`, audience
`catalog-gateway`, unique evidence ID, issue/expiry times (lifetime <=3 s), and
four measurements are authenticated by `CATALOG_CLOCK_PUBLIC_KEY_FILE`;
`CATALOG_CLOCK_FILE` is reread before acquisition and final issuance. Each
measurement must be at most 2 s old, not in the future, and within the bound.
No client header or environment boolean asserts healthy clocks. Clock key
rotation is an operator deployment change. Contracts use explicitly mocked
signed observations; real qualification must report actual clock evidence.

Coordinator approved two direct dependency edges only: already-locked
`base64` 0.22.1 (`alloc`) and `sha2` 0.10.9 (no default features). No package,
version, source or checksum is added to the lock; its integrity pin is refreshed.
Fingerprint input is `datopsis:catalog-issuance:access-key-id:v1\0` followed by the
access-key ID, hashed with SHA-256. It supports attribution/correlation only;
it is neither a secret nor authentication. No raw key/token enters evidence.

The chrony collector parses the actual 14-field CSV layout, including both
reference ID and source address ([upstream CLI documentation](https://chrony-project.org/doc/latest/chronyc.html)).
It refuses local-mode/unsynchronised sources, stale/non-finite reference times
and unrecognised layouts. Production runs the collector on the gateway host with
qualified UTC sources and polling; a clock-format mismatch is an issuance outage.

Each additional filter/mask/tag also enters pending on an already protected table; identical mutation replay preserves the current phase. `drain_until` and `latest_direct_expiry` are UTC epoch seconds.

Bound session-policy comparison uses SeaweedFS 4.55's observed `spol` form:
`Action` and `Resource` are arrays even for one value. D1 native run
46323576530 retains both the Lakekeeper request template (scalar singleton
fields) and the bound policy (arrays); D2 diagnostic run 46366763505 exposed the
mismatch through `credential_policy` refusals on both CPUs. The gateway requires
the exact bound array form, with unchanged actions, table roots, conditions and
statement inventory. The independent sanitized read-policy fixture is copied
from that D1 evidence, changing only the bucket/UUID. Extra actions/resources or
a missing prefix condition remain rejected by exact equality.

Config bootstrap uses a static, reviewed `(project UUID, warehouse name,
warehouse UUID)` triple plus the owned root. Each `warehouses` map entry has
`project`, `name`, `uuid` and `root`; the map key must equal `uuid`. It encodes
`project/name` as one `warehouse` query parameter and forwards the original
caller JWT byte-identical. Config performs zero management calls. The returned
keyless prefix must exactly equal the configured UUID; mismatch records fixed
`catalog_config_prefix_mismatch` and refuses. An upstream rename fails closed
with `catalog_config_upstream_refused` until the reviewed static configuration
is updated. Caller query values are never forwarded. Encoding and malformed
identity checks remain, with native contracts for management outage independence,
original JWT preservation, wrong prefix refusal and rename refusal.

Pinned Trino 484 uses Iceberg 1.12.0, whose table-load client always supplies
`snapshots=all` or `snapshots=refs`. On the load-table route only, the gateway
accepts those exact single query strings and normalizes both to its full-metadata
load. Full snapshots include referenced snapshots and keep canonical metadata
validation complete. No caller query reaches upstream; duplicates, encodings,
extra keys, other values and selectors on other routes are refused. Authorization,
classification, scope and expiry checks are identical for all three load forms.

The former Provider A management preflight and `CATALOG_MANAGEMENT_TOKEN_FILE`
are removed. Startup refuses if that environment variable is present, including
an empty value, before reading configuration, credentials or opening a listener.
The native contract requires both refusals and an unset-variable valid control.
The [profile-check mapping](evals/phase-d-d2-profile-checks.md)
documents the approved split, including which settings cannot be observed in a
credential response. Ledger `requested_duration=900` is the reviewed target, not
an observation of the STS request; issuance audit identifies
`requested_duration_basis=reviewed_profile_operator_check` and
`live_profile_checked=false`.

Operator usage (its token/config/certificate paths must never be mounted into
the gateway or engines):

```sh
python3 scripts/check-profile.py --config /etc/datopsis/profile-review.json \
  --token-file /run/operator/catalog-token --ca-file /etc/datopsis/catalog-ca.pem \
  --identity-file /run/operator/catalog-client.pem
```

The operator config has `management` (HTTPS origin) and `warehouses` keyed by
UUID; each binding contains `uuid`, `project`, `name` and the complete reviewed
`profile` object. The command issues only GETs for these exact warehouses,
verifies identity and exact profile equality, refuses redirects and exits
nonzero on drift, outage or malformed evidence. Its output contains only fixed
codes/counts. Run it in deployment automation and a separately scheduled service
with alerts on failure. Production operators choose/document the check cadence;
no <=5 s profile-drift detection guarantee is claimed. The gateway's R and
residual credential bound remain based on fresh authorization and actual
credential lifetime.

Known, authenticated catalog routes preserve a sanitized 404 for absent views,
tables or namespaces, with a fixed Iceberg error type and no upstream error
bytes/headers. This permits Trino's view-before-table probe without treating
absence as forbidden. No issuance is attempted for a 404, and refusal audit must
commit first. Unknown routes remain refused; config absence/rename still returns
a fixed audited refusal rather than an unbound prefix.

## Adversarial review fixes (owner decision 2026-11-30)

The [D2 adversarial review](evals/phase-d-d2-adversarial-review.md) findings G1-G4
and the issuance lock contention behind the 5/64 cache-on refusals are fixed. The
review's tests are unchanged and now pass.

**Location containment (G1).** A location is contained only if it is the canonical
root itself or a canonical path below it: exact lower-case `s3://` and root text,
no empty, `.` or `..` segments, no `%2e`/`%2f`/`%5c`/`%25` (any case), no
backslash or control characters. One trailing slash is tolerated. Every
location-shaped string (`scheme:/…`, any scheme or case) anywhere in the metadata
response is checked, not only known keys. The legacy `write.folder-storage.path`
and format-v1 `manifests` lists are explicit location fields. Any other value,
including `s3a://`, `S3://`, `file:` and `gs://`, keeps the table keyless.
Ordinary percent-encoded partition values (for example `%20`) remain valid.

**Verified-caller refusal audit (G2).** Once a token is verified, the request's
principal is recorded for the handler. Any later refusal not already audited is
appended as `catalog_request_refused` under that principal, with a 1 s bound and
no rate limit. This includes handler timeouts. Invalid-token refusals keep the
existing token bucket (burst 50, 20/s), which verified refusals never draw on.
If the audit write itself fails, the request is still refused and a fixed
`catalog_refusal_audit_failed` line is logged.

**Refusal codes (G3).** Each reachable step has a fixed code. These include
`catalog_reread_timeout`, `catalog_reread_unavailable`,
`catalog_identity_changed`, `live_membership_recheck`, `final_clock_evidence`,
`scope_changed`, `expired_before_release`, `authorization_state`,
`authorization_evaluation`, `issuance_ledger`, `unowned_warehouse`,
`table_uuid`, `table_root`, `classification_state`, `create_keyless` and
`system_clock`. A step context wins over a shared transport or clock cause
(`upstream_refused`, `upstream_oversized`, `clock_unhealthy`, …). Those shared
codes appear only when no step context exists. `issuance_failed` remains only
for an unmatched failure. No error text is copied.

**Clock evidence (G4).** The JWT header and claims are parsed with the
duplicate-key-rejecting parser before verification. A duplicate key at any
level (header, claims, `nodes`, one observation) refuses.

**Shorter issuance critical section.** Previously the final transaction held the
singleton `authz_state … FOR UPDATE` lock while loading and deserializing the
whole graph, re-running Cedar and re-verifying the clock signature. Every refusal
audit took the same lock. Lakekeeper authorizes each catalog call through serve
`/decide`, which needs that lock too, so the post-acquisition catalog re-read
queued behind the gateway's own final transactions.

The order is now:

1. Read graph and revision from one statement.
2. Decide and acquire the credential.
3. Re-read catalog metadata and compare UUID/root.
4. Re-check live groups.
5. Re-evaluate scope against the same graph with the fresh groups.
6. Read and verify the final clock evidence.

Only then does the gateway take the lock, and only with
`SELECT revision … FOR UPDATE`. Inside it, it checks that live authorization is
under 500 ms old, that the revision equals the acquisition revision, the clock
evidence validity at the current time, and token and credential expiry. It then
appends the ledger and issuance audit and commits. No network call, graph load,
Cedar evaluation or signature verification happens inside the lock.

Every policy, classification and restriction mutation updates that row, so its
revision increments. An unchanged revision therefore proves that the graph used
at acquisition is still current. Restrictions still serialize with issuance on
the same row:

- If issuance wins, its expiry is in the ledger before the restriction computes
  its drain.
- If the restriction wins, issuance refuses with `policy_changed`.

Audit still commits before credential bytes leave, and the R <= 5 s and
delivery-deadline checks are unchanged. Refusal audits append in their own
bounded transaction without the lock. The initial revision is now read
atomically with the graph (review O5), and the issuance audit records both clock
evidence IDs (O3).

Expected effect: the lock hold per issuance drops to one row lock, two inserts
and a commit, and refusals add no lock holds. Re-reads should no longer stack
behind gateway issuance transactions. Serve `/decide` still serializes on the
lock for its own audit, so the 1 s re-read timeout remains a bound under heavy
load. That case now refuses with `catalog_reread_timeout`. The 1/8/32 cache-on
and cache-off cells must be re-measured on both CPUs; no improvement is claimed
from mocks.

## Catalog path canonicalization (RFC 3986 section 2.3)

Before route matching, UUID/name checks or authorization, decode percent escapes
for ASCII unreserved bytes (`ALPHA`, `DIGIT`, `-`, `.`, `_`, `~`), once per path
segment, accepting either hex case. All existing route, identifier, dot-segment
and G1 containment checks then apply. Metadata lookup, authorization, credential
acquisition and final re-read use the same canonical path; upstream forwarding
uses that path as well. Sail's `%2D` warehouse UUID hyphens therefore become `-`.

Reserved/non-unreserved escapes (including `%2F`, `%5C`, `%25`, `%3F`, `%23`,
NUL, controls and non-UTF-8 bytes), malformed escapes and double encoding refuse
with `path_encoding_ambiguous`. The existing opaque Iceberg `%1F` namespace
separator remains accepted only in the namespace slot; it is never decoded.
Segments that canonicalize to `.` or `..` refuse with `path_segment_invalid`.
No second decoding occurs. Raw invalid characters still fail existing checks.
Query handling is unchanged: only the exact load selectors `snapshots=all` and
`snapshots=refs` are accepted outside config bootstrap; caller queries are never
forwarded. G1 metadata-location containment is unchanged and does not use this
request-path decoder.

The #19 diagnostic fixture formerly used `%74` as an ambiguous-encoding
negative. Since that is now a valid unreserved escape, its input is `%2F`;
its exact refusal status/body/audit assertions are unchanged. Legacy adversarial
suites remain unchanged.
