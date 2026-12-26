# Governance basics: first post-MVP authorization bundle

Status: proposed plan for owner review, 2026-11-29. Approval of the bundle is
recorded. Owner decisions 1-2 were answered on 2026-12-20; decisions 3-10 are
pending (paused for the architecture discussion). Implementation go remains separate.
This PR changes documentation only and branches from `main`. It neither merges
the MVP stack nor authorizes production rollout.

Scope: options **1 classification tags, 5 ABAC, 6 per-user row filters/column
masks, 8 expiring grants, 12 break-glass, 17 simulation/explanations** from
[lakehouse-integration's platform plan, section 8](https://github.com/datopsis/lakehouse-integration/blob/main/docs/AUTHZ-PLATFORM-PLAN.md#8-future-capabilities-owner-r1r11-complete-for-now-these-are-later-options).
Automatic classification, lineage, approval portals, delegated stewardship,
recertification campaigns, proof tooling and SIEM export are separate work.
Option 8 uses an operator-managed API here; the self-service approval workflow
(option 7) is not a prerequisite for that narrower capability.

Owner naming decision, 2026-12-24: **davit** is the new name of
`datopsis-authz`; move timing is not decided. Existing repository names and pinned
code links below remain historical references.

## 1. Evidence and implementation baseline

Read code at **`42276dd6ad2b6518960acf96a52d1e4f204f958a`**, the PR #12 head
including slice 4c fixes. The unmerged stack is #5 -> #7 -> #8 -> #9 -> #11 -> #12.
All code references below are pinned to that commit, not to this docs-only branch.

| Baseline source | Current behavior and extension point |
| --- | --- |
| [core and graph](https://github.com/datopsis/datopsis-authz/blob/42276dd6ad2b6518960acf96a52d1e4f204f958a/crates/authz-core/src/lib.rs) | `Store` has parents, grants, Trino bindings and per-principal regions. `Grant` has subject/resource/access only. Cedar policies are generated from grants with SHA-256 IDs; entity attributes are empty. `owner` currently includes row/unmask exceptions. |
| [Cedar schema](https://github.com/datopsis/datopsis-authz/blob/42276dd6ad2b6518960acf96a52d1e4f204f958a/policies/schema.json) | User/Group and catalog-resource entities; `Action::check` carries `context.operation`. No Column, classification or time attributes. |
| [serve and live lookup](https://github.com/datopsis/datopsis-authz/blob/42276dd6ad2b6518960acf96a52d1e4f204f958a/crates/authz-serve/src/main.rs) | `/decide`, `/permissions`, `/mutate`, `/snapshot`, `/sail/groups`; live Rauthy membership replaces asserted groups, bounded 250 ms cache, no stale-on-error fallback. Three separate service credentials. |
| [database](https://github.com/datopsis/datopsis-authz/blob/42276dd6ad2b6518960acf96a52d1e4f204f958a/crates/authz-serve/src/database.rs), [0001](https://github.com/datopsis/datopsis-authz/blob/42276dd6ad2b6518960acf96a52d1e4f204f958a/migrations/0001_catalog.sql), [0002](https://github.com/datopsis/datopsis-authz/blob/42276dd6ad2b6518960acf96a52d1e4f204f958a/migrations/0002_trino.sql) | Singleton JSONB `authz_state.graph`, locked for decisions/mutations; append-only `authz_audit` with result JSONB. Owner-only `migrate`; serve/gateway refuse owner or overprivileged runtime logins and execute no DDL. |
| [OPA adapter](https://github.com/datopsis/datopsis-authz/blob/42276dd6ad2b6518960acf96a52d1e4f204f958a/crates/authz-serve/src/opa.rs), [Trino contract](https://github.com/datopsis/datopsis-authz/blob/42276dd6ad2b6518960acf96a52d1e4f204f958a/docs/TRINO.md) | Stock Trino 484 allow/batch/rows/mask/batch_masks. Bounded region predicate and NULL mask already exist. SQL names are folded; unknown tables deny; obligations and audits commit before response. |
| [catalog adapter](https://github.com/datopsis/datopsis-authz/blob/42276dd6ad2b6518960acf96a52d1e4f204f958a/crates/lakekeeper-authz/src/lib.rs) | Catalog authorization and owner-checked grant API. Rename/drop authorization invalidates Trino bindings before catalog commit; failed operations may require an administrative rebind. |
| [gateway](https://github.com/datopsis/datopsis-authz/blob/42276dd6ad2b6518960acf96a52d1e4f204f958a/crates/authz-serve/src/gateway.rs), [Sail contract](https://github.com/datopsis/datopsis-authz/blob/42276dd6ad2b6518960acf96a52d1e4f204f958a/docs/SAIL.md) | Verified user admission and live team membership on every RPC, isolated Sail per team, team catalog identity. UserContext rewrite is not per-user engine authorization; plans are not inspected. |
| [slice 4c review and fix status](https://github.com/datopsis/datopsis-authz/blob/42276dd6ad2b6518960acf96a52d1e4f204f958a/docs/evals/slice-4c-adversarial-review.md) | F1-F6 and O1-O5 are fixed in code; retain their unchanged required-secure-behavior tests. `token-broker` remains unsupported and refuses startup. |

Existing evidence is not new-feature qualification. In
[PR #12's run 46172010135](https://github.com/datopsis/datopsis-authz/actions/runs/46172010135),
both native architectures passed the unchanged C1-C8, adversarial unit/image/
serve-harness/runtime steps (the serve harness reports 20 passed on each). Both native jobs nevertheless **failed**
the Lakekeeper image and shipped-RustSec gates; lint and aggregate test also
failed. Logs include thrift CVE-2026-82458 and fixable quick-xml/parquet/SQLite
advisories. No exemption or rerun of those unchanged checks is proposed.
The separate integration [T13 run 46118625205](https://github.com/datopsis/lakehouse-integration/actions/runs/46118625205)
is MVP evidence, not governance or Phase D qualification. Phase D also records
[a newer T13 run 46254963569](https://github.com/datopsis/lakehouse-integration/actions/runs/46254963569)
as amd64 failed / arm64 passed; diagnose that baseline independently before
implementation acceptance, without treating historical T13 evidence as current green.

## 2. Shared security contract and Phase D boundary

Fine-grained controls hold only in an enforcing engine. **Any tagged table
(including inherited namespace or column tags), row-filtered table or masked
table gets no direct storage credentials.** This conservative rule applies even
to a user with an unmask exception or an emergency grant. A tag never implicitly
grants access. Untagged must be an explicitly known state, not a missing record.

Align with the parallel
[Phase D plan at `912c3d0`](https://github.com/datopsis/lakehouse-integration/blob/912c3d028742dc7eac1accd1f9d215d694988e82/docs/PHASE-D-PLAN.md)
([integration PR #29](https://github.com/datopsis/lakehouse-integration/pull/29),
unmerged at planning time). Phase D owns STS, credential lifetime/refresh, vending identities,
static-key removal and storage qualification. This plan supplies only the
versioned authorization contract it consumes:

- A trusted lookup by catalog table UUID returns decision ID, graph/policy/schema
  revision, catalog schema fingerprint, `requires_enforcing_engine`, reason
  codes, and authorized engine capability. Unknown/stale/unresolved returns deny.
  Clients cannot assert either engine trust or that the table is unrestricted.
- Direct PyIceberg, current Sail, generic catalog clients and credential-refresh
  paths deny governed-table credential requests, including via aliases/views,
  metadata tables, manifests and alternate credential endpoints. A catalog read
  permit alone is never a vending permit.
- Trino may obtain engine-internal scoped credentials only through the trusted
  enforcing-engine path qualified by Phase D. End users cannot select that path,
  obtain its credentials or impersonate its identity. If the pinned catalog hook
  cannot distinguish it safely, governed-table reads remain unavailable; no
  broad-credential fallback. This is an integration gate, not an assumed MVP API.
- Newly applying a restriction cannot retract an already issued STS credential
  or erase fetched data. Phase D must supply its residual lifetime bound. Before
  activation, stop affected new vending/admissions, drain or terminate affected
  queries, clear unsafe engine caches, and wait out previously issued credentials
  using that bound (or a qualified revocation mechanism). If that cannot be
  established, keep the table quarantined. Removing static keys and qualifying
  this transition are prerequisites to claiming end-to-end governance.

Catalog metadata APIs authorize discovery separately from data. Deny unsafe
metadata/file-location exposure to direct clients for governed tables; any
engine-only metadata access uses the trusted identity path. Views with unknown
or untrusted source mappings deny; this bundle does not build lineage inference.
Writes, DDL, CTAS, export procedures and alternate connectors remain denied on
the governed Trino path until separately qualified for tag propagation and egress.

Each decision uses one locked graph revision, one validated policy/schema
revision and one resolved attribute snapshot. Trino decision caching stays off.
OPA requests for a query arrive separately: no claim that the current protocol
pins one snapshot across all callbacks. The engine qualification slice must test
changes between allow/rows/masks, including batches; a restrictive transition
uses quarantine/drain before publication if no query-level pin is available.
Never let an absent/mismatched obligation become an unrestricted successful read.
Database, IdP, schema, binding, policy evaluation or audit failure denies. A
malformed restriction must deny the affected resource, never be skipped like an
unrepresentable permit-only legacy grant.

## 3. Common data model, migration and API rules

Keep the singleton JSONB graph for this bundle; avoid a simultaneous relational
rewrite. Proposed graph format v2 adds a monotonic revision, explicit format
version and bounded typed maps for classifications, subject attributes, column
bindings, obligations, grants and emergency records. Catalog UUIDs identify
resources; Iceberg field IDs plus table UUID identify columns. Names are display
and engine-binding data only. Use typed Cedar UIDs and validated identifiers;
retain the 1024-byte/control-character defenses and Trino name folding.

Proposed Cedar additions: `Column` parented to `Table`; `tags: Set<String>` on
namespace/table/column; typed optional User attributes (`department`, `region`,
`clearance`, `projects`) with explicit presence checks. Required request context
adds trusted `now_epoch_ms`, engine capability, graph revision and attribute
revision. Cedar `Long` uses checked epoch-millisecond conversion, not string time
comparison. Time and engine identity come from serve and authenticated service
configuration, never from client JSON. Grant policies carry their own validity
conditions; an EmergencyGrant entity may record scope/expiry/review identity,
but membership in it alone never grants authority. Schema validation is strict.

Planned owner-run migrations after 0002 (names provisional):

1. **0003 governance state**: add graph format/revision and v2 maps; deterministically
   backfill existing grants with stable IDs and explicit legacy-permanent status;
   preserve original grant policy IDs or retain an auditable old-to-new mapping.
   Missing tag entries become `unclassified/pending`, not unrestricted. Migrate
   existing region/binding values into typed records without dropping restrictions.
2. **0004 audit context**: add versioned event context (or constrained use of
   `result`), correlation/decision IDs and mutation outcomes. Old audit rows remain
   unchanged; no backfilled invented actors, reasons or human review sign-offs.
3. **0005 emergency outbox/reviews**: owner-owned append-only emergency events and
   review records, plus an alert-delivery outbox with bounded retry state. Unique
   idempotency keys prevent duplicate emergency grants/alerts.

All migrations run under the existing advisory transaction lock with the owner
login and are repeatable. Validate the whole graph before committing; bad source
records block migration with a repair report, without resetting grants. Old
runtime binaries must refuse v2 state before rollout; upgrade all readers before
activation. Downgrade to a binary that ignores restrictions is forbidden; restore
only a compatible backup while admissions stay closed. Back up and rehearse
migration/restart in isolated CI, never mutate a live database for this work.

Runtime privileges remain SELECT/UPDATE on state and SELECT/INSERT on audit,
without ownership, schema CREATE, TRIGGER or audit UPDATE/DELETE/TRUNCATE.
Extend startup checks to every new table, sequence and inherited role privilege.
Emergency review events allow runtime INSERT/SELECT only. Outbox delivery uses
a distinct limited dispatcher login with only required delivery-state updates;
it cannot change grants or audit. No owner credential mounts into serve/gateway.

APIs below are proposed contracts, not implemented routes. Retain existing
credential separation; catalog-facing changes go through authenticated adapters
which derive the actor, then resource-scoped Cedar management checks. New
privileged capabilities must not be bestowed on the gateway or Trino key.
Raw `/mutate` stays private administrative provisioning, validates all invariants
and emits mutation audit; it is not a bypass of emergency or expiry constraints.
Use expected graph revision, bounded request sizes/batches and idempotency keys;
conflicts reject, rather than overwrite concurrent changes. Validate nonempty
IDs before every removal, but preserve deletion of legacy malformed records.

Every accepted mutation and its audit commit atomically. Audit denied management
attempts and invalid changes with safe reason codes. Decision audit commits before
response, retaining exact OPA results under restricted audit access. Add actor vs
subject, event type, old/new revision, stable grant/policy IDs, source freshness,
expiry, engine capability and correlation ID. No tokens, credentials, full JWTs
or unbounded arbitrary attribute payloads. Restricted reason text can contain
incident information; enforce length bounds and access controls.

## 4. Feature designs

### 4.1 Classification tags (option 1)

**Model (owner decision 2, 2026-12-20):** classification is configurable.
The platform admin sets the tag vocabulary, inheritance rules and untagged
default. The shipped default is blocked/pending; switching to `open` is an
explicit, logged admin action and produces a startup warning. An explicitly
configured open untagged default does not disable the governed-table engine rule
or turn unknown/stale schema or invalid policy state into an allow.
Team/namespace owners may tighten within the admin floor, never loosen it.
Tags and settings live in the authz store; there is no separate tag service or
Atlas+Ranger-style tag-sync. Assignment records retain actor, reason and revision.
Manual labeling only; correctness of labels remains an owner responsibility.

**API/audit:** CLI plus admin API first; a web UI is a later separate project.
Classification management is separate from data read and grant ownership, with
explicit delegation constrained by the admin floor. Every tag, setting and
delegation change writes who, when, old value, new value and reason to the existing
append-only audit table; external export comes later. Retain expected revisions
and mandatory reasons. Tag reads require metadata authorization. No end-user
Iceberg property or client field can set authoritative tags. A catalog schema
change invalidates column qualification until trusted field-ID bindings and types
are refreshed; drop/recreate or rename cannot transfer permission to a different
UUID/field ID.

**Enforcement:** catalog enforces metadata visibility and Phase D eligibility;
Trino checks tag policies on table and selected columns and applies required
obligations; Sail gateway continues team admission but its team catalog identity
is denied tagged tables, regardless of user/team membership. Tags with no defined
policy deny data access pending configuration, never act as decorative labels.
The schema and JSONB changes are in 0003; mutations/audits use 0004.

### 4.2 ABAC and authoritative attribute sources (option 5)

**Model:** allowlisted typed fields, provenance, source revision and fetched time.
Rauthy verified `iss/sub/aud/exp` identify the subject/session. Token `groups`,
Trino groups and request-supplied attributes do not authorize. Groups retain the
decided live lookup with a bounded ~250 ms monotonic cache and fail closed.
For mutable department/region/clearance/projects, recommend a trusted
administratively maintained attribute map in the relationship store initially;
updates share the graph lock/revision and are immediately visible to subsequent
decisions. Reuse the durable region map via explicit migration.

A Rauthy live-attribute adapter is optional only after its pinned API fields,
permissions and update semantics are qualified. If adopted, resolve groups and
attributes from the same validated enabled-user response where possible; cache
that snapshot at most 250 ms from fetch start, not completion, bounded by source
freshness, and never use stale data after lookup failure. A separate directory
needs a version/freshness contract and coordinator approval. No HR SDK or sync
job is implied. Display-only JWT claims must never substitute for absent live
attributes. Device trust is excluded until there is an authenticated,
request-bound attestation source; a self-asserted boolean is not sufficient.

**API/audit:** typed set/remove subject attributes require a separate
`manage_attributes` permission, mandatory reason and expected revision. Subjects
cannot elevate their own attributes; data owners cannot edit principal clearance.
Record field names, provenance and revision, minimizing values in broadly visible
logs. Missing/wrong-typed required values deny the rule; no default clearance or
cross-tenant fallback. Explicitly allowlisted machine identities get only their
own configured attributes, never the end user's or a blanket IdP bypass.

**Enforcement:** the same Cedar conditions apply at catalog and Trino; row
attributes feed trusted templates. Sail admission may evaluate user attributes
but cannot transmit per-user data authority to its shared engine. Tables requiring
per-user ABAC deny Sail/team-machine access; uniformly authorized ungoverned team
tables retain existing behavior. A group or attribute change affects fresh
checks, not already returned data or running queries. Source outage denies and
audits; it never falls back to JWT authorization. Changes use 0003/0004.

### 4.3 Per-user row filters and column masks (option 6)

**Model:** extend the existing single region/sensitive-column binding into typed,
bounded rule records keyed by table UUID/field ID, schema fingerprint, policy ID
and version. Start with equality/set-membership predicates from trusted typed
subject attributes, and type-compatible NULL masks. No arbitrary SQL, hash mask,
UDF or parser dependency in the first slice. Multiple restrictions combine by
AND; conflicting masks choose the defined more restrictive result or deny if
incomparable. Missing attributes produce deny/FALSE, never an omitted filter.
Missing column rules or invalid output types deny before executing a query.

Table read is required independently of row/unmask exceptions. Recommend explicit
scoped `unrestricted_rows`/`unmask` permissions; governance administration and
`owner` must not silently bypass restrictions. Migration must identify existing
owner-based exceptions and require an explicit owner disposition before governed
activation. Exception grants themselves support expiry and full audit.

**API/audit:** resource-scoped obligation put/remove and exception grant operations
require distinct permissions, expected revision, mandatory reason and catalog
schema verification. Audit rule IDs, resolved revisions, exception IDs and exact
engine result (restricted audit only). Client SQL or user attribute text is never
concatenated as an expression. Quote identifiers/literals through bounded typed
generation; case folding preserves F5. Unknown columns/schema drift quarantine.

**Enforcement:** Trino OPA allow/batch plus rows/mask/batch_masks all use the same
core evaluator. Preserve FALSE/NULL for unreadable/unknown targets, and final
SELECT denial. NULL/empty OPA replies cannot mean success when an obligation was
required. Test scalar/batch parity, metadata, stats, predicates, joins, aliases,
views, prepared statements, cached plans, `$files`/snapshots and function escape
paths against the pinned engine. Catalog gates direct access; it does not claim
to filter Parquet. Current Sail has no row/mask enforcement: deny these tables
at the catalog/vending path and deny any claimed supported-engine capability.
No gateway SQL/plan rewriting. All changes use 0003/0004.

### 4.4 Time-bound/expiring grants (option 8)

**Model:** stable grant ID, subject/resource/access, issuer, created time,
`not_before`, exclusive `expires_at`, reason and status. Cedar generated permits
include trusted time bounds; expired grants remain recorded but cannot permit.
Recommend all new non-legacy grants require expiry (default 8 h, maximum 7 d,
owner decisions below). Permanent bootstrap/service grants require a separate
explicit administrative capability and audit. Ordinary owners cannot mint
permanent access or outlive their own delegated authority. Revoke by ID is
idempotent; renewal creates a new audited version, never edits past audit.

**Clock:** use PostgreSQL UTC `clock_timestamp()` as decision-time authority,
read after acquiring the graph lock, checked again before committing a permit
response. Do not use transaction-start `now()` for a queued request. Recommend
monitored clock error <=1 s; deny temporal permits when clock health is unknown,
a rollback is detected or skew exceeds the bound. Persist a last-seen bound to
detect backward steps across restart; require healthy synchronization before
reopening, rather than trusting a cleanup timer. Use a monotonic deadline inside
each request and reject grants within the uncertainty margin of expiry. Define
the promised boundary as no new permit committed at/after expiry; network-delayed
responses and active queries are separate limits. Recheck after slow body upload,
lock waits, live lookup and audit work. No positive cache can exceed grant expiry.

**API/audit:** extend grant creation/list/revoke through the adapter and
`/permissions`, with mandatory bounded reason, explicit UTC times and validation
of interval, scope and issuer authority. List expired separately without deleting
them. Audit issuance, renewal, rejection, use and revocation with expiry and grant
IDs; distinguish `expired_grant`, default deny and dependency failure. A cleanup
job may reduce graph size but expiry must hold with cleanup stopped.

**Enforcement:** catalog and every Trino OPA subdecision evaluate expiry. Gateway
rechecks expiring admission authority per RPC; team data grants expire at catalog
checks. Do not promise cancellation of already running Sail/Trino work, purge of
cached data or revocation of issued STS keys. Strict active-query cutoff needs a
separately qualified engine cancellation/session-isolation mechanism; per-user
expiring data authority cannot use shared Sail. Phase D owns credential expiry
and must cap issuance by remaining authorized lifetime plus its skew rules. Its
current proposal uses the 900 s qualified minimum: if remaining authority cannot
cover that lifetime and uncertainty, deny issuance rather than extend the grant
or assume shorter STS sessions work. This does not constrain engine-internal
credentials by an individual user grant: the trusted engine must independently
enforce that user's expiry on fresh checks.
Schema/backfill use 0003; audit uses 0004.

### 4.5 Break-glass access (option 12)

**Model:** a special expiring grant with incident ID, nonempty reason, requester,
authorized activator, exact subject/table/actions, start/expiry, review due time
and lifecycle events. Recommend dedicated live emergency-operator eligibility,
recent strong Rauthy authentication (proposed maximum age 5 min), maximum 15 min
TTL, no wildcard, inheritance, delegation, automatic renewal or group-subject
emergency grant. If the pinned identity path cannot verify authentication strength
and age, activation remains disabled pending qualification; no client assertion.

Emergency access is an additional explicit scoped permit subject to normal
forbids and obligations. It cannot disable tags, remove masks, broaden rows,
change policy, vend governed-table credentials, turn off audit or skip live
identity checks. A distinct exceptional unmask authorization, if ever approved,
is outside this default and still requires the enforcing engine. Ordinary grants
cannot set the emergency flag or impersonate an activator.

**API/audit/alert:** proposed activate/revoke/review operations require dedicated
permissions, idempotency key and expected revision. Activation atomically writes
the grant, immutable event/audit and alert-outbox record before access can become
usable. Recommend a configured HTTPS incident webhook, verified TLS, no redirects,
protected secret files and allowlisted destination, not email/Slack integration.
Require receiver acknowledgement before activation becomes usable; timeout or
missing alert config leaves the grant pending/inactive and audited. Idempotent
retry cannot restart its expiry. Recheck expiry/revocation on acknowledgement.
Outbox retries with bounded backoff and dead-letter alerts are required, not
silent best effort; revocations and failed attempts also generate events. No
external message or hook is sent by this planning PR.

Record every emergency use by grant/incident/decision ID, then explicit revoke or
expiry; do not depend on a timer for denial. Review due within 24 h, by a different
authorized reviewer, with outcome and follow-up recorded append-only; overdue
reviews alert and block further activation for that requester until resolved.
Delivery/review workers never own grants/audit tables. 0003 holds grant state;
0004/0005 hold audit/outbox/reviews under the login split above.

**Enforcement:** catalog and Trino evaluate scoped emergency permits, expiry and
unchanged obligations on every check. Sail permits no emergency per-user data
elevation on a shared engine; even emergency admission cannot override governed
table denial. Fail closed on IdP/clock/database/audit/required activation-alert
failure. Alert receiver acknowledgement is evidence of delivery, not evidence a
human has read it; operating the on-call response remains an owner obligation.

### 4.6 Policy simulation and explanations (option 17)

**Model:** separate live decision ID from simulation ID. Simulation captures
candidate policy/schema digest, base graph revision, engine, bounded hypothetical
attribute/grant/tag changes and explicit test time. Execute the same pure core
evaluator and obligation compiler against an isolated in-memory snapshot. Persist
only a restricted simulation audit envelope, not candidate grants or live state.
No credential-vending call, catalog mutation, query execution or policy activation.

**API:** proposed private `POST /simulate` is restricted to policy administrators
with scoped snapshot access. Require base revision/digest, limits and a fixture
or authorized resource set; reject stale input, malformed schema, excess work or
unavailable sources. Allow explicit hypothetical groups/time/attributes only in
this route; production `/decide` continues ignoring such assertions. Report
baseline/candidate decisions, obligations, deciding IDs, source freshness and
errors, always labeled hypothetical and non-authorizing. Offline fixtures can
use synthetic identities; production snapshots require live authorization and
must not expose another user's attributes. Simulation service identity cannot
activate a bundle. Extend the existing `policy` role rather than adding another
policy engine; the MVP role does not yet provide this what-if service.

**Denials/explanations:** retain exact Cedar deciding-policy IDs internally with
audit/graph/schema revisions. Explicit forbids have deciding IDs; implicit deny
may have none. Report a separate synthetic reason such as `no_matching_permit`
or `expired_grant`, never invent a Cedar deciding permit. Stable opaque policy
IDs replace names that encode subject, table or classification.

A proposed self-explanation endpoint uses a verified caller identity and an opaque
owned decision ID; no arbitrary principal/resource probing. Trusted adapters may
return a safe denial code, correlation ID and public deciding-policy IDs only
where the caller has metadata visibility and each ID is classified as safe.
For hidden resources, return the same generic denied/not-found shape without
protected policy IDs, existence, tags, field names, attributes, SQL expressions,
matching-rule trace or grant inventory. Full IDs/explanations are available only
to separately authorized scoped policy administrators, with audited access.
Do not expose the native service key or raw `/snapshot` to make this work.
Trino OPA wire shapes remain compatible; use a correlated diagnostic surface
rather than adding fields the plugin interprets as policy results. Unknown or
another user's decision ID gives the same generic refusal.

**Enforcement/audit:** catalog, Trino and gateway attach correlation IDs and safe
reason mapping to their own denials; the explanation response conveys no access.
Gateway can explain admission, not an imagined per-user Sail query decision.
Simulation and explanation failures never fall back to an allow or activate a
candidate. Audit requester, authorized scope, candidate digest, base revision and
outcome; restrict detailed results and rate-limit probing. Schema/model uses
0003/0004, no new live grant tables.

## 5. Acceptance: required secure behavior

These are proposed tests, not implemented tests or claimed passes. Run identical
assertions natively on amd64 and arm64 in existing Actions jobs, preserving
C1-C8 and every slice 4c assertion first. Missing prerequisites are **BLOCKED**,
never PASS. Inject destructive/error cases only against disposable fixtures or
mock APIs. Keep empty/missing-ID removal rejection and legacy-removal recovery.

| ID | Required behavior and negative cases | Extends |
| --- | --- | --- |
| G1 tags | Namespace/table/column tags restrict the intended UUID/field IDs; admin-configured inheritance and untagged defaults apply; team/namespace owners can tighten but never loosen the admin floor; shipped untagged state is blocked/pending, opening requires an explicit audited admin change and startup warning; tag/setting/delegation changes record who/when/old/new/reason; unknown tag, missing classification, stale schema, rename/drop/recreate, forged catalog properties and unbound aliases deny; tagging a table cannot leave a valid direct-read route. | C1/C2/C6/C7; F2/F5 |
| G2 ABAC | Matching live attributes allow only intended resources; old JWT/group assertions and self-elevated claims grant nothing; removed group/changed clearance denies fresh access within the measured live-source bound (cache <=250 ms, C4 outer bound <=30 s); missing/type-confused/disabled/mismatched/redirected/5xx sources deny without stale fallback; unrelated grants remain usable after a malformed permit record. | C3/C4/C7; F1/F6, O1/O5 |
| G3 rows/masks | Two users with distinct regions see exact disjoint row IDs and required masked values on scalar/batch endpoints; read is required in addition to exception grants; quote/case/Unicode tricks, NULL/missing attributes, schema/type drift and conflicting rules cannot reveal rows/columns. No omitted batch index unmasks a required column. | C1/C2/C5/C7; F5 |
| G4 engine boundary | PyIceberg, Sail (including a team member with Trino access), direct credential refresh, aliases/views and alternate endpoints receive no governed-table credentials; only qualified Trino gets engine-internal scope. Test direct object-path attempts without static keys in Phase D; pending qualification blocks governance activation. | C5/C6/C7; Phase D contract |
| G5 expiry | Exact not-before/expiry boundaries, skew margin, clock rollback/restart, lock/audit delay, reuse of a connection and disabled cleanup never yield a new expired permit. Renew/revoke races cannot resurrect a grant; nonempty reason and TTL bounds are enforced. Validate catalog, every OPA path and gateway RPC. Record that preexisting queries/data/credentials have separate limits. | C4/C7/C8; O4 |
| G6 emergency | Ineligible/weak-or-old-auth callers, blank reason/incident, oversized TTL, wildcard/group scope, replay, self-review, ordinary owner and gateway/Trino keys cannot activate emergency access. Alert outage keeps activation inactive; retry does not extend TTL. Allowed emergency reads remain masked/filtered; expiry/revoke/overdue review deny as specified, with durable use/review/alert events. | C4/C6/C7/C8; F3/F4 |
| G7 simulate/explain | What-if output matches the live evaluator on identical fixtures while graph/grants/credentials remain unchanged. Hypothetical identity/time cannot reach production decisions. Unknown-vs-hidden resource and own-vs-other-user decision probes reveal no protected data or IDs; authorized admins receive exact deciding IDs, implicit denies have no invented Cedar ID, and every access is audited. | C1/C2/C7; metadata/predicate oracles |
| G8 migration/audit | Repeat owner migration/restart retains grants, restrictive defaults, stable ID mapping and old audit rows. Runtime/gateway/dispatcher cannot own, rewrite or truncate audit/review data, run DDL or administer grants outside their role. Audit failure withholds allow and rolls back mutation/activation; malformed v2 or an old binary refuses startup. | C8; F3/F4 |
| G9 transitions | Change tags/attributes/obligations/expiry between OPA allow/rows/masks and during upload/queued requests; no unrestricted result escapes. Activation waits out issued credential lifetime and drains prior query/cached state, or quarantines. Service/IdP/clock/audit recovery restores restrictions without regranting. | C4/C6/C7; slice 4c races/outages |

For G3/G7 include SHOW, information_schema, statistics, EXPLAIN, predicate oracles,
joins/views, cached/prepared plans, hidden Iceberg metadata tables, procedures,
impersonation, other catalogs and DDL/CTAS/export denial. Keep Sail slow-reader
PING/backpressure and cross-team/session assertions unchanged. Extend the existing
slice 4c core/OPA/gateway adversarial modules, serve harness and runtime suite at
[the pinned review paths](https://github.com/datopsis/datopsis-authz/tree/42276dd6ad2b6518960acf96a52d1e4f204f958a/crates/authz-serve/src/adversarial)
and [evaluation/s4c](https://github.com/datopsis/datopsis-authz/blob/42276dd6ad2b6518960acf96a52d1e4f204f958a/evaluation/s4c/run.py).

C3 remains the documented direct-claim adaptation: authenticated Rauthy identity
plus live membership replaces OpenFGA membership synchronization; a stale JWT
claim alone never preserves revoked membership. Report measured source/cache and
end-to-end denial latency separately; ~250 ms cache is not a promise to stop an
active query within 250 ms.

## 6. Slices, dependencies and CI budget

Estimates are engineering days for implementation and review, excluding owner
waits/upstream fixes; S=1-2, M=3-5, L=6-10 days. CI costs are planning ranges,
not measurements. No implementation starts until the owner's go; check in after
each slice. Each implementation PR must retain existing required check names,
MSRV/toolchain, native architectures, locks/provenance and security gates.

| Slice | Size | Depends on | Deliverable / acceptance | Incremental Actions cost estimate |
| --- | --- | --- | --- | --- |
| GB0 contracts/migrations | M, 3-5 d | Owner decisions 1-4; MVP stack integration | v2 schema/migrations, revisions, mutation audit, old-reader refusal, Phase D interface fixtures; G8/G9 | Lightweight +2-5 min; native fixture +3-8 min per arch |
| GB1 tags + ABAC | M, 4-5 d | GB0, authoritative catalog field IDs | Typed tags/attributes and management checks, quarantined activation; G1/G2 | Native +5-10 min per arch; no new scanner |
| GB2 expiry | M, 3-4 d | GB0, clock-health contract | Temporal grants and legacy disposition; G5 plus exception-expiry fixtures | Unit +1-3 min; native +3-6 min per arch with injected clocks |
| GB3 Trino governance | L, 6-10 d | GB1/GB2, qualified Phase D engine boundary before activation | Bounded multi-rule obligations, explicit exceptions, catalog denial/Sail exclusion; G3/G4/G9 | Native +8-15 min per arch; reuse current stock Trino fixture |
| GB4 emergency | M, 4-5 d | GB2/GB3, verified recent strong auth and configured mockable alert hook | Activation/outbox/review lifecycle; G6/G8 | Native +4-8 min per arch; mock TLS webhook, no live notifications |
| GB5 simulate/explain | M, 3-5 d | GB1/GB2/GB3; final policy IDs | Isolated what-if and redacted self/admin diagnostics; G7 | Unit +2-4 min; native +3-6 min per arch |
| GB6 qualification/docs | M, 3-5 d | All above and Phase D storage gates | All G1-G9 + unchanged C1-C8/4c and whole-stack evidence; operator runbook/diagrams | Added T13 assertions +8-15 min per arch on nightly/on-demand only |

Approximate total 26-39 engineering days with sequential security review; GB2 can
follow GB0 independently of GB1. GB5 does not depend on emergency activation.
Sail per-user engine enforcement is deliberately a future project, not an
unestimated dependency smuggled into GB3.

The sampled MVP run used roughly 66 min amd64 and 78 min arm64 for native jobs
(heavy image builds/scans included); these are elapsed job times, not marginal
governance-test costs or a green-build baseline. Reuse immutable native images
only where lock/toolchain/source identity matches. New Rust code still needs its
normal build/security gates; no docs-only image rebuild or unchanged expensive
rerun. Budget at most about 26-53 added native minutes per arch across all new
fixtures, then measure and consolidate reuse after each slice; repeated full
builds per implementation PR can dominate that cost.

Local checks stay lightweight: LF, YAML safe_load, lint/unit, cargo check/clippy
as appropriate. Container/image builds, downloads/unpacking of image artifacts,
Trivy/Grype/Syft, runtime and architecture validation run only in existing PR
Actions jobs. Read logs/artifacts, with at most one checks watcher. Required
Integration keeps C1-C8; whole-stack T13 stays nightly/on-demand, never PR.
Missing coverage stays BLOCKED; reuse checks before proposing new workflows.
If implementation touches artifact acquisition, apply the standing retry rule:
up to 3 attempts/backoff for connection/timeouts/429/5xx only, size and SHA-256
verification on every attempt, mocked-network unit tests, no mirror. This docs
PR changes no downloader, workflows, code, dependencies or locks.

## 7. Risks, dependencies and cross-repository follow-ups

Owner architecture decision, 2026-12-24: the end-state engine is our own
**DataFusion service**. Decision 1's Trino-only governed-read scope will be
revisited when that engine exists and proves it enforces tags, row filters and
masks. This is a future qualification dependency, not permission to route governed
reads through an unqualified engine. The architecture discussion pauses decisions
3-10; it does not authorize implementation or decide the davit move timing.

- **Storage bypass/transition window:** Phase D controls qualification and key
  removal. Outstanding credentials and cached/running queries prevent immediate
  retrospective revocation. Gate activation on its measured bound and quarantine.
- **Sail shared identity:** per-user filters, ABAC elevation and emergency data
  authority cannot safely ride a team credential. Deny affected tables; do not
  infer enforcement from JWT admission or plan inspection.
- **Catalog/schema drift:** authoritative field-ID/type lookup and revision
  binding must be proved against pinned Lakekeeper/Iceberg APIs. Unknown schema
  or view sources block rather than guessing by SQL spelling.
- **Clock, availability, consistency:** temporal access needs monitored UTC;
  live IdP and durable audit are availability dependencies. The singleton graph
  serializes requests; bound new snapshot/rule sizes and measure contention,
  without replacing the store architecture in this bundle.
- **Policy semantics:** changing owner exemptions can remove access; produce a
  migration inventory for owner disposition, never silently broaden grants.
  Stable policy IDs and public-safe ID mappings require versioned migration.
- **Metadata/diagnostics leak:** deny detail is itself protected information.
  Redaction, query-oracle tests and scoped admin snapshot access block release.
- **Alert operations:** acknowledged webhook delivery is required for activation;
  receiver downtime denies new emergency access. Protect reason/incident text,
  secrets and destination configuration. Review enforcement needs an operator.
- **New dependencies:** baseline Cedar/sqlx/reqwest/serde/sha2 should suffice;
  no new crate/service is approved by this plan. A clock-health source, external
  incident receiver and delivery worker are proposed operational dependencies.
  Rauthy strong-auth claims/live attributes require qualification; HR/directory,
  SQL parser, hash/tokenization library, new policy tooling or new SDK would need
  **coordinator approval** before adding any dependency. Prefer bounded templates,
  NULL masks and existing TLS client. No new dependency is installed in this PR.
- **Merge/release:** implementation rebases onto the merged MVP or uses explicitly
  coordinator-approved immutable test pins; never call the current security-red
  branches production-ready. Preserve the upstream wait decisions and all gates.

Follow-up changes belong in their own repos after design approval: datopsis-authz
(core/schema/migrations/serve/adapter/OPA/gateway diagnostics); lakehouse-integration
(fixtures, integration contract and runbook); trino-ubi (only if qualified config
needs change); lakekeeper-ubi (adapter packaging); Phase D owning repos for
credential behavior. No Sail fork, SeaweedFS redesign or token-broker implementation
is part of this bundle. No upstream filings are authorized.

**Required architecture-doc follow-up:** in an immediate lakehouse-integration
docs PR, update `docs/diagrams/lakehouse-authorization-architecture.svg` (or its
current equivalent) and the Phase D target diagram to show typed attribute/tag
sources, governed-table/no-direct-vending gate, enforcing Trino vs denied Sail/
PyIceberg path, owner migration/runtime logins, simulation isolation and emergency
outbox/receiver. Validate there with its existing diagram check; link both plans
from the platform plan/roadmap. This is explicitly outstanding in this authz-only
PR; no cross-repository architecture validation is claimed.

## 8. OWNER DECISIONS

Decisions 1-2 were answered by the owner on **2026-12-20**. Decisions 3-10
are **pending (paused for the architecture discussion)**; their recommendations
remain proposals. Implementation go remains a separate decision.

1. **Engine scope and rollout — decided 2026-12-20:** governed reads (tags,
   row filters and masks) are Trino-only until another engine proves it enforces
   them; Sail/direct clients are refused. Revisit this decision when our own
   DataFusion service exists and qualifies, per the 2026-12-24 architecture
   decision. Phase D's engine-identity/static-key-removal and safe-transition
   prerequisites still apply.
2. **Classification authority/defaults — decided 2026-12-20:** classification is
   **CONFIGURABLE**. The platform admin sets the tag vocabulary, inheritance and
   untagged default. It ships blocked/pending; switching to `open` is an explicit,
   logged admin action with a startup warning. Team/namespace owners may
   **TIGHTEN** within the admin floor, never loosen. Tags live in the authz store,
   with no separate tag service (unlike Atlas+Ranger tag-sync). Every tag, setting
   and delegation change is written to the existing append-only audit table:
   who, when, old, new and reason. External export comes later. Admin UX is CLI
   plus admin API first; a web UI is a later separate project.
3. **ABAC sources — pending (paused for the architecture discussion):** recommend live Rauthy groups with existing 250 ms fail-closed
   behavior plus administratively maintained typed region/department/clearance/
   project attributes in the graph first. Defer HR/device trust; qualify Rauthy
   live attribute fields separately if desired. No token-claim fallback.
4. **Store/migration and legacy grants — pending (paused for the architecture discussion):** recommend versioned JSONB graph, owner-only
   migrations and strict old-reader refusal. Inventory existing permanent grants
   and owner row/unmask exceptions; keep legacy records explicit until the owner
   selects conversion/revocation, with no implicit governed-table exemption.
5. **Expiry policy and time — pending (paused for the architecture discussion):** recommend 8 h default/7 d maximum for new ordinary
   grants, mandatory reason, exclusive expiry, PostgreSQL decision clock with
   <=1 s monitored uncertainty and conservative denial. Permanent machine/bootstrap
   grants require explicit admin capability. Scope the guarantee to fresh permits;
   stricter running-query cutoff needs separate engine work and approval.
6. **Rows/masks/exceptions — pending (paused for the architecture discussion):** recommend bounded typed predicates and NULL masks,
   AND composition, explicit scoped expiring unmask/unrestricted-row grants,
   and no implicit owner bypass. Defer arbitrary SQL, hashing and parser dependencies.
7. **Emergency authority/authentication — pending (paused for the architecture discussion):** recommend a dedicated live emergency
   role, verified recent strong auth <=5 min, exact user/table/actions and <=15 min
   TTL, no delegation/renewal, mandatory incident/reason. Preserve masks, rows,
   storage restrictions and forbids. Do not add a general unrestricted superuser.
8. **Emergency delivery/review operations — pending (paused for the architecture discussion):** recommend a configured verified-TLS
   incident webhook with acknowledged delivery before activation, durable outbox,
   separate dispatcher login, independent review within 24 h and overdue-review
   activation block. Owner must select the operational receiver/on-call owner;
   any new dependency needs coordinator approval before implementation.
9. **Explanation visibility/simulation scope — pending (paused for the architecture discussion):** recommend admin-only what-if over
   authorized snapshots; self-only decision-ID lookup with generic hidden-resource
   responses. Public deciding IDs only when resource and IDs are safe to disclose;
   full Cedar IDs/traces remain scoped admin/audit data, with honest implicit-deny
   reasons when no deciding policy exists.
10. **Slice authorization and CI budget — pending (paused for the architecture discussion):** recommend GB0 -> GB1/GB2 -> GB3 -> GB4/GB5
    -> GB6, owner check-in after each, existing native Actions/security checks
    unchanged and T13 nightly/on-demand only. Approve the estimates as budgets
    to measure, plus the immediate integration diagram follow-up, before coding.
