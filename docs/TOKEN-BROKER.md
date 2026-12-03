# Token broker: Phase D sub-slice D09 design

Status: **design approved by coordinator; implementation awaiting native D09 evidence**.
Owner decision 7 (2026-11-29) makes this an independently accepted sub-slice.
Base: [authz #16](https://github.com/datopsis/datopsis-authz/pull/16),
`e36fc655c221045e1f4a5bda21f3dea7fb692953`; PR target is main, stacked on #16.
The existing `datopsis-authz token-broker` role currently refuses startup. Coordinator approval in this thread accepted the grant, renewal-principal policy,
residual bearer exposure and separate file-consumer qualification boundary.
No new dependency, dependency edge, migration or upstream modification is proposed.

Inputs:

- [Catalog gateway](CATALOG-GATEWAY.md) and [Sail team boundary](SAIL.md).
- [Phase D plan, sections 3, 7 and decision 7](https://github.com/datopsis/lakehouse-integration/blob/07e1628681711501022a7a4049efab08a033b3cc/docs/PHASE-D-PLAN.md).
- [D3 evaluation, Sail and limits](https://github.com/datopsis/lakehouse-integration/blob/18eb3e4ce034540be3194c73dda29408b95796a0/docs/evals/phase-d-d3.md).
- `crates/authz-serve/src/main.rs`: role dispatch, `Live::groups`,
  `parse_groups`, `/sail/groups` and the machine-principal fallback.

## Issuance and identity boundary

Run one broker process per team, using the existing platform binary and role.
The broker obtains an **access token from Rauthy**, which remains the issuer;
there is no local signing key or token-signing endpoint. Use OAuth
`client_credentials` with one confidential machine client per team. Renewal
means repeating that grant; do not request, store or use refresh tokens, ID
tokens, passwords, user grants or token exchange. User token exchange and
per-user catalog identities require a later design. Sail users continue sharing
the team's permissions, sessions and caches.

Administrator-owned, immutable configuration binds one exact tuple:
HTTPS issuer/token endpoint/JWKS endpoint, expected audience, machine client ID,
expected machine subject, team ID, team group, renewal principal (below), and
output directory/basename. Refuse missing/empty IDs, duplicates, unknown config
fields and inconsistent bindings. There is no caller API or caller-supplied
subject, audience, team, scope, URL or output path. Never derive team identity
from JWT groups or identity headers. Provision team A and B as distinct clients,
secrets, subjects and mounts; no multi-team machine client is permitted.

Send only the fixed client-credentials grant and reviewed minimal scope to the
fixed Rauthy token endpoint over verified HTTPS. Disable redirects and ambient
proxies, bound concurrency to one renewal and bound network operations to 5 s
and responses to 64 KiB. Require a Bearer access token and verify its signature,
algorithm/key ID, exact issuer, exact reviewed audience set, subject and pinned
Rauthy authenticated-client claim. Require valid `iat`/`nbf`/`exp`, zero expiry
leeway, and total lifetime `0 < exp - iat <= 900 s`; `expires_in` must agree
within the measured request timing. Missing, duplicate, malformed or unexpected
security fields refuse. Do not copy upstream errors to logs. Confirm the pinned
Rauthy machine-claim format with a sanitized native control before accepting it;
unknown client binding stays BLOCKED, never inferred from subject alone.

### Renewal membership and revocation

**Coordinator-approved policy:** provision a dedicated, enabled
Rauthy user record as each team's *renewal principal*, belonging to exactly that
team among the configured Sail team groups. It is an authorization switch for
the machine client, not the subject of its access token and not a human user's
credentials. Its immutable association with the client/team is operator-owned.
It has no password/token in the broker and must not be in
`AUTHZ_MACHINE_PRINCIPALS`. This explicit live membership is needed because the
existing machine-client 404 fallback returns empty groups; machine allowlisting
is not proof of team membership.

Before every grant and again immediately before publication, resolve this
principal through serve's existing private `/sail/groups` path with its
250 ms maximum cache and no stale-on-error. Require the exact team match;
missing, disabled, removed or ambiguous membership refuses all new publication.
Do not add another positive membership cache in the broker. Bound the final
lookup-start-to-replace interval to 250 ms; discard and recheck on overrun.
The cache is anchored to lookup start, so an earlier in-flight lookup cannot
manufacture a fresh authorization result. Native tests must measure refusal
within 5 s of acknowledged renewal-principal group removal, including renewal
already in flight. Any publication racing before removal becomes visible is
limited by this bound and the token's original expiry. No broker code can stop
a stolen client secret from being used directly at Rauthy; see threat model.

Removing an ordinary human's membership instead denies that human's subsequent
Sail admissions via the gateway's same live-group path (250 ms cache; measured
refusal bound <=5 s). It does not stop the remaining team's shared machine-token
renewal. Test both removals separately. This design does not claim individual
human revocation invalidates a shared team token. If the coordinator requires
that semantics, the grant/identity design needs revision before implementation.
Revoking catalog grants is enforced by fresh catalog/authz decisions; renewing
an OIDC token cannot restore a revoked catalog grant.

## Token file and lifecycle

Provision a private, bounded tmpfs directory per team; no disk-backed volume,
shared team directory, host home or image layer. The broker and team engine run
as UID 10001 in separate containers. The broker alone receives a writable mount;
Sail receives only that team's **directory**, read-only, with parent mode 0700
and token mode 0400. Mounting a single file would pin the replaced inode.
Neither the broker's secret directory nor other teams' token directories are
mounted into Sail. A tmpfs mount is a deployment prerequisite, verified by the
native fixture and deployment checks, not just a path naming convention.

Use a fixed basename. Open and validate the trusted directory without following
symlinks; reject unsafe ownership/mode, path traversal, symlink, multiply linked or nonregular
output entries. Create an unlinked same-filesystem temporary inode (`O_TMPFILE`), mode 0600;
write only the access-token bytes and set final mode 0400 and flush. Only after
final authorization and committed audit intent, link it under an unpredictable
exclusive name in the directory and atomically rename it. A named temporary
created earlier would be readable by the same-UID engine before authorization,
even through a read-only mount; no such candidate may be visible. Unsupported
anonymous-inode/link operations fail closed, without a named-file fallback. Use directory-relative operations to resist replacement
races. Clean up temporary files on failure; never truncate the live file.
Bound the interval between final authorization/audit and rename; recheck expiry
and the final membership deadline before rename. One deployment-managed writer
per directory is mandatory; refuse concurrent brokers for one destination.

Sail must reopen the pathname to see replacement. Existing open descriptors
retain the old inode/token, whose original expiry still applies. D09 proves
file replacement and catalog rejection of expired tokens; it does not prove
that Sail 0.7.3 rereads the file during a retained engine session. That is a
separate integration/engine qualification gate.

For verified lifetime L, target renewal at `iat + 2L/3` (600 s for L=900 s),
with only bounded earlier jitter. Reject cached responses whose renewal target
is already due; never replay an old token as a renewal or enter an immediate
renewal loop. Never publish an already expired token or one
with less than 30 s remaining. If lifetime is too short for that safety margin,
refuse rather than write an immediately unusable file. Schedule waits with a
monotonic clock and recheck UTC expiry at every publication; clock rollback,
invalid clock or inconsistent timing refuses renewal until healthy. Deployment
requires fresh measured clock-health evidence with <=5 s skew for broker and
receivers; unknown/stale health prevents publication. Tests use
injected clocks; real evidence includes clock observations and actual `exp`.

On Rauthy/JWKS, live-membership, TLS, network, audit or filesystem failure,
stop publishing. Retry transient transport/429/5xx failures with bounded
backoff (1/2/4 s, then at most once per 30 s); authentication/validation failures
require operator correction or a later fresh scheduled attempt. Every retry
repeats authorization and validates a newly received response. No retry extends
old expiry, rewrites claims, falls back to another issuer/client, or substitutes
a static token. A healthy existing file may remain only until its recorded
expiry. Unlink it at expiry, on explicit membership refusal and on orderly
shutdown; inability to unlink is an alert, never permission to extend validity.
Receivers must reject expired tokens even if the broker crashes before cleanup.
On startup, remove any old output under the same safe-path rules and obtain a
fresh token; never trust an inherited file or sidecar expiry assertion.

The approximately 15-minute JWT TTL is a backstop, not the live-group revocation
mechanism. Stolen bearer tokens remain usable by their machine identity until
expiry where no live check applies. OIDC expiry does not revoke already-vended
STS credentials, cancel admitted work or erase copied data. The gateway's
separate R+L+S storage exposure bound remains as documented in its own design.

## Secrets, audit and operating boundary

The broker holds only its team's Rauthy client secret, access token in memory,
the existing decision-only serve credential, and a least-privilege append-only
audit database login. CA certificates and static identity bindings are public
configuration. Mount secrets as private owner-only files, mode 0400 with private
parents, separately from output. Environment variables contain paths and
nonsecret settings only. No secret values in argv, environment, URLs, debug
representations, panic text, process dumps, metrics or health output. Disable
core dumps, HTTP body/header tracing and shell tracing; never spawn a command
with secret arguments. Use existing Rust HTTP/JWT/database dependencies and
fixed sanitized error codes. Do not claim guaranteed memory erasure without an
approved implementation that provides it.

It NEVER holds an STS role, storage access/secret/session key, Lakekeeper vendor
or management key, OIDC signing key, Rauthy admin credential, serve admin key,
operator profile-check identity or another team's secret. The decision-only key
is not accepted on mutation/admin APIs. Its existing scope is shared with
trusted gateways; compromise exposes that scope, so a broker-scoped decision
credential is tracked in [issue #18](https://github.com/datopsis/datopsis-authz/issues/18)
(only `/sail/groups` for its own renewal principal). It is future hardening,
not an assumed current restriction.

Use the existing append-only `authz_audit` table/runtime privilege checks; runtime
runs no DDL. Record fixed events for startup validation, acquisition/refusal,
publication intent, replacement success/failure, expiry cleanup and shutdown.
Include server time, configured team/client/renewal principal, verified machine
subject when available, issue/expiry time, correlation ID and allowlisted result
code. Never record the token, token hash, client secret, request/response body,
authorization headers or arbitrary upstream error. Commit publication intent
before any rename; failure to commit means discard the candidate. A committed
intent is conservatively considered potentially delivered. Rename and database
commit are not one transaction; record completion separately. Completion-audit
failure stops further renewal and alerts, without claiming the file was never
published. Audit outage cannot durably audit itself; emit only a fixed code.

Deployment requires a read-only root, dropped capabilities, no-new-privileges,
no privileged/host/Docker mounts, bounded private tmpfs, restricted egress to
Rauthy, serve and the audit database, and no inbound broker listener. Availability
loss eventually makes the token unavailable; no availability fallback is allowed.
Recovery uses the same fixed bindings and fresh checks. Do not introduce multiple
writers or promise broker HA without a separately reviewed coordination design.

## Threat model

| Compromise/failure | Required containment and remaining exposure |
| --- | --- |
| Sail container | Can steal its current team bearer token and team-visible data, but cannot write token files, read broker secrets, renew directly or access another team's mounts. Catalog bindings refuse another team's token/resource use. Existing shared-team permissions and cached/admitted work remain exposed. |
| Broker container | Can steal its own client secret and renew directly at Rauthy, bypassing its local renewal-membership check. Rauthy client provisioning and catalog client/team bindings must limit it to its own team. Revoke/rotate that machine client at Rauthy to stop new grants; old tokens expire within 900 s. Host root and shared decision/audit credential scope are explicit trust risks; [issue #18](https://github.com/datopsis/datopsis-authz/issues/18) tracks narrowing the decision credential to its own renewal principal. |
| Rauthy unavailable or hostile network | Verified TLS, no redirects and signature/binding checks; no new publication on failure. Existing tokens expire normally. No stale JWKS/membership fallback for new publication. |
| Output-path race, crash or full tmpfs | Private directories, exclusive temporary files and atomic replacement expose a whole old/new token, never a partial token or cross-team file. Crash cleanup is best effort; receiver expiry is mandatory. |
| Audit outage or logging attack | No publication without committed intent; fixed error codes and secret-canary tests prevent upstream bytes entering evidence. |

## D09 acceptance contract (required secure behavior)

Every row starts **BLOCKED / not run**. Require identical assertions in this
repo's existing CI on native amd64 and arm64 after coordinator approval. Unit
and mocked-network tests support, but cannot replace, native runtime evidence.
Use mock APIs for destructive/negative cases; never delete live users/clients.

| Case | Required observation |
| --- | --- |
| Replacement before expiry | Real verified short-TTL control and 900 s schedule unit control; replacement occurs before old `exp`, all concurrent readers see a whole old/new token, modes/UID stay correct, reopening sees the new token and new catalog requests succeed. |
| Expiry | Stop renewal; original JWT fails at/after `exp`, file is removed by a healthy broker, crash-retained/open-descriptor copies still fail at the receiver. Never change expiry or replay a token as a renewal. |
| Rauthy outage | Mock token endpoint/JWKS timeout, TLS failure, 429/5xx, malformed response and recovery. No publication during failure, old token expires, no static fallback; recovery requires fresh authorization and verification. |
| Wrong-team use | A cannot request/configure B, publish into B's directory or use A's token for B's catalog grants. Swapped client secret, audience, issuer, subject or client claim refuses. Distinct valid A/B controls succeed. |
| Revoked membership | Remove the renewal principal's team group with a mock acknowledgement, including in-flight acquisition; new publication stops within <=5 s, and old-token expiry is unchanged. Separately remove a human member: new Sail admission stops within <=5 s while the rest of the team remains authorized. |
| No secret disclosure | Unique secret/token canaries never appear in stdout/stderr, audit, argv, `/proc` environment dumps, crash/error output or uploaded artifacts, across success, refusal, malformed upstream errors and startup failure. Inspect actual process metadata, not only a redaction helper. |
| Fail-closed dependencies and paths | Audit/serve/database/clock outage, expired/overlong/tampered JWT, symlink/hardlink/nonregular target, unsafe modes, concurrent writer, failed write/rename and restart refuse safely; no partial file, bypass or unauthorized publication. |

Implementation will add deterministic grant/claim/schedule/path tests and a
shipped-binary harness with mock Rauthy/live membership plus the existing TLS
PostgreSQL audit fixture. Extend existing `lint`/`test` checks/native jobs without
renaming, weakening or bypassing any gate. Native evidence must separately show
actual Rauthy client-credentials claims and receiver expiry. Long real-TTL and
real-engine cases belong in existing nightly/on-demand T13, not local runs.
Record source/fixture pins, timestamps, CPU, sanitized codes and result per case.
Preserve MSRV/toolchain, C1-C8, S1-S3, image gates and both native architectures.
No image builds, artifact acquisition, scanners or runtime tests locally.

## Separate lakehouse-integration follow-up

After this design and implementation are independently accepted:

- Pin the accepted authz commit; provision distinct Rauthy machine clients,
  audiences, team catalog grants and real renewal principals/group bindings.
- Wire private secret files, verified TLS, append-only audit login and the
  decision-only service credential; mount per-team tmpfs directories writable
  only to brokers and read-only to Sail. Remove supervisor token issuance only
  when broker lifecycle acceptance passes; retain **fixture only** labels until
  then. No new static storage fallback or Sail vending acceptance is implied.
- Add D09 T13 observations on both native CPUs, including real Rauthy outage,
  actual expiry, group revocation and whether the engine reopens replaced files.
  Keep unsupported Sail consumption/refresh explicitly BLOCKED.
- Update `lakehouse-integration/docs/diagrams/` in that follow-up PR: separate
  per-team broker, Rauthy grant path, renewal live-group check, audit and tmpfs
  read-only engine mount; no broker arrow to STS, storage keys or vendor APIs.
  Update this repo's architecture/spike records with implementation, not with
  an unimplemented deployment claim.

## Implementation and configuration

The existing binary now dispatches `token-broker`; it starts no listener. Set
`TOKEN_BROKER_CONFIG_FILE` to an administrator-owned JSON file with exactly:

```json
{
  "issuer": "https://idp.example/auth/v1",
  "token_endpoint": "https://idp.example/auth/v1/oidc/token",
  "jwks_endpoint": "https://idp.example/auth/v1/oidc/certs",
  "audience": "sail-team-a",
  "client_id": "sail-team-a",
  "subject": "sail-team-a",
  "team": "a",
  "team_group": "team-a",
  "team_groups": ["team-a", "team-b"],
  "renewal_principal": "oidc~renew-a",
  "scope": "openid",
  "output_directory": "/run/team-token",
  "client_secret_file": "/run/broker-secrets/client",
  "decision_secret_file": "/run/broker-secrets/decision",
  "serve_endpoint": "https://serve.example",
  "ca_file": "/etc/datopsis/ca.pem",
  "clock_file": "/run/clock/evidence.jwt",
  "clock_public_key_file": "/etc/datopsis/clock-public.pem"
}
```

`team_groups` must enumerate all deployed Sail team groups so ambiguous membership
refuses. Rauthy URLs must share the configured issuer's HTTPS origin. Output is
always `catalog.jwt`. Run as the engine UID (10001 in the hardened image), with
output/secret directories mode 0700 and secret files mode 0400, single hard link,
owned by that UID. Secret parent paths and output paths cannot contain symlinks.
The Linux implementation anchors operations to an open directory descriptor,
verifies tmpfs through the kernel mount inventory, and uses an exclusive advisory
writer lock. The private directory is the write-authority boundary; there is no
claim of containment against another malicious process with the broker's UID
and writable mount. Process dumpability is disabled. Shutdown/fatal errors remove
the owned output where possible; receivers must enforce expiry after crashes.

Set `AUTHZ_DATABASE_URL_FILE` and `AUTHZ_DATABASE_CA_FILE` for a separately provisioned audit-only
login on the existing schema (schema USAGE and audit SELECT/INSERT only). The URL file has the same private secret-file requirements. Serve/gateway runtime
privilege validation remains unchanged; the broker additionally refuses any graph
or issuance access, inherited/column write privileges, ownership, replication,
any membership in another role, or a session authenticated as a different role. Provision the broker login through the operator, never runtime
DDL. No migration or dependency edge is added.
A publication error stops the process, including completion-audit failure; this
is stricter than continuing after ambiguous delivery. Token acquisition errors
keep the existing token only to its original expiry. Transient errors use bounded
backoff; nontransient failures retry no more often than every 30 s. The
expiry/removal loop wakes every 100 ms while idle; network attempts are bounded
at 5 s. A receiver must refuse at `exp` even if cleanup is delayed by an attempt.

Extend the existing trusted collector with `--audience token-broker` and a hosts
JSON containing exactly `broker`, `rauthy`, `catalog`. Its signed evidence has
issuer `datopsis-clock-collector`, audience `token-broker`, lifetime <=3 s and
measurements at most 2 s old, each conservatively within 2.5 s of the common UTC
reference. `catalog` is the verifying catalog/gateway host. Deploy additional
receiver clock monitoring if other hosts verify the bearer token. No mocked
observation is production clock evidence.

The native Rauthy control must observe `azp` or `client_id` in a genuine team
machine token, validate that every present client claim matches, and pass the
verified catalog control. Missing client binding is **BLOCKED**, never a subject
fallback. The broker independently verifies those claims against fresh JWKS.
The native mock harness separately exercises failure cases without live deletes.
No Cargo manifest or lock packages/edges change; lock diff is empty.

![Broker boundary](diagrams/token-broker.svg)

[Qualification record](evals/phase-d-d09.md) distinguishes native mocks, genuine
Rauthy controls, and integration/production behavior that remains unverified.
