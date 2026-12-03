# D09 token broker qualification

Implementation follows the coordinator-approved [design](../TOKEN-BROKER.md).
Native amd64/arm64 evidence is required. The table below records the initial
**BLOCKED / not yet verified** state at implementation submission, not a claim
about later runs. Per-revision Actions artifacts are authoritative;
[PR #17](https://github.com/datopsis/datopsis-authz/pull/17) records the inspected
qualification result and exact tested head. Never promote an uninspected or
missing prerequisite to PASS.

The existing native jobs run `broker::tests` and the shipped binary in the
existing TLS PostgreSQL/serve fixture (`evaluation/d09/contracts.py`), before
external fixture-image builds so failures surface early without duplicating a
suite or bypassing any later gate. The
identity endpoints and signed clock observations in this harness are explicit
mocks. The unchanged Sail fixture additionally obtains genuine Rauthy machine
tokens for A/B and requires an authenticated-client claim plus a successful
verified catalog control. Missing client claims remain BLOCKED.

| Required behavior | amd64 initial | arm64 initial |
| --- | --- | --- |
| Genuine Rauthy authenticated-client claim prerequisite | BLOCKED | BLOCKED |
| Replacement before expiry and atomic readers | BLOCKED | BLOCKED |
| Expiry at receiver, output cleanup, outage and recovery | BLOCKED | BLOCKED |
| Wrong-team and absent/conflicting client claim refusals | BLOCKED | BLOCKED |
| Renewal membership revocation including in-flight acquisition | BLOCKED | BLOCKED |
| No token/client secret in logs, audit, argv or environment | BLOCKED | BLOCKED |
| Clock/JWKS/audit/TLS/path/concurrent-writer failure | BLOCKED | BLOCKED |

No dependency/edge/package/lock changes. Existing artifact retry logic already
implements three attempts for transient errors with per-attempt size/SHA-256
verification and mocked-network tests; it is reused without modification.

Not verified: real 900 s retained engine sessions and token-file reopening, Sail
vending/cutover, live deployment clock measurements, production tmpfs/network
isolation, HA, immediate invalidation of stolen bearer tokens, downstream STS
expiry, or lakehouse-integration wiring. Native mock receiver expiry does not
substitute for real catalog/engine expiry qualification. No live destructive
case or upstream mutation is performed.
