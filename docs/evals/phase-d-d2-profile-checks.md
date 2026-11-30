# D2 profile checks: approved guarantee split

Coordinator decision 2026-11-30 removes the gateway management credential and
operator token entirely. The following replaces the former live profile reads;
no broad Warehouse metadata/statistics grant or new gateway identity is added.
Gateway startup rejects any presence of `CATALOG_MANAGEMENT_TOKEN_FILE`, even
an empty value, before loading other configuration or opening a listener.
The native contract covers empty/nonempty settings and an unset valid control.

| Property | Enforcement |
| --- | --- |
| Actual returned lifetime <=900 s | Every response: token `iat`/`exp`, consistent expiry, not merely remaining life |
| Exact session policy | Every response: exact authorized table/root/actions/conditions/statement inventory |
| Endpoint, region, path style | Every response: required fields equal reviewed gateway values; `client.region` agrees if present |
| Temporary STS only | Every response: required temporary fields and bounded token claims; static/missing token denies |
| No signing/static alternatives/unknown fields | Every response: strict response/config/credential-entry field allowlists; reject, never just strip |
| Exact warehouse UUID | Configured static triple and canonical table/warehouse binding, rechecked before delivery |
| Requested duration 900 s | Separate operator `check-profile`, exact `sts-token-validity-seconds=900` in reviewed live profile |
| STS endpoint and stored type/flavor/mode flags | Separate operator `check-profile`, full profile equality and reviewed-safe settings |
| Profile drift | Operator check at deploy, on a schedule with alerts, and before/after D2 qualification; a deliberately changed live validity must fail |

The operator command owns its token file and optional private client certificate;
they are never mounted in the gateway. It only reads exact configured warehouse
records, with verified HTTPS, no redirect, bounded responses and fixed-code
output. Unit controls cover drift, outage, malformed/duplicate data, wrong
identity and redirects. Native qualification supplies actual before/after and
live-drift evidence on both CPUs: run 46404444010 passed before/after checks,
refused deliberate live 3600 s drift, and passed the restored 900 s control.
See [native evidence](phase-d-d2.md) for exact source/fixture provenance.

This is an explicit refinement of the initial requested-and-returned lifetime
mechanism: requested duration, STS endpoint and stored flags are not observable
from a credential response. They are no longer checked on every issuance.
Profile drift does not by itself block new issuance until an operator detects
it; every actual delivered credential still must satisfy the <=900 s bound and
exact scope/storage checks. Ledger requested duration is the reviewed target,
with its basis marked in issuance audit, not claimed as an observed STS request.
The actual-lifetime check preserves the credential residual bound; operator
profile-drift detection has no <=5 s bound.
