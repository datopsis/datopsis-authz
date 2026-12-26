# S3 Sail gateway: per-team MVP follow-on

Owner approved slice 3 on 2026-11-26. The original
[S3 feasibility report](https://github.com/datopsis/datopsis-authz/blob/10d508b668b8d7005ba7e5949602d8f09668dbc5/docs/spikes/S3-sail-gateway.md)
records the proven HTTP/2 PING fix and historical native evidence. Its shared-engine
admission and session-isolation gaps describe that spike, not a qualified MVP.

The production follow-on keeps the independent HTTP/2 drivers and the exact,
blocking paced million-row/no-retry oracle. It resolves current Rauthy groups
through serve's existing 250 ms live-lookup cache, routes to one private Sail
instance per team, and commits every admission audit before forwarding. Each
instance has its own catalog identity, accepted OAuth audience and scoped grants.
Users within a team share permissions and session state; per-user instances and
per-session identity remain deferred. See [deployment and limits](../SAIL.md) and
[the per-team topology](../diagrams/sail-per-team.svg).

[Slice-3 PR #8](https://github.com/datopsis/datopsis-authz/pull/8), stacked on #7
and #5, is the current native evaluation record. Its table distinguishes each
amd64/arm64 assertion and links actual runs/artifacts. Historical spike passes
never substitute for current proof. Missing prerequisites remain BLOCKED; all
Sail assertions, C1–C8 and slice-2 regressions remain blocking. Dependency gates
remain unsuppressed and this work is not merged or release-image qualified.

The [S5 costs cited in deployment documentation](../SAIL.md#per-team-instance-cost)
apply per team process here. Direct storage credentials bypass catalog checks:
row/column-restricted tables must remain inaccessible to non-enforcing Sail and
direct clients. This slice does not qualify Phase D storage-path isolation.


Slice 4a now composes the regression fixture from the separate, source-built
`authz` and `lakekeeper-authz` images. [Image/runtime details](../IMAGES.md) and
[the build boundary](../diagrams/hardened-images.svg) replace the spike binary
layers. This change does not qualify a new runtime pass: the slice-4a PR must
supply its own native evidence and unsuppressed security results. The Cedar
Authorizer interface and behavior are unchanged by the Lakekeeper 0.13.9 bump.

## Slice 4a: authz-only build resolution (2026-11-28)

Authz uses PgPool/Postgres exclusively and disables SQLx defaults. Both the
standalone and combined selected Cargo trees omit SQLite, and run 46087149241
compiled SQLx core/Postgres/macros but never sqlx-sqlite or libsqlite3-sys.
Nevertheless cargo-auditable 0.7.8's stable workspace-wide metadata fallback
recorded a runtime path authz-serve → sqlx → sqlx-sqlite → libsqlite3-sys. This
is metadata over-inclusion, not evidence of a required SQLite implementation.

The authz production image now resolves/builds only authz-core/authz-serve in an
isolated workspace. Its offline-pruned lock must be a subset of the original
identities, integrity fields and dependency edges before a locked offline build.
The committed lock, external sources, all workspace tests and catalog production
recipe remain unchanged. Early embedded-inventory qualification requires SQLite
absence in authz; the ordinary scanners/RustSec gates and all 34 regressions
remain required on both CPUs. Current-head native proof is pending PR Actions;
source-tree inspection alone is not a runtime or image-gate pass.

Follow-up run 46098737795 showed that workspace isolation alone still records
SQLite in the stable metadata fallback, despite compiling neither SQLite crate.
The early absence assertion correctly blocked qualification and skipped the
regression fixture builds. Authz now depends directly on the existing pinned
sqlx-core/sqlx-postgres 0.9.0 fork crates, eliminating the multi-database facade
from its root dependency path. Calls use the facade's identical reexported
functions/types; PostgreSQL JSON/Tokio/ring-webpki TLS features and VerifyFull
remain unchanged. The sole committed lock change is authz-serve's dependency
edge: sqlx → sqlx-core + sqlx-postgres. No package identity/checksum/source/version
changes. Catalog keeps the facade and its original production recipe/findings.
Fresh native inventory/gate/regression proof remains pending CI.

## D09 token broker follow-up

Coordinator approved the independent [token broker](../TOKEN-BROKER.md): one
Rauthy client-credentials identity and dedicated live renewal principal per team.
The role publishes only OIDC tokens through private atomic tmpfs replacement,
with durable audit before delivery. No STS/storage/vendor credential is held.
Shared decision-credential scope is tracked in authz issue #18. This does not
qualify Sail 0.7.3 file rereading or vending; integration wiring and the
lakehouse-integration diagram update remain separate follow-ups. See
[D09 evidence](../evals/phase-d-d09.md) for precise qualification limits.
