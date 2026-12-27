# 2026-12-26: `lakekeeper-authz` is not a product

**Status:** decided by the owner, 2026-12-26.

## Decision

1. `lakekeeper-authz` (Lakekeeper compiled with our Cedar authorizer adapter) is
   **dropped as a product**. It is never published, released or offered to users.
2. It stays only as a **test artifact**: the environment the acceptance suites (C1-C8,
   Trino, Sail, catalog gateway) run against, until our own catalog,
   `datopsis-catalog`, passes the same tests. Then it is deleted.
3. Lakekeeper is supported in the future **only through the standard Iceberg REST
   protocol**, with no custom Lakekeeper build. Documentation must state exactly which
   protections apply in that setup.
4. The code stays in git history as evidence that the adapter approach worked.

## Context

The owner accepted the platform principle "libraries, not other people's servers"
the same day (datopsis-platform architecture). We own the security path in Rust
(datopsis-authz, datopsis-catalog, datopsis-engine) and use upstream servers only over
standard protocols. `lakekeeper-authz` is the opposite: our code compiled into a
third-party server.

## Evidence presented to the owner

### Cost of compiling our code into Lakekeeper

- **Adapter churn.** The Lakekeeper authorizer trait needed 38 methods at 0.13.4
  (spike S1). The 0.15.3 upgrade added 14 more methods and an associated type,
  estimated at 8-12 engineering days (datopsis-authz PR #22).
- **Toolchain coupling.** Lakekeeper b347211 (0.15.3) requires Rust 1.95, so our
  MSRV had to move with it. We also carry Lakekeeper's `sqlx` fork, pinned by full
  commit, until upstream releases the fix (sqlx #4394).
- **Inherited advisories.** The `lakekeeper-authz` image ships Lakekeeper's dependency
  tree, so its gate blocks on findings we cannot fix without patching Lakekeeper:

| Advisory | Crate | Shipped | Fixed in | Why we can't fix it |
| --- | --- | --- | --- | --- |
| RUSTSEC-2026-0194 | quick-xml | 0.40.1 | >= 0.41.0 | Lakekeeper's pinned Azure SDK enables XML support and requires `quick-xml ^0.40` |
| RUSTSEC-2026-0195 | quick-xml | 0.40.1 | >= 0.41.0 | same |
| RUSTSEC-2026-0459 | libsqlite3-sys | 0.37.0 | >= 0.39.0 | Lakekeeper's PostgreSQL backend uses the SQLx facade, so the inventory lists `sqlx-sqlite` |

  Notes on the table:
  - Lakekeeper's main branch still locked `quick-xml` 0.40.1 on 2026-12-26.
  - The build logs show no SQLite crate being compiled, so SQLite is probably not linked.
    That was not proven before this decision.
  - Earlier rounds hit the same pattern with `parquet` (RUSTSEC-2026-0595) and `thrift`.
- **Unused code shipped.** `quick-xml` comes from Azure storage support. Lakekeeper's
  PostgreSQL crate always enables S3, Azure and Google storage together. We use only S3
  (SeaweedFS). Removing Azure needs a Lakekeeper change. A local S3-only patch was
  rejected on 2026-11-18; the upstream proposal (lakekeeper-ubi #27) is drafted, not posted.

### Lakekeeper's own authorization options

- Verified at Lakekeeper 9bd3771 (0.13.4) on 2026-11-13: the open-source binary
  supports only OpenFGA or AllowAll. Cedar is offered in Lakekeeper Plus (commercial).
  Not re-verified for 0.15.3.
- A Lakekeeper user who wants Cedar would most likely use Lakekeeper Plus, not our build.

### Other open Iceberg REST catalogs

Apache Polaris, Unity Catalog OSS, Apache Gravitino and Project Nessie. To our
knowledge all run on the JVM, which conflicts with the Java-removal roadmap; this was
not re-verified for this decision. Lakekeeper is the Rust catalog. A Rust catalog with
Cedar authorization in the open-source product, per-user storage keys and OpenLineage is
not a duplicate of an existing project. Lakekeeper Plus is the closest competitor.

### Options considered

| Option | Result |
| --- | --- |
| A. Keep `lakekeeper-authz` as a product | Rejected: permanent fork cost, inherited advisories, competes with our own catalog, doubles testing and security review |
| B. Drop it as a product; test artifact until our catalog replaces it | **Chosen** |
| C. Ask Lakekeeper upstream to accept an external decision service over a standard API | Deferred: only if real customer demand for Lakekeeper governed by our policies appears |

Also considered and rejected the same day: a catalog gateway in front of a stock
Lakekeeper (rough estimate 6-10 weeks). Most of that work would be thrown away once our
own catalog exists (rough estimate 3-6 months for our needs, one tenant, S3 only).

## Consequences

- **PR #24 (land the MVP on main) resumes:**
  - The `lakekeeper-authz` image is still built in CI for the acceptance suites.
  - Its dependency and image findings are **reported, not blocking**.
  - It is marked test-only and is never published.
  - The `authz` image keeps every blocking gate unchanged.
  - The quick-xml and SQLite questions no longer block the landing.
- **Lakekeeper upgrades** are made only when the test environment needs them, not to
  ship them.
- **Removal:** when datopsis-catalog passes C1-C8, the T-series, the Phase D credential
  tests and its own concurrency, crash and compatibility tests, the Lakekeeper adapter
  crate and the `lakekeeper-authz` image are deleted.
- **Future Lakekeeper support** (Iceberg REST only): storage keys and engine-side row
  filters and masks still apply. Our catalog-level checks (listing filters, per-user
  key issuance) do not, unless Lakekeeper adopts option C.

## Revisit when

- customers ask to run Lakekeeper governed by datopsis-authz policies, or
- Lakekeeper upstream adds a pluggable external authorizer.
