# RustSec fixability and tracking

The [December 26 owner decision](https://github.com/datopsis/datopsis-authz/blob/bf5ea6f1ccd37902efe1c22ac2e29a9c7c530bef/docs/decisions/2026-12-26-lakekeeper-authz-not-a-product.md) makes
`lakekeeper-authz` an acceptance test artifact. Lint audits separate authz and
Lakekeeper runtime trees. Native CI checks each built ELF inventory.

| Finding | Gate decision |
| --- | --- |
| Fixable authz advisory or authz yank, including dependencies shared with Lakekeeper | Block |
| Lakekeeper-only dependency finding | Report in CI summaries and artifacts |
| Lakekeeper test image Trivy, Grype, and UBI RPM finding | Report in CI summaries and artifacts |
| Advisory without a patch | Report and track |
| Build-only or unselected advisory | Report separately |
| Missing or malformed evidence | Fail closed |

## The one tracking issue

The native CI follow-on job reads both complete architecture/image report sets
and upserts one issue identified by a repository-wide marker. It validates the
binary/source identities and refuses partial, mixed or malformed evidence. It
reports no-patch shipped advisories. Build-only or
unselected findings remain in CI reports. It serializes issue updates across workflows, checks all open and
closed issues for the marker, and refuses duplicate marked issues.

Issue state includes crate/version/advisory, published patched requirements,
selected image/CPU scopes, and publisher replacement guidance. No run timestamp,
source-head update or advisory-database commit alone changes that state. An
unchanged state produces neither a body edit nor a comment. A changed set
updates the same issue and comments once. A newly published patch is flagged
**FIX AVAILABLE** and remains tracked until resolved/unselected; a newly added
or changed publisher replacement recommendation is flagged for review. The
script never invents or automatically installs a replacement. State is persisted
before commenting so retries cannot duplicate a comment after a partial failure.

The daily `RustSec advisory tracking` workflow runs at 08:23 UTC (and supports
manual dispatch). GitHub schedules activate only after this workflow reaches
the default branch; no merge or repository setting change is performed here.
Before merge, internal PR CI exercises the issue publisher with actual native
reports. Fork PRs retain all security/regression gates but cannot write issues;
default-branch tracking remains authoritative after merge.

The scheduled check selects the latest **completed** default-branch CI run,
including runs honestly red on security findings. It downloads both native
report artifacts, fetches that exact image-source Cargo.lock and checks its hash
against the native reports, then runs a fresh RustSec audit. Patch/replacement
changes are therefore detected even if no new image has been built. The raw
refresh evidence is retained. If the latest run lacks complete native evidence,
tracking fails rather than treating missing reports as an empty/resolved set.

Only the tracking jobs request issues:write; normal jobs retain their existing
permissions. No pull_request_target execution, GitHub setting change, human
sign-off, advisory ignore or exemption list is involved. The issue's recorded
IDs are tracking data and are never an input to either security gate.
