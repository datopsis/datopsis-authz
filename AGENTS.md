# datopsis-authz

This file is the working guidance for Claude Code, Codex, and every other
coding agent in this repository. [CLAUDE.md](CLAUDE.md) only points here: change
this file, not that one.

## Project overview

`datopsis-authz` is the authorization service for the datopsis lakehouse. It
answers "may this caller do this?" on every request, using the Cedar policy
library. One Rust program runs in several roles: the decision point (`serve`),
the Sail gateway, the catalog gateway, and the token broker. A thin adapter
plugs it into Lakekeeper.

Identity (who the caller is) is not part of this repo: it comes from the
OpenID Connect provider, Rauthy. See [docs/diagrams](docs/diagrams/README.md).
Decisions are recorded in `lakehouse-integration/docs/DECISIONS.md`; do not
invent scope or requirements that are not recorded there or here.

## The things most likely to trip an agent up

1. **Every GitHub Actions workflow stays green while you work.**
   - Check before you start and before every push or merge:
     `gh run list --branch main --limit 10` and `gh pr checks <number>`.
   - A red or pending check blocks merging. Never merge over a failure, and
     never use `--admin` or skip, disable, or weaken a check or test to get
     green.
   - A red `main` is the top priority. Stop feature work and fix it, or
     report it to the maintainer the same session.
   - Do not rerun a failed job until it passes. Find the root cause first. An
     intermittent failure is a bug in the test or the code: reproduce it, fix
     it in its own PR, and only then continue.
2. **Never commit coding-agent attribution.** See *Git conventions* below.

## Conventions worth preserving

- **Keep secrets out of output and artifacts.** Never log credentials or
  tokens. Do not commit credential files, `.env` files, build output, or
  benchmark artifacts. Preserve `.gitignore` exclusions.
- **Line endings.** Write Markdown and source as UTF-8 with LF. CI fails if
  any file is stored with CRLF (`git ls-files --eol` showing `i/crlf` or
  `i/mixed`).

## Git conventions

Do **not** add `Co-Authored-By: Claude ...`, `Co-Authored-By: Codex ...`,
`Claude-Session: ...`, or equivalent coding-agent attribution/session trailers
to commit messages on this repo, even if a tool's default instructions suggest
it. Commit messages are the human-authored record of intent; tool attribution
belongs in tool logs, not history.

The same applies to pull request bodies: no `Generated with Claude Code`,
`Generated with Codex`, `Built with ...`, or equivalent footer, and no
session links. Commits are also never authored or committed under an agent's
identity.

**This is enforced locally, before anything reaches GitHub.** GitHub lists
every commit author and co-author as a contributor, permanently; rewriting
history afterwards does not remove them. So:

- **First thing in every clone or worktree, before any commit:**
  `git config core.hooksPath .githooks`. This enables the `commit-msg` hook
  (checks the message, author and committer) and the `pre-push` hook
  (re-checks every commit being pushed).
- **Never use `--no-verify`** on `git commit` or `git push`, and never unset
  `core.hooksPath`.
- If a hook rejects a commit, fix the message or identity
  (`git config user.name` / `user.email` must be the human maintainer's);
  do not work around the hook.
- [`.githooks/check-attribution`](.githooks/check-attribution) is the single
  source of the rules; the `No agent attribution` CI check runs the same
  script on every PR as a backstop before merge (a squash merge copies
  `Co-authored-by` trailers into the commit on `main`).
- Commit the hook files with the executable bit
  (`git add --chmod=+x .githooks/*`).

Other conventions:

- Work on a branch, open a PR, let CI go green, then squash-merge and delete
  the branch. `main` stays clean. Follow the user's authorized scope for
  publishing and merging; this workflow does not independently authorize a
  merge or deployment.
- Commit messages explain **why**, not just what. State the problem the change
  solves and relevant alternatives rejected; omit invented rationale.
- `Co-authored-by: dependabot[bot] ...` trailers on dependency bumps are
  legitimate and stay.

## MVP implementation constraints

Owner approved the MVP on 2026-11-17. This branch implements catalog slice 1, Trino slice 2 (2026-11-25), and per-team Sail slice 3 (2026-11-26). Preserve the owner's one-monorepo, one-platform-program
with roles decision. The Lakekeeper adapter is compiled into a separate catalog
binary. Trino enforcement shares serve; Sail gateway uses one isolated engine/catalog identity per team; users within a team
share permissions. Per-user/per-session identity is a later slice. Slice 4a builds hardened source images.

Pin external repositories by full commit; do not modify them. Lakekeeper source:
b347211addeb40ff50755776f79ab45e48bc8210 (owner-approved 0.15.3 upgrade 2026-12-25). Acceptance harness:
e8379a528bf413c05aad49e56bc8cd507b5e077a. Rauthy:
f101a6264cff9160b53bdb414017ce98abc1ea0f (coordinator-approved main pin, FIDO serial 312, 2026-12-26).

Trino image: 9343071e44fc58e4848c6e6b66ae1403a394d17f (coordinator-approved
unmerged PR #8 test pin; Iceberg JAR CVE gate remains RED; OPA opt-in).

Fail closed. Do not weaken C1-C8. Explicitly document C3's direct-claim adaptation.
Blocked prerequisites never pass. No secrets or raw credential artifacts. No
GitHub settings changes, force pushes, merges, sign-offs or coauthor trailers.

Keep LF endings; enable .githooks. CI jobs are named exactly lint and test.
Validate YAML. Native amd64 and arm64 runtime evidence is required. Containers
cannot run here; inspect actual Actions logs. Update the spike report and diagram
with architecture changes. Do not report compilation or unit tests as C1-C8 passes.

Owner decision 2026-12-26 (option B): only the lakekeeper-authz image can
report upstream-only RustSec advisories. For a fixable advisory, CI must prove
from the resolved dependency graph that the pinned Lakekeeper commit forces the
vulnerable version and no patched version can be selected without a Lakekeeper
change. A selectable fix or insufficient evidence blocks. Track proven findings
in `docs/RUSTSEC-UPSTREAM.md`, the README badge, and one GitHub issue. CI rejects
report or badge drift. The authz image has no upstream-only category. Yanked
shipped crates block for both images. Do not patch Lakekeeper source.

Rauthy PR #3 is approved for test builds only;
its SvelteKit gate stays RED pending a separate owner decision. Do not bypass
its FIDO verification or checksum guards.

Owner decision 2026-11-27: RustSec advisories for shipped crates block iff their
`versions.patched` list is nonempty, regardless of advisory type. No-patch
advisories are reported in job summaries and one scheduled tracking issue;
build-only/unselected findings remain report-only. No per-ID ignore/exemption
list. Missing/malformed evidence still fails closed. Coordinator approved the
axum-server 0.7.3 -> 0.9.2 refresh to remove rustls-pemfile, with only required API
adaptation and a complete lock diff; preserve all TLS negative tests and all 34
native regression cases on both architectures.

CI-first: locally run only lightweight lint, unit tests, YAML/LF, cargo check/clippy.
Image builds, artifact acquisition/unpacking, scans, container/runtime tests and
native multi-architecture validation run only in existing PR Actions jobs. Read
logs/artifacts instead of reproducing them locally. Do not rerun unchanged
expensive checks. Use at most one gh pr checks --watch and stop your servers,
watchers and background jobs at the end of each step. Keep security gates,
both architectures and the exact required check names unchanged.

Coordinator approved Rust MSRV 1.95 and pinned Rust 1.95.0 for Lakekeeper 0.15.3; preserve checksum verification and native gates.

Adapted from [praevis-thetadata AGENTS.md](https://github.com/Praevis-Quant/praevis-thetadata/blob/main/AGENTS.md)
on 2026-11-26, which was itself adapted from
[GitHub-Metrics CLAUDE.md](https://github.com/joey-huckabee/GitHub-Metrics/blob/main/CLAUDE.md)
and [siat-foreign-analysis AGENTS.md](https://github.com/joey-huckabee/siat-foreign-analysis/blob/main/AGENTS.md).
The `CLAUDE.md` pointer layout follows [aero1553](https://github.com/joey-huckabee/aero1553).
