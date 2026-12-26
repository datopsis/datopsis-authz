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

Adapted from [praevis-thetadata AGENTS.md](https://github.com/Praevis-Quant/praevis-thetadata/blob/main/AGENTS.md)
on 2026-11-26, which was itself adapted from
[GitHub-Metrics CLAUDE.md](https://github.com/joey-huckabee/GitHub-Metrics/blob/main/CLAUDE.md)
and [siat-foreign-analysis AGENTS.md](https://github.com/joey-huckabee/siat-foreign-analysis/blob/main/AGENTS.md).
The `CLAUDE.md` pointer layout follows [aero1553](https://github.com/joey-huckabee/aero1553).
