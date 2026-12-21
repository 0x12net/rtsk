---
name: run-block
description: Work through the open block of rtsk PLAN.md on its block/<N> branch - task by task, docs update, tests, checks, review, one commit per task - then land it on main as one squash commit; or plan a new block from an audit, IDEAS.md or an owner's request. Use when asked to continue the plan, do the next tasks, or turn findings into a block.
---

# Run a block

You own `PLAN.md`, `DEFECTS.md`, `IDEAS.md`, the block branches and the
commits. Everything in the repository is English; talk to the owner in
Russian. Also follow `CLAUDE.local.md` if present.

This skill is the only full description of the process; `CLAUDE.md` has a
summary, `PLAN.md` only the tasks.

## Branches and commits

- `main` is the main branch. Block `N` lives on `block/N`, created from
  `main` when the block starts, never deleted. Task ids are `N.M`.
- On `block/N`: one commit per task, `block N.M: <summary>`, body = bullet
  list of what changed and how it was checked. Other subjects there: `plan:`,
  `docs:`, `test:`, `fix:`, `build:`, `ci:`, `refactor:`, `deps:`, `agents:`.
- On `main`: only `block N: <title>` (squashed block) and `release <tag>:
  ...`. `scripts/git-hooks/commit-msg` enforces this; `pre-commit` runs
  `scripts/check.sh` on `main`.

## Block format in `PLAN.md` (under "Current")

```
## Block N. Title (source: audit / owner's decision, YYYY-MM-DD)

One paragraph: why and scope.

- [ ] N.1 <one-line summary>
  - do: what changes, files, docs sections to update
  - check: unit tests; heavy tests or stand scenarios
- [ ] N.2 ...

**Acceptance:** what must pass to close the block.
```

## Plan a block (audit, IDEAS.md entry or owner's request)

1. `git switch main` (clean tree), `git switch -c block/N` with the next
   free number (`git branch --list 'block/*'`).
2. Read the docs sections the request touches (`docs/REQUIREMENTS.md`,
   `docs/PROTOCOL.md`, ...). Check each claim against the code before
   writing a task for it.
3. Write the block into `PLAN.md` under "Current" in the format above.
   Decisions the owner must make are asked, not assumed. An accepted idea
   is marked `[+]` in `IDEAS.md` with the block it became.
4. Commit on `block/N`: `plan: specify block N`. Stop and show the owner a
   short summary unless told to proceed.

## Execute the block (on `block/N`)

For each task in order:

1. Mark it `[~]`. Read the code and module docs it touches and the docs
   sections it names.
2. Tests, then code. In the same commit: a changed decision or wire format
   updates the docs (owner's decision required); `.local/docs/` (Russian)
   follows `docs/`.
3. `cargo test -p <crate>` in the loop, then `scripts/check.sh`. Heavy
   simulator tests and stand scenarios the task's check names are written
   or updated in the task but run only when the block closes (owner): no
   `--heavy` and no stand runs inside a task. Record numbers in the commit
   body.
4. Review: start the `reviewer` agent for tasks that touch network input,
   crypto, the manifest, invites, the wire format, delivery or
   anti-entropy, ACL or the MQTT codec (skip for docs-only, comment-only and test-only tasks). Fix
   `changes requested` findings, re-run checks.
5. Mark `[x]` in `PLAN.md` and commit everything as `block N.M: <summary>`.
   Defects found but not fixed go to `DEFECTS.md` in the same commit.

Parallel work: when ready tasks touch disjoint files, start one `worker`
per task with `isolation: "worktree"` in a single message (base branch
`block/N`), then review and cherry-pick each branch onto `block/N` in plan
order and run `scripts/check.sh` after each. Worktrees live under
`.claude/worktrees/` (git-ignored). Once a worker's commits are on
`block/N`, remove its worktree and branch (`git worktree remove`,
`git branch -D`); keep a worktree with uncommitted changes and report it.
Pick `model: opus` for core, protocol, crypto and delivery work;
`sonnet` for docs, translation, CLI text and test fixtures.

## Close the block

1. On `block/N`: check every acceptance item; `scripts/check.sh --heavy`
   and every stand scenario named by the block's tasks and acceptance;
   failures are fixed on `block/N` before landing. `README.md` (operator guide) matches the behavior.
2. Make sure every decision worth keeping is in the docs. Remove the block
   text from `PLAN.md` (leave "No block is open." under "Current"). Commit
   `plan: close block N`.
3. Land it: `git switch main && git merge --squash block/N`, then one
   commit `block N: <title>`. Its body is the block's only record: source
   and dates, `- N.M <summary>` per task, checks and numbers, branch name.
   `block/N` stays.
4. Report to the owner (in Russian): one line per task, numbers, open
   questions, new defects, new entries in `IDEAS.md`. Never push.

## Release (only on the owner's command)

1. On `main`, no block open: `scripts/check.sh --heavy` and the stand runs the
   owner names.
2. `CHANGELOG.md`: a new section at the top, Keep a Changelog format,
   `## [<tag>] - YYYY-MM-DD` with Added / Changed / Removed / Fixed /
   Security, written for operators from the squash commit bodies since the
   previous tag.
3. Commit `release <tag>: changelog` on `main`, then an annotated tag. The
   tag name is the owner's choice. Never push.
