# rtsk - agent rules

rtsk (from Ratatoskr) is a state broker for a closed network of servers and
IoT devices: every node keeps a full copy of a small key-value base (MQTT
topics) of Ed25519-signed records, spread over UDP datagrams authenticated
by pair MACs, by direct push from the author and anti-entropy by
per-author sequence numbers; members, names and rights come from a
root-signed manifest; applications talk MQTT 5.0 to their own node. Linux
only. Also follow `CLAUDE.local.md` if present.

## Rules

- **Code is the authority for behavior**; each crate's `lib.rs` (module
  docs) says what it is for and why. **The docs (`docs/`) are the authority
  for** requirements and decisions (`REQUIREMENTS.md`), wire formats and
  exchanges (`PROTOCOL.md`) and the MQTT surface (`MQTT.md`). A change that
  reverses a decision or changes a wire format needs the owner's decision
  and updates the docs in the same commit. Docs hold current decisions
  only: no history, no dates, no superseded text; one topic has one source.
  Until block 1.2 writes the docs, the owner's plan `.local/PLAN.ru.md` is
  the source.
- **Core without I/O** (`rtsk-core`, `rtsk-mqtt`): no sockets, clocks,
  timers, disk or own randomness; everything comes in as events with the
  current time. The simulator (`rtsk-sim`) depends on it.
- **Trust model:** root keys are trusted; every datagram carries a MAC
  under the sender-receiver pair key, so the source address proves nothing
  and the overlay only adds confidentiality; members and everything else
  are in scope (a member is limited by quotas and `accept_to`, not trusted).
- **English only** in tracked files: code, comments, tests, CLI and log
  text, docs, commit messages. Files git ignores are not checked. The lint
  enforces it. The owner's Russian copy of `docs/` lives in `.local/docs/`
  (git-ignored): keep it in step when `docs/` changes.
- **Tests with every task**: unit tests always; simulator heavy tests and
  stand scenarios where the task's check names them, written in the task
  and run only when the block closes. A fixed bug gets a regression test.
- **Dependencies:** add a crate only when a task needs it, in
  `[workspace.dependencies]`, and name it in the commit body.
- **Never** commit node keys, root keys, invites or signed manifests; never
  push (only on the owner's command). Nothing systemd-related.
- A bug found but not fixed goes into `DEFECTS.md`; an own idea for an
  improvement goes into `IDEAS.md` (rules at its top), never straight into
  code.

## Layout

```
rtsk-core/   node core without I/O: records, base, manifest, protocol,
             delivery, anti-entropy, P4; module map in src/lib.rs
rtsk-mqtt/   MQTT 5.0 broker without I/O: codec, topics, ACL, broker
rtsk-sim/    deterministic network simulator; heavy tests #[ignore]
rtsk-node/   the product, binary `rtsk`: I/O, config, keys, invites,
             admin commands, log, CLI
rtsk-bench/  load and acceptance criteria on the stand
stand/       stand in Linux namespaces (Python); stand/README.md
fuzz/        cargo-fuzz targets, own workspace; scripts/fuzz.sh, by hand
docs/        requirements, protocol, MQTT
PLAN.md      open block and backlog (the only task list)
DEFECTS.md   known bugs
IDEAS.md     proposals waiting for the owner's decision
scripts/     check.sh, status.sh, lint.py, git-hooks/
```

## Commands

- Inner loop: `cargo test -p <crate>`; one test: `cargo test -p <crate> <name>`.
- `scripts/check.sh --quick`: fmt, tests, lint. Inner loop, end of a task.
- `scripts/check.sh`: + clippy `-D warnings`. Before each commit.
- `scripts/check.sh --heavy`: + heavy simulator tests. Only when closing a
  block, together with the stand scenarios the block names; never inside a
  task.
- `scripts/status.sh`: branch, plan, defects, ideas, worktrees.
- One-time setup: `git config core.hooksPath scripts/git-hooks`.
- `CARGO_INCREMENTAL=0` keeps `target/` small (`check.sh` sets it).

## Work

- The `run-block` skill is the procedure: planning, tasks, closing a block,
  release. In short: block N lives on `block/N` (from `main`, never
  deleted), one commit per task `block N.M: ...`; a closed block lands on
  `main` as one squash commit `block N: ...`. Git hooks enforce the subjects.
- Work autonomously through a block; stop only for a decision that belongs
  to the owner (scope, protocol or UX choices the docs do not settle).
- The owner speaks Russian: talk to them and ask them in Russian; files stay
  English.
- `CHANGELOG.md` changes only in a release.
