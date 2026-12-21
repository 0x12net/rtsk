# Plan

This file tracks the current block and outstanding tasks. The `run-block` skill defines the workflow. See `docs/` for requirements and `docs/VALIDATION.md` for measurements.

Status: `[ ]` todo, `[~]` doing, `[x]` done, `[!]` blocked (say why), `[-]` dropped or moved (say where).

## Current

No block is open.

## Next

## Block 13. Push by subscription, periodic sync by a path hash tree (source: owner's decision, 2026-12-20)

Today every own write goes to every member, and repair compares per-author
watermarks with every member every 30 s. The owner wants delivery by
interest: each node announces the subscriptions of its MQTT clients, an
author pushes a new record only to members whose subscriptions match, and
everything else reaches the other nodes by a periodic sync whose period
the manifest sets. The sync follows mb (S6, `~/Documents/0x12net/mb`,
docs/PROTOCOL.md section 8): a BLAKE3 hash tree that mirrors the topic
paths, vertex hash = XOR of the record hashes under it, compared from the
root down only into differing branches, missing records exchanged both
ways, with the next live member of the ID ring. Every node still keeps a
full copy. Watermarks, the `prev` chain, SUM/SUMFULL/WANT/DONE and their
evidence rules go. Latency is a criterion for subscribers only; the rest
converges eventually (about N/2 sync periods for a record that misses
every push). Owner, 2026-12-20: tree as in mb, ring partner, criterion for
subscribers only, period 60 s by default within 10–3600 s.

- [ ] 13.1 Design in the docs, reviewed before code
  - do: REQUIREMENTS.md (delivery by interest, sync, acceptance table:
    C1 for subscribers only; C3, C4, C11 restated in sync periods) and
    PROTOCOL.md (`_sub`, push rules, the tree and its hashes, the sync
    exchange with byte layouts and limits, ring partner, timing, refusal
    memory, what goes) with an attack analysis: a member that lies in tree
    descriptions, endless turns, a huge `_sub`, sync with a removed or
    restarted member. Start the `reviewer` agent on the design. No code.
  - check: reviewer approves; `.local/docs/` follows.
- [ ] 13.2 `sync` period in the manifest
  - do: optional `sync` (seconds, 10–3600, default 60) in the manifest
    schema; unknown or out-of-range values refused (`manifest`).
  - check: unit tests of the schema; existing manifests without it load.
- [ ] 13.3 `_sub`: each node announces its clients' subscriptions
  - do: the broker keeps the union of the filters of its sessions
    (persistent sessions included while they live); the node publishes it
    as `/<self>/_sub`, a JSON array of MQTT filters, on change after a
    short debounce, from the node reserve. Past SUB_MAX bytes or patterns
    it publishes `["#"]` with a warning. `_to/<self>/#` is implied, never
    listed.
  - check: unit tests: union and removal on unsubscribe, session expiry,
    debounce, overflow to `#`, the record refused above SUB_MAX.
- [ ] 13.4 Push by interest
  - do: an own new record goes at once, through the reliable queue, only
    to members whose current `_sub` matches its topic; `_to/<B>/...` to B;
    `_node` and `_sub` to every member. When a member's `_sub` gains
    patterns, every author pushes it its current records that match only
    the new patterns. Received records are never forwarded.
  - check: unit tests: matching, no push to a non-subscriber, catch-up on a
    new pattern, `_to` without subscription. Simulator: traffic of a write
    with one subscriber among 30 nodes.
- [ ] 13.5 Path hash tree and sync replace watermark repair
  - do: the tree over `/<author>/<path>` levels in `Db`, updated in O(depth)
    on store, replace and expiry; records within TREE_MARGIN of expiry are
    outside it. The sync exchange over the reliable queue as designed in
    13.1, with the manifest serial and hash in its opening (the manifest
    push of former 12.10: the newer side pushes its manifest; roots are no
    authors in the tree). Partner: the next member after self in ID order
    that is not down, the next one on failure; first sync at start, then
    every `sync` period with a seeded offset; an immediate sync with a
    member whose contact is restored. A refusal memory keeps records
    refused by own rules from being requested again. Remove watermarks,
    marks, successors, the `prev` field of the record, SUM, SUMFULL, WANT,
    DONE, streams and the startup own-recovery window; a lost seq file
    waits for the first completed sync, then continues at the highest own
    sequence held plus SEQ_GAP.
  - check: unit tests: tree hash equals a recomputation after random
    operations; two bases with any difference converge in one sync both
    ways; refused records are not requested again; restart and lost data
    directory recover own records; manifest push by the opening. Simulator
    heavy scenarios rewritten for the new criteria.
- [ ] 13.6 Criteria and measurements
  - do: simulator and stand scenarios for the restated C1, C3, C4, C9,
    C11; traffic table of REQUIREMENTS.md and `docs/VALIDATION.md` measured
    again; README.md (sync period, subscriptions and delivery).
  - check: `scripts/check.sh --heavy`; stand: 30-node C1 and C2, C3
    partition, C4 restarts, C5 join, C9 revocation.
- [ ] 13.7 A malicious member in the simulator (from 12.15)
  - do: a deterministic adversary with valid member keys that lies in tree
    descriptions, stalls and floods sync turns, replays its old records,
    fills its quotas, sends a huge or churning `_sub`, INIT storms and
    well-formed but wrong bodies of every type, with a seeded choice.
  - check: heavy scenarios with one and with several adversaries among 30
    nodes at 5% loss: honest nodes converge on equal tree roots; honest
    C1 and C9 targets hold.
- [ ] 13.8 Fuzz targets for the sync frames and `_sub`
  - do: extend the `fuzz/` crate of 12.16.
  - check: each new target runs ten minutes without a crash.

**Acceptance:** `scripts/check.sh --heavy`; the stand runs of 13.6; the
REQUIREMENTS.md acceptance table and traffic table match the measurements;
`.local/docs/` follows `docs/`.
