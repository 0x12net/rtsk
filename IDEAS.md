# Ideas

Proposals nobody has decided on yet: the agent's own, open design
questions, or rough notes of the owner. Not a task list: an idea becomes
work only by the owner's decision, then it moves to `PLAN.md` (backlog or a
block task). Newest first.

Rules:

- Ideas go here, not into code, `PLAN.md` or the docs.
- Record one only when it addresses an evident problem and carries evidence.
  Check this file first; a rejected idea is not proposed again without new
  evidence.
- New ideas are listed in the block report, one line each. Workers and
  reviewers put ideas in their reports; the orchestrator records them here.

Format:

```
## IDEA-NN [ ] title (YYYY-MM-DD)
- problem: what is wrong or missing, with evidence (file, test, simulator
  or stand measurement, audit finding)
- idea: the change, in a few lines, or options a/b/c with a recommendation;
  docs sections it would touch
- cost / risk: size, compatibility, wire format, traffic
- decision: owner's answer and date; when accepted, the block/task it became
```

Status: `[ ]` waiting, `[+]` accepted (moved to PLAN.md), `[-]` rejected (say
why, keep the entry so it is not proposed again).

---

## IDEA-01 [+] Authenticate datagrams without the overlay (2026-12-20)
- problem: the header fields and ACK, SUM, SUMFULL, WANT, DONE, FRAG are
  unsigned; the core identifies the peer by source address, so delivery and
  repair rely on the overlay binding addresses (C8 left outside acceptance,
  docs/VALIDATION.md). Signatures protect records only.
- idea: a 16-byte keyed BLAKE3 MAC on every datagram under a static
  directional pair key from X25519 of the manifest Ed25519 keys; a
  per-peer counter and a persisted increasing epoch against replay; the
  source address stops authenticating (roaming). No encryption.
- cost / risk: rewrites protocol v1 in place, no compatibility (the
  whole network upgrades at once); +24 bytes per datagram; snapshot format changes; the address
  proof rules of D-04 and D-13 become unnecessary.
- decision: owner, 2026-12-20: authenticity only, no encryption; no release yet, so v1 is
  rewritten in place; C8 returns to acceptance; `plain_network` removed;
  became block 11.

## IDEA-02 [-] Acknowledge manifest fragments before clearing peers (2026-12-20)
- problem: when a fragmented manifest removes members or excludes the own
  node, the peer state is cleared on receipt of the last fragment, so the
  ACKs owed for its earlier fragments are never sent and the sender retries
  them (task 11.3 review, finding 5).
- idea: flush pending ACKs for the sender before clearing peer state on a
  manifest change; PROTOCOL.md Delivery.
- cost / risk: small; no wire change; only fewer retries after removal.
- decision: owner, 2026-12-20: superseded; a removed node gets no
  delivery and an excluded node stops (block 12.7).

## IDEA-03 [-] Less anti-entropy traffic at steady pilot load (2026-12-20)
- problem: with nothing missing, only in flight, repair still runs: in
  `cargo run --release -p rtsk-sim --example load` SUMFULL is about 19% of
  all bytes and each node sends about 30 WANT a minute (columns SUMFULL,
  WANT, DONE in the REQUIREMENTS.md traffic table; task 11.5).
- idea: a) skip SUMFULL/WANT for marks that rose within the last RTO;
  b) send SUM only after a quiet period per peer. Recommend a; PROTOCOL.md
  Repair.
- cost / risk: small core change, no wire change; must not delay repair of
  real losses (C1, C3, C11).
- decision: rejected, 2026-12-22: SUMFULL, WANT and DONE of that design are
  gone since block 13. The same example now gives SYNC 26857 of 2015971
  bytes a minute (1.3%) with every node subscribed to everything, and
  58205 of 169931 with one subscriber per topic, about 32 B/s a node

## IDEA-04 [+] Stand runs directory outside the checkout (2026-12-20)
- problem: from a git worktree the control socket path
  `stand/runs/tmpX/broker-N/data/control.sock` exceeds the 108-byte
  sun_path limit and rtsk refuses to start (task 11.5).
- idea: an environment variable for the stand's runs directory, or a
  shorter run layout; stand/README.md.
- cost / risk: small, stand only.
- decision: accepted by the owner, 2026-12-23: block 18, STAND_RUNS

## IDEA-05 [+] Freshness challenge for peers without saved replay state (2026-12-20)
- problem: a node with no saved epoch and counter for a member (lost data
  directory with a surviving key, fresh rejoin, snapshot taken before the
  member was heard) cannot tell a captured old datagram of that member
  from a new one; replays in rising order are accepted once each until the
  member's current epoch arrives (block 11 review, finding 2; task 11.6
  limits the effect: the first datagram does not route, replies follow
  the route).
- idea: on the first datagram of a member without saved state, send it an
  authenticated challenge (a nonce from the host) and treat its datagrams
  as new only after an authenticated answer echoing the nonce;
  PROTOCOL.md Datagram authentication.
- cost / risk: one round trip on first contact, a new message type, a
  nonce event from the host into the core.
- decision: owner, 2026-12-20: a session handshake replaces epochs and
  saved replay state; became block 12.8 and 12.9.

## IDEA-06 [-] Invites without the node's secret key (2026-12-20)
- problem: an invite may carry the node's seed, so it needs scrypt and
  XChaCha20-Poly1305, and node secrets pass through the issuer
  (rtsk-node/src/invite.rs; simplification audit).
- idea: the node generates its key and gives the issuer its public key;
  the invite then holds no secret and only the root keys need an
  authenticity check.
- cost / risk: changes enrollment and the invite format.
- decision: owner, 2026-12-20: rejected; invites stay as they are.

## IDEA-07 [+] Upgrade policy before the first release (2026-12-20)
- problem: a node refuses every datagram whose PROTO differs from its own
  (`Msg::parse`, rtsk-core/src/wire.rs), so a network upgrades only all
  at once; each wire change of v1 so far was made in place because there
  was no release.
- idea: decide before the first release: a) the whole network upgrades at
  once and PROTO stays a hard check; b) a node speaks versions N and N-1,
  sends the lower of both sides' versions and drops N-1 one release later.
  Recommend deciding now, implementing b only if a rolling upgrade of
  devices is required; PROTOCOL.md UDP, README.md upgrade section.
- cost / risk: a: none. b: two encoders and parsers per change, a version
  field in the handshake.
- decision: a, by the owner, 2026-12-22: the whole network upgrades at once.
  Before the first release wire changes are made in place and PROTO stays 1;
  block 16 writes it into the docs

## IDEA-08 [-] Remove `_node` entirely (2026-12-20)
- problem: after block 12 `_node` holds only addresses, version and manifest serial; routes already come from authenticated sources and manifest entries.
- idea: drop the status record, RESERVE_TOPICS, NODE_* limits and routes from statuses.
- cost / risk: wire or behavior change.
- decision: owner, 2026-12-20: rejected; `_node` is needed.

## IDEA-09 [-] One UDP listen socket (2026-12-20)
- problem: several `listen` entries need source selection per datagram (rtsk-node/src/runtime.rs `send`, `route_source`).
- idea: one dual-stack listen address.
- cost / risk: wire or behavior change.
- decision: owner, 2026-12-20: rejected; several listeners stay.

## IDEA-10 [-] Exactly one record per REC (2026-12-20)
- problem: REC carries one or more records but the sender always puts one (rtsk-core/src/peer.rs `poll`).
- idea: REC body with exactly one record.
- cost / risk: wire or behavior change.
- decision: owner, 2026-12-20: rejected; the format stays.

## IDEA-11 [-] SUMFULL through the reliable queue (2026-12-20)
- problem: SUMFULL pages need `Pages` and the rule on omitted authors (rtsk-core/src/node.rs).
- idea: send SUMFULL numbered and split by FRAG like a record.
- cost / risk: wire or behavior change.
- decision: owner, 2026-12-20: rejected; pages stay.

## IDEA-12 [+] Re-cut queued datagrams when a route MTU shrinks (2026-12-21)
- problem: a datagram numbered before the route MTU drops keeps its size and
  is lost on every retry; the peer goes down after RETRIES (about 12 s) and
  only the new session queues the pushes again (task 12.11, PROTOCOL.md
  Delivery limit)
- idea: on a lower `route_mtu`, re-cut queued but unsent jobs at the new
  size, and end the session at once when a numbered datagram in flight no
  longer fits, instead of waiting for RETRIES
- cost / risk: small, core only; no wire change
- decision: owner, 2026-12-22: re-cut outstanding records in the same
  session, task 14.4.

## IDEA-13 [+] Narrow the announced `_sub` by each client's subscribe rights (2026-12-21)
- accepted: block 14, intersect each subscription with its user's subscribe
  rights before taking the union
- problem: the broker's union holds filters as clients subscribed them; a
  client allowed only `gw/temp/#` that subscribes to `#` makes its node
  announce `#`, so every author pushes it everything (review of task 13.3,
  rtsk-mqtt `Broker::filters`)
- idea: intersect each session's filters with its ACL subscribe list before
  the union, or announce the ACL list when it is narrower than the filter
- cost / risk: small, broker only; more push traffic saved than code added
  only where clients subscribe wider than allowed

## IDEA-14 [+] Seed the interest catch-up from the `_sub` held at start (2026-12-21)
- accepted: block 13: the restored `_sub` records seed the catch-up, and
  a member without one is caught up only on own writes since the start
  or since it was added (found on the join stand run)
- problem: the value of each member's `_sub` at its last catch-up lives in
  memory; after an author restarts, the next `_sub` it stores from each
  member (a change, or the rewrite at half of APP_TTL) is compared with
  `[]` and every matching own record is pushed again: about N × own base
  per restart (review of task 13.4, rtsk-core/src/node/push.rs)
- idea: take the `_sub` records restored from the snapshot as the starting
  values; PROTOCOL.md Push ("none counts as `[]`") changes for that case
- cost / risk: a few lines; a write missed while the author was down still
  arrives by sync, as today

## IDEA-15 [+] One source of the base for a joining node (2026-12-22)
- problem: a node whose first sync is still running is also the partner
  of other members' syncs (its ring predecessor, random ones); each of
  those initiators sends it every record it lacks, the same records its
  own sync is fetching. Stand `join` (120 × 1 MiB over 10 Mbit/s): the
  partner sent 90k datagrams and two initiators 103k more, join took
  193-213 s against 110 s in block 12 (limit 240 s)
- idea: a node answers OPEN busy while its own first sync runs, unless
  the initiator has not completed its first sync either (a flag in OPEN,
  so a network started cold does not refuse itself)
- cost / risk: a wire change in OPEN and a busy rule; risk of slower
  first syncs at a cold start of many nodes
- decision: accepted by the owner, 2026-12-22: block 16

## IDEA-16 [+] No re-cut for an address whose MTU is not known yet (2026-12-22)
- problem: when a member moves to a new address, `Node::size` returns
  MTU_MIN (576) until the host's probe answers, `Peer::poll` takes that for
  an MTU drop, and every datagram in flight above 576 bytes is re-cut and
  sent again even if the new route is as large as the old one (review of
  task 14.4, from the code; traffic not measured)
- idea: re-cut only at a probed size; until the probe answers send new
  datagrams at MTU_MIN and leave the flight as it is; PROTOCOL.md Delivery
- cost / risk: small, core only, no wire change; a flight that does not fit
  the new route waits for the probe's answer
- decision: accepted by the owner, 2026-12-22: block 16
