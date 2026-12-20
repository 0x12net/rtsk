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

## IDEA-02 [ ] Acknowledge manifest fragments before clearing peers (2026-12-20)
- problem: when a fragmented manifest removes members or excludes the own
  node, the peer state is cleared on receipt of the last fragment, so the
  ACKs owed for its earlier fragments are never sent and the sender retries
  them (task 11.3 review, finding 5).
- idea: flush pending ACKs for the sender before clearing peer state on a
  manifest change; PROTOCOL.md Delivery.
- cost / risk: small; no wire change; only fewer retries after removal.
- decision:

## IDEA-03 [ ] Less anti-entropy traffic at steady pilot load (2026-12-20)
- problem: with nothing missing, only in flight, repair still runs: in
  `cargo run --release -p rtsk-sim --example load` SUMFULL is about 19% of
  all bytes and each node sends about 30 WANT a minute (columns SUMFULL,
  WANT, DONE in the REQUIREMENTS.md traffic table; task 11.5).
- idea: a) skip SUMFULL/WANT for marks that rose within the last RTO;
  b) send SUM only after a quiet period per peer. Recommend a; PROTOCOL.md
  Repair.
- cost / risk: small core change, no wire change; must not delay repair of
  real losses (C1, C3, C11).
- decision:

## IDEA-04 [ ] Stand runs directory outside the checkout (2026-12-20)
- problem: from a git worktree the control socket path
  `stand/runs/tmpX/broker-N/data/control.sock` exceeds the 108-byte
  sun_path limit and rtsk refuses to start (task 11.5).
- idea: an environment variable for the stand's runs directory, or a
  shorter run layout; stand/README.md.
- cost / risk: small, stand only.
- decision:

## IDEA-05 [ ] Freshness challenge for peers without saved replay state (2026-12-20)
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
- decision:
