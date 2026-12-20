# Defects

Known bugs found but not fixed in the task that found them.
`[ ]` open, `[x]` fixed, `[-]` won't fix (say why). Newest first.
Fixing a defect is a task in `PLAN.md` that names its id; every fix gets a
regression test.

Format:

```
## D-NN [ ] crate: one-line summary
- found: YYYY-MM-DD, task N.M | repro: minimal input, command or test name
- expected / actual: ...
- fix: task N.M, regression test name (when fixed)
```

---

## D-14 [x] core: a datagram larger than the receiver's MTU is dropped
- found: 2026-12-20, task 10.11 review | repro: node A with mtu 1200 sends a 1000-byte REC to node B with mtu 576
- expected / actual: Nodes with different MTUs exchange records, or the docs require one MTU for the whole network. `Msg::parse` (wire.rs) refuses any datagram longer than the receiver's own MTU, so B drops every unfragmented REC from A between 577 and 1200 bytes; README.md and PROTOCOL.md describe MTU only as a per-node limit.
- fix: task 10.12, tests mixed_mtus_push_and_repair, a_peer_gets_at_most_its_mtu, a_datagram_above_the_own_mtu_is_accepted, a_restarted_peer_gets_the_minimum_until_its_new_status, a_restored_node_forgets_peer_mtus_until_new_statuses, summary_pages_follow_the_peer_mtu

## D-13 [x] core: a status larger than one datagram cannot prove a new address
- found: 2026-12-20, task 10.3 review | repro: a member whose signed `_node` exceeds the MTU moves to an address outside the manifest
- expected / actual: The member reaches peers from the new address. `Node::new_address` accepts only one unfragmented REC, so such a status never proves the address and peers drop the member's datagrams with `addr` until its old status expires.
- fix: task 10.11, test own_status_fits_one_datagram_and_proves_a_new_address (at MTU 576 eight long IPv6 addresses still do not fit; a warning is logged)

## D-12 [x] core: a restart from an old snapshot can bridge another peer over lost records
- found: 2026-12-20, task 10.4 review | repro: author A restarts from a snapshot with mark M_old while peer P also holds mark M_old for A and lacks the records (M_old, S]; A's first write has prev = M_old
- expected / actual: P repairs the tail. P advances straight to the new sequence, its summary then matches and nothing requests the tail. Since task 10.4 a later full resync refuses those records as stale, so the loss on P is permanent. A fix belongs in the prev of the first write after a restart or in detecting the bridge, not in the stale rule.
- fix: task 10.10, tests restart_from_old_snapshot_does_not_bridge_a_lost_tail, restart_recovers_own_records_held_above_a_peer_mark, startup_writes_do_not_chain_until_the_window_closes

## D-11 [x] core: a full resync purges records on the responder's word
- found: 2026-12-20, task 10.1 | repro: for an author whose `_node` is missing or older than STALE_AFTER, a member offers a higher mark in SUMFULL, then answers the full WANT with DONE at the verified bound and no records
- expected / actual: Only signed evidence removes a record. `Node::done` deletes every record of that author up to `to` that the stream did not carry, so a member can erase the records of an author that has been offline for two to three days on any node that asks it.
- fix: task 10.9, tests a_stream_never_deletes_records, expired_tombstone_after_author_loses_snapshot (a stale copy stays local until it expires)

## D-10 [x] node: failed MQTT logins hold connection slots during the penalty delay
- found: 2026-12-20, audit | repro: open `max_connections` sockets and send CONNECT with a wrong password on each
- expected / actual: A failed login frees its slot at once and the address is throttled before the Argon2 check. Each failed connection keeps its slot while sleeping up to 30 s after the check, outside the 10 s login timeout, so an unauthenticated client can keep every slot taken. A correct password from the same address is never delayed.
- fix: task 10.8, tests failed_logins_pause_the_address, refused_login_releases_its_slot_at_once

## D-09 [x] core: a peer without an RTT sample is preferred for every WANT
- found: 2026-12-20, audit | repro: `Node::request` ranks peers by `srtt`, and `Peer::default` has `srtt == 0`
- expected / actual: Unknown RTT ranks last and a timed-out WANT moves to another peer. A member that resets its epoch keeps srtt at zero, wins every author it offers and can leave each WANT unanswered, so repair from honest peers never starts.
- fix: task 10.6, tests want_prefers_a_measured_peer, an_unanswered_want_moves_to_another_peer

## D-08 [x] core: a superseded record is accepted again after its topic expired
- found: 2026-12-20, audit | repro: accept seq 1 (long expiry) and seq 2 (short expiry) on one topic, run GC after seq 2 expires, accept seq 1 again
- expected / actual: A record at or below the author's watermark for an absent topic is stale. Only requests to the own node are checked that way, so any member can replay the older value until the author's tombstone arrives, or indefinitely while the author is offline.
- fix: task 10.4, test superseded_record_stays_gone_after_expiry

## D-07 [x] mqtt: a Will can carry the reserved `rtsk-source` user property
- found: 2026-12-20, audit | repro: CONNECT with a Will on a local topic and User Property `rtsk-source`, then drop the connection
- expected / actual: The broker rejects the reserved name as `Node::publish` does. `Broker::will` stores the properties unchecked and subscribers receive a forged P4 source.
- fix: task 10.7, test reserved_source_is_refused_in_wills_and_publications

## D-06 [x] core: an ACK with credit 0 stalls the sender for good
- found: 2026-12-20, audit | repro: `Peer::acknowledged(now, &[(1, 1)], 0)` with an empty flight, then `enqueue` and `poll`
- expected / actual: The sender probes a closed window. With nothing in flight no packet is sent, so no ACK can raise the credit again and the queue stays until either side restarts. The node advertises 0 whenever its UDP input queue is full.
- fix: task 10.5, test zero_credit_probes_with_one_packet

## D-05 [x] core: `_node` is outside every quota
- found: 2026-12-20, audit | repro: accept a `_node` record with a 1 MB unknown JSON field
- expected / actual: Service records fit the reserve of 16 topics and a small size. `Db::store` skips the quota for `_node`, `Status` accepts unknown fields and any number of addresses, and the value is parsed again on every route rebuild.
- fix: task 10.2, tests node_status_limits, own_status_fits_its_limits, own_status_drops_counters_to_fit, new_address_respects_status_limits

## D-04 [x] core: a member's `_node` can claim another member's address
- found: 2026-12-20, audit | repro: member M publishes `_node` listing the address of member V, then V sends any datagram
- expected / actual: A status address that belongs to another member is ignored. It enters M's route list, and `Node::handle` then drops every datagram of V with reason `addr` on each node that stored the status. The same list directs each node's traffic for M to any address M names.
- fix: task 10.3, tests a_status_cannot_take_another_members_address, a_contested_address_goes_to_the_member_that_proves_it, a_proof_takes_an_address_from_an_earlier_claim, an_address_moves_to_a_new_member

## D-03 [x] core: DONE and SUMFULL marks are taken on the peer's word
- found: 2026-12-20, audit | repro: a member sends SUMFULL with a huge mark for another author, then DONE with the same `to` and no records
- expected / actual: A watermark rises only over verified records. `Node::done` bounds `to` by the ceiling taken from the same peer's SUMFULL, so the mark jumps without any signed record, is never lowered, is saved in snapshots and is relayed by honest nodes in their own SUMFULL and DONE. Repair of that author stops everywhere, its new requests to the poisoned node are dropped as stale, a full resync deletes its records, and a poisoned root mark hides a newer manifest from anti-entropy.
- fix: task 10.1, tests done_cannot_raise_a_mark_without_signed_records, done_cannot_raise_a_root_mark_past_the_manifest, refused_offers_do_not_starve_other_authors

## D-01 [-] build: MIPS sysroot unavailable
- Closed by owner decision. MIPS and ARMv7 are outside the supported platform set.

## D-02 [-] node: full database exceeds the provisional 64 MiB budget
- found: 2026-12-20, task 8.1 | repro: full_snapshot in rtsk-node/tests/footprint.rs
- expected / actual: Device-budget qualification was removed from acceptance. A 120 MiB base needs 129192 KiB RSS and 129440 KiB peak with streaming snapshot reads on the test host, excluding the overlay.
- constrained trial: completed with the overlay and paging, peak sampled swap 123.66 MiB in the paired 64 MiB trial. See docs/VALIDATION.md for CPU and memory figures.
