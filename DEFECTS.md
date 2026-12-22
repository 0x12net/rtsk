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

## D-30 [x] core: an ACK that restores contact gives an RTT sample as long as the outage
- found: 2026-12-22, task 15.4 | repro: `Peer::lose` sets the retries of the datagrams in flight to zero, so the ACK of one of them after the down state counts as the ACK of a first send
- expected / actual: only first sends measure the RTT / one sample spans the whole outage: the RTO stays near RTO_MAX and the congestion window stops growing for about that long
- fix: task 15.4, repeated_datagrams_give_no_rtt_sample

## D-29 [x] core: a record cut off by a down state never completes by push
- found: 2026-12-22, task 15.4 | repro: a record is partly sent, as fragments or re-cut to a lower MTU, when contact is lost, and contact returns in the same session; `Peer::lose` drops the unsent rest, but the fragments in flight make `Peer::holds` true and the down catch-up skips the record
- expected / actual: the down catch-up delivers it / the fragments are acknowledged, the rest is never sent, and the record arrives only by sync
- fix: task 15.4, a_record_cut_off_by_down_arrives_by_push and lost_contact_keeps_the_lowest_recut_push

## D-28 [x] core: the responder's queue of SYNC replies has no bound
- found: 2026-12-22, review of task 15.3 (from the code, no test yet; older than block 15) | repro: a malicious member never acknowledges and repeats OPEN with a manifest serial or hash unlike ours, which resets `Answer` and its SYNC_QUERIES count, with up to SYNC_QUERIES DESCs after each; `rtsk-core/src/node/sync.rs` `answer` queues every reply in `Peer::syncs`, and `Peer::lose` keeps them
- expected / actual: the replies waiting for one member are bounded / they grow without limit while its datagrams keep restoring contact, each with its vertex and `after` since 15.3
- fix: task 16.1, a_member_that_never_acknowledges_is_bounded and a_query_refused_at_the_limit_is_answered_later

## D-27 [x] core: a fragment refused for lack of an assembly slot is acknowledged and never sent again
- found: 2026-12-22, review of task 14.4 (from the code, no test yet; older than block 14) | repro: one sender has REASSEMBLY_PER_PEER (4) incomplete assemblies at the receiver and sends a FRAG of a fifth record; `rtsk-core/src/node.rs` `message` calls `Peer::receive`, which puts the ID into the ACK set, before `data` refuses the fragment as `reassembly`
- expected / actual: the sender repeats the fragment until a slot is free / the fragment is acknowledged and lost, the record never completes by push and arrives only by sync, and its other fragments hold a slot for REASSEMBLY_TIMEOUT; a large MTU drop makes it more likely, as many records turn into fragments at once
- fix: task 15.2, a_fragment_without_a_slot_is_sent_again and a_full_reassembly_budget_keeps_the_pair_up

## D-26 [x] core: re-cut fragments of a finished record open an assembly that never completes
- found: 2026-12-22, review of task 14.4 (from the code, no test yet) | repro: a record arrives, is refused (`stale`, `quota`, ...) or replaced by a newer version, its ACK is lost and the route MTU drops: the sender's one-byte filler or re-cut tail comes after it; `rtsk-core/src/node.rs` `data` ignores only fragments of records the base holds now (`Db::holds`)
- expected / actual: the fragments are ignored / they open an assembly of the full record length that holds one of the sender's 4 slots and its share of REASSEMBLY_MAX for REASSEMBLY_TIMEOUT (30 s)
- fix: task 15.1, late_fragments_of_a_refused_record_open_no_assembly and late_fragments_of_a_replaced_record_open_no_assembly

## D-25 [x] core: a SYNC reply numbered before the route MTU drops is lost on every retry
- found: 2026-12-22, review of task 14.4 | repro: a NODE or FLAT reply larger than the new MTU is in flight or in `Peer::syncs` when the route MTU drops; `rtsk-core/src/peer.rs` `recut` skips flights without a record job, and queued SYNC frames were sized when they were built
- expected / actual: the reply arrives in the same session, as records do since 14.4 / every retry is lost, the peer is marked down after RETRIES (about 12 s) and the sync fails; docs/PROTOCOL.md Delivery no longer describes this limit
- fix: task 15.3, a_lower_mtu_rebuilds_sync_replies and a_late_original_of_a_rebuilt_reply_is_ignored

## D-24 [x] core: a ring partner can keep a node's first sync incomplete
- found: 2026-12-22, review of SYNC_LONG in block 13 | repro: a malicious ring partner answers each first sync of a new or data-lost node slowly enough to end it incomplete (SYNC_QUERIES or SYNC_LONG) instead of failed; `rtsk-core/src/node/sync.rs` walks the ring only after a failure, so the next attempt goes to the same partner
- expected / actual: the node reaches a complete first sync with another member / it stays in first-contact mode, and without its seq file it cannot sign, as long as the partner wants
- fix: 14.2 walks on after incomplete attempts until the first complete sync.

## D-23 [x] core: an own record refused while the seq file is lost does not raise the next sequence
- found: 2026-12-22, review of the lost seq fix in block 13 | repro: a node without its seq file receives in its first sync an own record refused as `quota` or `future`; `rtsk-core/src/node.rs` counts only signed-and-accepted own records as seen, and the refusal memory keeps `version`/`node` in `node/sync.rs` from asking for it again
- expected / actual: the next sequence goes above every own sequence the network holds / the comparison of the own vertex counts as done without that record, and settle can choose a next sequence at or below it, reusing a sequence
- fix: 14.1 counts own sequences after signature verification even when the record is refused.

## D-22 [x] core: a failed GC tombstone loses the shadow, and the replaced version can come back
- found: 2026-12-21, task 13.1 | repro: an own record expires before its shadow_until while the tombstone write fails (quota, or a sequence reservation pending); `rtsk-core/src/node.rs` `tick` removes the record and its shadow in `db.gc` and inserts the shadow again only when the write succeeds
- expected / actual: the shadow is kept and the tombstone retried at the next GC / the shadow is gone, no tombstone is ever signed, and a node that still holds the replaced longer-lived version spreads it again
- design (13.1): the author keeps shadow_until and retries the GC tombstone at each GC until it is accepted locally; 13.5 codes it
- fix: task 13.5, rtsk-core `a_gc_tombstone_is_retried`

## D-21 [x] node: a backward step of the system clock delays MQTT will delivery and session expiry
- found: 2026-12-20, review of task 12.4 | repro: connect a client with a will delay or session expiry, step the system clock back one hour; `rtsk-node/src/mqtt.rs` `now()` is wall-clock seconds and drives the will `due` and session `until` in `rtsk-mqtt/src/broker.rs`
- expected / actual: the will is sent and the session expires after their intervals / both are delayed by the size of the step (the D-19 class in the MQTT layer); message expiry tied to record `expires` must stay on Unix time
- fix: commit `fix: MQTT timers on the monotonic clock (D-21)`, rtsk-mqtt `timers_ignore_wall_clock_steps`

## D-20 [x] core: a deleted record comes back when repair of its author runs after the tombstone expired
- found: 2026-12-20, task 12.4 | repro: heavy test `expired_tombstone_after_author_loses_snapshot` with 1 s instead of 2*SUM_PERIOD before the clock step
- expected / actual: a deleted record does not come back / node 1's mark for A stays below A's tombstone; its repair of A runs only after the tombstone expired and was collected everywhere, A's DONE is refused as `unverified`, the mark stays 0 until A writes again, and node 1 accepts the deleted record from node 2 restored from an old snapshot
- fix: task 13.5: marks are gone and a tombstone outlives every version it supersedes, rtsk-core `a_deleted_record_does_not_return_after_app_ttl`; an author that lost its data deletes with APP_TTL only, the documented limit that the simulator `expired_tombstone_after_author_loses_snapshot` now asserts

## D-19 [x] core: a backward step of the system clock stalls every protocol timer
- found: 2026-12-20, audit | repro: run a node, step the system clock back by one hour (an RTC ahead of NTP at boot); `Node::tick` and `Node::udp` get Unix milliseconds from `SystemTime` (rtsk-node/src/runtime.rs `now`)
- expected / actual: Retries, SUM rounds, status publication, WANT timeouts and ACK delays keep their periods. The core uses the same wall clock for timers and record lifetimes: `sum_due`, `node_due` and `gc_due` lie an hour ahead, `Peer::poll` sees `now - f.time` saturate to zero and retransmits nothing, so delivery and repair stop until the clock catches up.
- fix: task 12.4, `timers_ignore_wall_clock_steps`, simulator `wall_clock_steps`

## D-18 [x] core: datagrams sent before a peer's new epoch is seen collide with the IDs that follow it
- found: 2026-12-20, task 11.6 | repro: A pushes to B; B restarts (new epoch, fresh receive state for A); A's datagrams with old IDs k.. sent before B's first new datagram reaches A land in B's window; A then sees the new epoch, resets the pair and numbers from one again (test readmission_clears_an_epoch_ahead_of_the_clock shows it)
- expected / actual: Every record A sends after the reset reaches B. B takes A's new IDs up to k again as duplicates: it acknowledges them without processing, A counts them delivered, and the records arrive only by repair; a DONE of a repair stream whose RECs were eaten is refused, and that offer waits for a newer signed record of the author, so healing can take minutes.
- fix: task 11.7, the own IDs to a peer continue across its restart and every node resyncs its receive state at each peer's first new numbered datagram after its own start, keeping earlier IDs open; tests pushes_across_a_peer_restart_all_arrive, a_peer_restart_keeps_the_own_ids, resume_keeps_earlier_ids_open

## D-17 [x] core: datagrams captured before a restart are accepted again in the persisted epoch
- found: 2026-12-20, task 11.4 review | repro: capture datagrams c1 < c2 of member A to node B in epoch E; restart B from a snapshot (it keeps only epoch E of A); replay c1, then c2 from another address
- expected / actual: A restarted node refuses datagrams it already took before the restart. The snapshot kept the peer epoch but no counters, so every captured datagram of epoch E was accepted once: c2 moved B's route to A to the replaying address until A's next datagram; an old ACK acknowledged B's renumbered jobs, an old REC/FRAG ID marked A's real ID as a duplicate.
- fix: task 11.4, the snapshot keeps the highest counter per peer; tests restored_window, a_restored_node_keeps_peer_epochs (after a crash only datagrams since the last snapshot remain replayable once, without moving the route on the first)

## D-16 [x] core: unauthenticated HELLO fragments can keep a removed node from its manifest
- found: 2026-12-20, task 11.2 review | repro: send 4 single-fragment HELLOs with fresh hashes and total HELLO_MAX between two fragments of a real manifest, or one junk "manifest" with a huge seq per HELLO_CHECK
- expected / actual: A removed or outside node assembles the manifest a member sends it. The HELLO slot evicts the assembly that waited longest, so junk evicts a partial real manifest; each junk fragment also allocates about 74 KB; junk that passes the stale check takes the signature budget and the real manifest is dropped as `busy`. Members resend only once per MANIFEST_REPLY.
- fix: task 11.3, tests a_hello_with_data_is_refused, a_hello_carrying_a_manifest_is_refused, a_removed_member_learns_its_removal_through_loss, a_silent_removed_member_is_forgotten_after_retries

## D-15 [x] core: a spoofed datagram from an unknown sender is answered with the whole manifest
- found: 2026-12-20, task 11.2 review | repro: send one 46-byte datagram with an unknown sender ID and a spoofed source address to a member
- expected / actual: A reply is no larger than the request, or the request must be padded. The member sends the manifest in HELLO fragments, up to 64 KiB, to the source (reflection amplification of up to about 1000x now that source addresses are not authenticated); the `replies` map is also a global cap of INPUT_QUEUE, so 1024 junk sources block every reply for MANIFEST_REPLY.
- fix: task 11.3, tests an_unknown_sender_gets_no_reply, excluded_then_return, readmission_while_the_removal_is_pending, readmission_after_a_lossy_removal

## D-14 [x] core: a datagram larger than the receiver's MTU is dropped
- found: 2026-12-20, task 10.11 review | repro: node A with mtu 1200 sends a 1000-byte REC to node B with mtu 576
- expected / actual: Nodes with different MTUs exchange records, or the docs require one MTU for the whole network. `Msg::parse` (wire.rs) refuses any datagram longer than the receiver's own MTU, so B drops every unfragmented REC from A between 577 and 1200 bytes; README.md and PROTOCOL.md describe MTU only as a per-node limit.
- fix: task 10.12, tests mixed_mtus_push_and_repair, a_peer_gets_at_most_its_mtu, a_datagram_above_the_own_mtu_is_accepted, a_restarted_peer_gets_the_minimum_until_its_new_status, a_restored_node_forgets_peer_mtus_until_new_statuses, summary_pages_follow_the_peer_mtu

## D-13 [x] core: a status larger than one datagram cannot prove a new address
- found: 2026-12-20, task 10.3 review | repro: a member whose signed `_node` exceeds the MTU moves to an address outside the manifest
- expected / actual: The member reaches peers from the new address. `Node::new_address` accepts only one unfragmented REC, so such a status never proves the address and peers drop the member's datagrams with `addr` until its old status expires.
- fix: task 10.11, test a_replayed_or_late_datagram_does_not_move_the_route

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
- fix: task 10.2, tests node_status_limits, own_status_fits_its_limits, own_status_drops_counters_to_fit, a_status_with_too_many_addresses_is_refused

## D-04 [x] core: a member's `_node` can claim another member's address
- found: 2026-12-20, audit | repro: member M publishes `_node` listing the address of member V, then V sends any datagram
- expected / actual: A status address that belongs to another member is ignored. It enters M's route list, and `Node::handle` then drops every datagram of V with reason `addr` on each node that stored the status. The same list directs each node's traffic for M to any address M names.
- fix: task 10.3, tests a_status_cannot_take_another_members_address, a_shared_status_address_routes_each_member_by_its_own_datagrams, an_address_moves_to_a_new_member

## D-03 [x] core: DONE and SUMFULL marks are taken on the peer's word
- found: 2026-12-20, audit | repro: a member sends SUMFULL with a huge mark for another author, then DONE with the same `to` and no records
- expected / actual: A watermark rises only over verified records. `Node::done` bounds `to` by the ceiling taken from the same peer's SUMFULL, so the mark jumps without any signed record, is never lowered, is saved in snapshots and is relayed by honest nodes in their own SUMFULL and DONE. Repair of that author stops everywhere, its new requests to the poisoned node are dropped as stale, a full resync deletes its records, and a poisoned root mark hides a newer manifest from anti-entropy.
- fix: task 10.1, tests done_cannot_raise_a_mark_without_signed_records, done_cannot_raise_a_root_mark_past_the_manifest, refused_offers_do_not_starve_other_authors

## D-01 [-] build: MIPS sysroot unavailable
- Closed by owner decision. MIPS and ARMv7 are outside the supported platform set.

## D-02 [-] node: full database exceeds the provisional 64 MiB budget
- found: 2026-12-20, task 8.1 | repro: a 120 MiB base on the test host
- expected / actual: within 64 MiB / 129192 KiB RSS with streaming snapshot reads
- won't fix: device-budget qualification is not part of acceptance (C7 is dropped)
