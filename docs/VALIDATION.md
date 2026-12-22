# Verification and limits

Use `scripts/check.sh --heavy` for formatting, lint, clippy, workspace tests and the ignored release-mode simulator scenarios. Run `PROPTEST_CASES=100000 cargo test -p rtsk-mqtt` for the longer MQTT parser check. The [namespace stand](../stand/README.md) requires Linux networking tools.

The workspace checks include the release simulator scenarios. The Linux ARM64 build produced a static ELF binary. It has not been run on ARM64 hardware.

## Delivery on the plain bridge

The stand ran 30 nodes behind a bridge without an overlay, with link delay from 1 to 20 ms and a sync period of 10 s. Every node had a subscriber to every publication, and publishing began once every node held the `_sub` of every node. Each node published 40 values. Without injected loss all 34800 remote deliveries met the 100 ms deadline (C2). With 5% independent loss all 1200 publications reached all 30 subscribers within six seconds (C1).

## Forged and replayed datagrams

The stand `spoof` scenario attacks from a namespace on the same bridge that is not a member. Node 1 is the control and receives nothing from the attacker. Every other node receives in each round forgeries of every type with the address and ID of up to four members and a wrong MAC, in a random session and in the captured one: a REC carrying a genuine signed record of another member, a FRAG, an ACK with credit 0, a SYNC of each op (OPEN claiming the newest manifest, DESC of the root, WANT of a whole author, a busy ROOT, a NODE listing every author, a FLAT with a maximal sequence, DONE), a datagram of the unused type 5, an INIT with a nonzero tail, RESP and CONF with random nonces. Each such source also sends a wrong version, a truncated header and an INIT, whose RESP goes back to that member. From the attacker's own address it gets every type under an unknown ID and an INIT in a member's name, and every captured datagram addressed to it from its original source and from the attacker. The attack repeats every three seconds during the pilot load. The last node is then killed, restarted from a snapshot taken after the capture and attacked once more.

| Members | Captured | Datagrams per round | Rounds under load | Remote receipts within 100 ms |
|---:|---:|---:|---:|---:|
| 30 | 3200 | 9878 | 10 | 10440/10440 |

In this run every node's `mac`, `replay`, `member`, `format`, `version`, `session` and `sync` drop counters rose by exactly the datagrams of each kind it was sent plus the RESPs members sent to its address, under load and after the restart, and the control's rose by those RESPs only: a wrong MAC is refused before a SYNC body is read, and the unused type is `format` whoever the sender. Tree roots matched the control's, record counts matched, new subscribers on every node received exactly the published values, and the attacker's address received exactly one RESP per INIT it sent in a member's name (319) and nothing else. A replay is dropped before it can move a route; the status does not list routes.

## Acceptance evidence

Simulator latency uses virtual time. The subscriber boundary there is the core's delivery command. Stand trials observe real MQTT clients in separate network namespaces. A short successful trial does not guarantee the same percentiles on another network.

| Target | Test and observation |
|---|---|
| C1 | 30 nodes at the pilot rate in simulation, even nodes subscribed to everything and odd ones to nothing: at 5% independent loss all 17400 subscriber deliveries of 40 rounds came within 6 s, and every update reached every node 1.1 sync periods after the end of the run (10 s after the last write), within the bound of 31. On the plain 30-node stand, with every node subscribed, 1200/1200 publications reached every subscriber within 6 s. |
| C2 | Without injected loss, 4350/4350 simulated subscriber receipts met 100 ms. On the plain 30-node stand 34800/34800 met the deadline, and 10440/10440 during the 30-node spoof attack. |
| C3 | Simulator healed a 30-node split after ten minutes, half the nodes subscribed to nothing: the trees were equal 1.8 sync periods after healing. After a ten-minute partition of the plain 30-node stand into halves, all 90 values reached all 30 subscribers 2.088 s after healing and the tree roots agreed 0.052 s later. |
| C4 | Simulator restarted a node with current, old and missing state: its first sync completed 200, 300 and 400 ms after the restart, after which it held its own records and its partner's, and its next write superseded its earlier ones on every node without a clone. Stand restart and old snapshot checks passed on 30 nodes. |
| C5 | A new empty node received 30 × 4 MiB by sync from one replica in simulation. On a 10 Mbit/s link, with a sync period of 60 s, an invited node received 120 values of 1048400 bytes each in 110.671 s from launch, in its first sync, with payload verification. |
| C6 | Retained replay on restart passed in the simulator and on the 30-node stand within 10 s: 0.326 s from launch after a restart of one node, 6.695 s after a cold start of all 30 with four other stand scenarios on the same host. |
| C8 | Core tests check a flipped bit, a wrong key, replay, reordering, datagrams of earlier sessions after restarts and a lost data directory, replayed INIT, RESP and CONF, crossing handshakes, unknown senders, and that a forged datagram from a member's address and a replayed one from another address change nothing and move no route; property tests fuzz the parser, every field of INIT, RESP and CONF, every SYNC op and forged datagrams of every type. The stand spoof scenario passed on 30 nodes (above). |
| C9 | Simulator applied revocation at 30 nodes with 5% loss within 10 s, kept the revoked member isolated in both directions for two sync periods and tested readmission. The plain 30-node trial with 5% loss applied the new serial in 297 ms. The next value reached all 29 remaining subscribers and stayed off the revoked node. |
| C10 | The C5 entrant published after its first sync. All 31 subscribers received its first value and the tree roots agreed. Existing peers needed only a manifest update. |
| C11 | Simulator covered four days offline: the first complete sync after the return left the node with the current records, the deletion made while it was away included. It also covered ordinary expiry and an expired tombstone after loss of the author's snapshot. |

With 10% independent loss, 0/4350 simulated subscriber receipts exceeded 6 s. With 5% burst loss and mean burst length three, 14/4350 exceeded 6 s. All reached every node within 2.2 sync periods after the run. The independent-loss C1 result does not extend to burst loss.

A write with one subscriber among 30 simulated nodes sends one REC of 263 bytes, to that subscriber, and draws one ACK of 54 bytes; the other members get it by sync ([pilot traffic](REQUIREMENTS.md#pilot-traffic)).

The 20-node LTE scenario delivered all 60 values to all 20 subscribers in 60.290 s, including the 60 s outage of the last node. On 30 nodes with a link lowered to an MTU of 1000, all 90 values of 1300 bytes reached all 30 subscribers, and so did the values published after an address change. Smaller stand trials covered subscription replay, cold start and both steps of root rotation. The simulator also tests quota pressure, CPU dips, clone detection and an offline P4 recipient, and completed 72 virtual hours of mixed load. The stand selftest passed 22 checks. See [the scenario instructions](../stand/README.md) for reproduction.

## Interoperability

Paho 2.1.0 and Mosquitto 2.1.2 passed the external MQTT interoperability test.
