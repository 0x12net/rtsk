# Verification and limits

Use `scripts/check.sh --heavy` for formatting, lint, clippy, workspace tests and the ignored release-mode simulator scenarios. Run `PROPTEST_CASES=100000 cargo test -p rtsk-mqtt` for the longer MQTT parser check. The [namespace stand](../stand/README.md) requires Linux networking tools.

The workspace checks include the release simulator scenarios. The Linux ARM64 build produced a static ELF binary. It has not been run on ARM64 hardware.

## Delivery on the plain bridge

The stand ran 30 nodes behind a bridge without an overlay, with link delay from 1 to 20 ms. Each node published 40 values. Without injected loss all 34800 remote deliveries met the 100 ms deadline (C2). With 5% independent loss all 1200 publications reached all 30 subscribers within six seconds (C1).

## Forged and replayed datagrams

The stand `spoof` scenario attacks from a namespace on the same bridge that is not a member. Node 1 is the control and receives nothing from the attacker. Every other node receives in each round forgeries of all ten types with the address and ID of up to four members and a wrong MAC, in a random session and in the captured one: a REC carrying a genuine signed record of another member, an ACK with credit 0, SUMFULL with maximal marks, WANT, DONE, FRAG, SUM, an INIT with a nonzero tail, RESP and CONF with random nonces. Each such source also sends a wrong version, a truncated header and an INIT, whose RESP goes back to that member. From the attacker's own address it gets every type under an unknown ID and an INIT in a member's name, and every captured datagram addressed to it from its original source and from the attacker. The attack repeats every three seconds during the pilot load. The last node is then killed, restarted from a snapshot taken after the capture and attacked once more.

| Members | Captured | Datagrams per round | Rounds under load | Remote receipts within 100 ms |
|---:|---:|---:|---:|---:|
| 30 | 3480 | 9396 | 11 | 10440/10440 |

In this run every node's `mac`, `replay`, `member`, `format`, `version` and `session` drop counters rose by exactly the datagrams of each kind it was sent plus the RESPs members sent to its address, under load and after the restart, and the control's rose by those RESPs only. Summaries and author marks matched the control's, record counts matched, new subscribers on every node received exactly the published values, and the attacker's address received exactly one RESP per INIT it sent in a member's name (348) and nothing else. A replay is dropped before it can move a route; the status does not list routes.

## Acceptance evidence

Simulator latency uses virtual time. The subscriber boundary there is the core's delivery command. Stand trials observe real MQTT clients in separate network namespaces. A short successful trial does not guarantee the same percentiles on another network.

| Target | Test and observation |
|---|---|
| C1 | At 5% independent loss, all publications reached every node within 6 s in simulation (300/300) and on the plain 30-node stand (1200/1200). |
| C2 | Without injected loss, 8700/8700 simulated receipts met 100 ms. On the plain 30-node stand 34800/34800 met the deadline, and 10440/10440 during the 30-node spoof attack. |
| C3 | Simulator healed a 30-node split after ten minutes. After a ten-minute partition of the plain 30-node stand into halves, all 90 values reached all 30 subscribers 1.146 s after healing and summaries and author marks agreed within 60 s. |
| C4 | Simulator covered current, old and missing state. Stand restart and old snapshot checks passed on 30 nodes. |
| C5 | A new empty node received 30 × 4 MiB in simulation. On a 10 Mbit/s link an invited node received 120 values of 1048400 bytes each from 30 donors in 110.370 s from launch with payload verification. |
| C6 | Retained replay on restart passed in the simulator and on the 30-node stand within 10 s: 0.388 s from launch after a restart of one node, 6.413 s after a cold start of all 30. |
| C8 | Core tests check a flipped bit, a wrong key, replay, reordering, datagrams of earlier sessions after restarts and a lost data directory, replayed INIT, RESP and CONF, crossing handshakes, unknown senders, and that a forged datagram from a member's address and a replayed one from another address change nothing and move no route; property tests fuzz the parser, every field of INIT, RESP and CONF and forged datagrams of every type. The stand spoof scenario passed on 30 nodes (above). |
| C9 | Simulator applied revocation at 30 nodes with 5% loss within 10 s and tested readmission. The plain 30-node trial with 5% loss applied the new serial in 237 ms. The next value reached all 29 remaining subscribers and stayed off the revoked node. |
| C10 | The C5 entrant published after synchronization. All 31 subscribers received its first value and summaries converged. Existing peers needed only a manifest update. |
| C11 | Simulator covered four days offline, ordinary expiry and an expired tombstone after loss of the author's snapshot. |

With 10% independent loss, 2/300 simulated publications exceeded 6 s. With 5% burst loss and mean burst length three, 21/300 exceeded 6 s. All eventually arrived. The independent-loss C1 result does not extend to burst loss.

The 20-node LTE scenario delivered all 60 values to all 20 subscribers in 79.611 s, including the 60 s outage of the last node. Smaller stand trials covered address changes, subscription replay, cold start and both steps of root rotation. The simulator also tests quota pressure, CPU dips, clone detection and an offline P4 recipient, and completed 72 virtual hours of mixed load. The stand selftest passed 22 checks. See [the scenario instructions](../stand/README.md) for reproduction.

## Interoperability

Paho 2.1.0 and Mosquitto 2.1.2 passed the external MQTT interoperability test.
