# Verification and limits

Use `scripts/check.sh --heavy` for formatting, lint, clippy, workspace tests and the ignored release-mode simulator scenarios. Run `PROPTEST_CASES=100000 cargo test -p rtsk-mqtt` for the longer MQTT parser check. The [namespace stand](../stand/README.md) and [overlay probe](OVERLAY.md) require Linux networking tools.

The workspace checks include the release simulator scenarios. A separate release diagnostic measures a full replica. The Linux ARM64 build produced a static ELF binary. It has not been run on ARM64 hardware.

## Delivery on the plain bridge

The stand ran 30 nodes behind a bridge without an overlay, with link delay from 1 to 20 ms. Without injected loss all 2610 remote deliveries met the 100 ms deadline (C2). With 5% independent loss all 1200 publications reached all 30 subscribers within six seconds (C1).

## Forged and replayed datagrams

The stand `spoof` scenario attacks from a namespace on the same bridge that is not a member. Node 1 is the control and receives nothing from the attacker. Every other node receives in each round forgeries of all eight types with the address and ID of up to four members and a wrong MAC: a REC carrying a genuine signed record of another member, an ACK with credit 0, SUMFULL with maximal marks, WANT, DONE, FRAG, SUM and a HELLO with a body. Each such source also sends a wrong version and a truncated header. From the attacker's own address it gets every type under an unknown ID, and every captured datagram addressed to it from its original source and from the attacker. The attack repeats every three seconds during the pilot load. The last node is then killed, restarted from a snapshot taken after the capture and attacked once more.

| Members | Captured | Datagrams per round | Rounds under load | Remote receipts within 100 ms |
|---:|---:|---:|---:|---:|
| 30 | 3480 | 8149 | 12 | 10440/10440 |

In this run every node's `mac`, `replay`, `member`, `format` and `version` drop counters rose by exactly the datagrams of each kind it was sent, under load and after the restart, and the control's did not rise. Summaries and author marks matched the control's, record counts matched, new subscribers on every node received exactly the published values, and no datagram reached the attacker's address. A replay is dropped before it can move a route; the status does not list routes.

## Memory and CPU

The provisional model uses 64 MiB and 20% of one core for the node and overlay together. The application data alone can reach 120 MiB (30 authors × 4 MiB). The current implementation keeps one in-memory copy per record, shared with outgoing queues and MQTT. Startup streams one record at a time. A device with this much RAM cannot keep the database resident. The cgroup can still operate with sufficient swap.

To isolate the broker, run `cargo test --release -p rtsk-node --test footprint -- --ignored --nocapture`. This diagnostic starts a real process on loopback with an exact 120 MiB application snapshot, checks the status socket, supplies 29 signed remote updates over ten seconds and verifies acknowledgements. The host has no device memory cap in this trial. It excludes an overlay, active MQTT clients and local publications.

| Measurement | Broker only |
|---|---:|
| Process launch through first status response | 741 ms |
| RSS after the updates | 129192 KiB |
| Peak RSS from Linux VmHWM | 129440 KiB |
| Process CPU over 10.01 s | 5.68% of one core including periodic snapshots |

Startup includes snapshot verification and file access with a warm filesystem cache. The CPU sample is short and machine dependent. Test the actual deployment with headroom for reassembly, MQTT, snapshots and overlay buffers.

## Acceptance evidence

Simulator latency uses virtual time. The subscriber boundary there is the core's delivery command. Stand trials observe real MQTT clients in separate network namespaces. A short successful trial does not guarantee the same percentiles on another network.

| Target | Test and observation |
|---|---|
| C1 | At 5% independent loss, all publications reached every node within 6 s in simulation (300/300) and on the plain 30-node stand (1200/1200). The overlay configurations were measured without datagram authentication: the first reached 90/90, the second (native TUN) 89/90 with a late remote receipt of 10.039 s. |
| C2 | Without injected loss, 8700/8700 simulated receipts met 100 ms. On the plain 30-node stand 2610/2610 met the deadline, and 10440/10440 during the 30-node spoof attack. The overlay configurations, measured without datagram authentication, met 2610/2610 each. |
| C3 | After a ten-minute partition on the 20-node overlay stand, application data converged in 51.768 s and the stand verified matching summaries within 60 s. |
| C4 | Simulator covered current, old and missing state. Stand restart and old snapshot checks passed on three nodes in plain and overlay modes. |
| C5 | A new empty node received 30 × 4 MiB in simulation. On a 10 Mbit/s link an invited node received 120 values of 1048400 bytes each from 30 restored donors in 115.407 s with payload verification. |
| C6 | Retained replay on restart passed in the simulator and on the three-node stand within 10 s. Isolated replay took 0.826 s. |
| C7 | Provisional limits and separate process measurements above. Device-budget qualification is outside acceptance. |
| C8 | Core tests check a flipped bit, a wrong pair, replay, reordering, old epochs, unknown senders and HELLO with a body, and that a forged datagram from a member's address and a replayed one from another address change nothing and move no route; property tests fuzz the parser and forged datagrams of every type. The stand spoof scenario passed on 30 nodes (above). |
| C9 | Simulator applied revocation at 30 nodes with 5% loss within 10 s and tested readmission. The plain 30-node trial with 5% loss applied the new serial in 289 ms. The next value reached all 29 remaining subscribers and stayed off the revoked node. Three-node overlay propagation took 136 ms. |
| C10 | The C5 entrant published after synchronization. Two live MQTT observers confirmed its first value. Existing peers needed only a manifest update. |
| C11 | Simulator covered four days offline, ordinary expiry and an expired tombstone after loss of the author's snapshot. |

With 10% independent loss, 2/300 simulated publications exceeded 6 s. With 5% burst loss and mean burst length three, 21/300 exceeded 6 s. All eventually arrived. The independent-loss C1 result does not extend to burst loss.

The 20-node LTE scenario delivered all 60 values after a 60 s outage in 78.35 s. Smaller stand trials covered address changes, subscription replay, cold start and both steps of root rotation. The simulator also tests quota pressure, CPU dips, clone detection and an offline P4 recipient. The stand selftest passed 22 checks. See [the scenario instructions](../stand/README.md) for reproduction.

Earlier concurrent pilot runs yielded 75/90 and 11/90 complete publications within 6 s under host pressure and neighbor table exhaustion. The reported C1 sample uses stable namespace neighbors and waits for initial discovery and subscriptions. The first full join with a FIFO queue delivered 117/120 by 240 s. The C5 measurement uses the same donor snapshots with per-record scheduling among concurrent replies.

## Endurance and interoperability

The simulator completed 72 virtual hours. The 24-hour x86-64 process trial was stopped on 2026-12-20 when it was removed from acceptance.

Paho 2.1.0 and Mosquitto 2.1.2 passed the external MQTT interoperability test.

## Paired C7 diagnostic

Two sequential 30-node overlay runs used the same workload and a 20% single-core quota for the last node and its overlay. All 120 large records and 90 pilot updates reached all subscribers in both trials. On node 30, first publication to core store p99 was 20.50 s at 64 MiB and 55.62 s at 384 MiB. Store to MQTT receipt p99 was 217 and 194 ms respectively. All 3600 large-record deliveries matched a store event in each trial. The respective retry counters reached 9408 and 17150. These single trials observed different network behavior.

At 64 MiB the group used up to 123.66 MiB swap and the broker averaged 1.57% of one core during the pilot. At 384 MiB the group peaked at 198.56 MiB with zero swap and the broker averaged 1.03%.

To collect observations set RTSK_TRACE_STORES=1, MEMORY_MAX in bytes when running the weak scenario. Run stand/c7_metrics.py sample RUN SAMPLES during the trial, then stand/c7_metrics.py report RUN SAMPLES after shutdown. Store times use the core event clock with millisecond precision. Subscriber and publisher timestamps share the stand host clock.

## Fresh MQTT updates during repair

On 30 overlay nodes, node 30 rejoined over a 10 Mbit/s link with 384 MiB shared with its overlay. Fifteen authors supplied 30 large values. Fourteen other authors published 42 small updates during repair. All 30 subscribers received all 72 values in both runs.

| Loss on receiver | Bulk completion after healing | Small updates at node 30 within 100 ms | Within 6 s | Longest small-update delay |
|---|---:|---:|---:|---:|
| 0% | 41.484 s | 41/42 | 42/42 | 3.846 s |
| 5% | 175.887 s | 39/42 | 42/42 | 1.690 s |

Peak group memory was 76,537,856 and 78,843,904 bytes respectively, with zero swap. The six-second target held for the observed fresh updates. The sample size is too small to estimate a 99.9th percentile.
