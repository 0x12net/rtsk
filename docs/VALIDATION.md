# Verification and limits

Use `scripts/check.sh --heavy` for formatting, lint, clippy, workspace tests and the ignored release-mode simulator scenarios. Run `PROPTEST_CASES=100000 cargo test -p rtsk-mqtt` for the longer MQTT parser check. The [namespace stand](../stand/README.md) and [overlay probe](OVERLAY.md) require Linux networking tools.

The regular workspace suite has 81 tests. The release simulator adds 11 ignored scenarios. A separate release diagnostic measures a full replica. The Linux ARM64 build produced a static ELF binary. It has not been run on ARM64 hardware.

## Delivery over yggtail

With 30 nodes and no injected loss, all 2610 remote deliveries met the 100 ms deadline (C2). With 5% loss, all 90 records reached every subscriber within six seconds of publication (C1).

## Memory and CPU

The provisional model uses 64 MiB and 20% of one core for the node and overlay together. The application data alone can reach 120 MiB (30 authors × 4 MiB). The current implementation keeps one in-memory copy per record, shared with outgoing queues and MQTT. During snapshot load the source buffer and decoded records overlap. A device with this much RAM cannot keep the database resident. The cgroup can still operate with sufficient swap.

To isolate the broker, run `cargo test --release -p rtsk-node --test footprint -- --ignored --nocapture`. This diagnostic starts a real process on loopback with an exact 120 MiB application snapshot, checks the status socket, supplies 29 signed remote updates over ten seconds and verifies acknowledgements. The host has no device memory cap in this trial. It excludes an overlay, active MQTT clients and local publications.

| Measurement | Broker only |
|---|---:|
| Process launch through first status response | 188 ms |
| RSS after the updates | 129200 KiB |
| Peak RSS from Linux VmHWM | 251316 KiB |
| Process CPU over 10.01 s | 0.90% of one core |

Startup includes snapshot verification and file access with a warm filesystem cache. The CPU sample is short and machine dependent. Test the actual deployment with headroom for reassembly, MQTT, snapshots and overlay buffers.

## Acceptance evidence

Simulator latency uses virtual time. The subscriber boundary there is the core's delivery command. Stand trials observe real MQTT clients in separate network namespaces. A short successful trial does not guarantee the same percentiles on another network.

| Target | Test and observation |
|---|---|
| C1 | 30 nodes, 5% independent loss. Simulator delivered 300/300 everywhere within 6 s. Plain stand delivered 90/90 everywhere within 6 s, with 2610 remote receipts. |
| C2 | No loss and 1–20 ms delay. All 8700 simulated remote deliveries and 2607/2610 stand receipts met 100 ms. Stand p99 was 25.24 ms. |
| C3 | Simulator matched summaries after a 10-minute split. On a 20-node stand, 1200/1200 application receipts were complete 5.105 s after healing on the plain network and 5.173 s with yggtail. |
| C4 | Simulator covered current, old and missing state. Stand restart and old snapshot checks passed on three nodes in plain and yggtail modes. |
| C5 | A new empty node received 30 × 4 MiB in simulation. On a 10 Mbit/s link an invited node received 120 values of 1048400 bytes each from 30 restored donors in 110.50 s including startup. |
| C6 | Retained replay on restart passed in the simulator and on the three-node stand within 10 s. |
| C7 | Provisional limits and separate process measurements above. Confirmation of the actual device budget is outstanding. |
| C8 | Paired-core, randomized unknown endpoint and simulator tests check unchanged state. Overlay filtering is a separate prerequisite. |
| C9 | Simulator applied revocation at 30 nodes with 5% loss within 10 s and tested readmission. The plain 30-node trial with 5% loss applied the new serial in 331 ms. The next value reached all 29 remaining subscribers and stayed off the revoked node. Three-node yggtail propagation took 136 ms. |
| C10 | The C5 entrant published after synchronization. Two live MQTT observers confirmed its first value. Existing peers needed only a manifest update. |
| C11 | Simulator covered four days offline, ordinary expiry and an expired tombstone after loss of the author's snapshot. |

With 10% independent loss, 2/300 simulated publications exceeded 6 s. With 5% burst loss and mean burst length three, 21/300 exceeded 6 s. All eventually arrived. The independent-loss C1 result does not extend to burst loss.

The 20-node LTE scenario delivered all 60 values after a 60 s outage in 78.35 s. Smaller stand trials covered address changes, subscription replay, cold start and both steps of root rotation. The simulator also tests quota pressure, CPU dips, clone detection and an offline P4 recipient. The stand selftest passed 22 checks. See [the scenario instructions](../stand/README.md) for reproduction.

Earlier concurrent pilot runs yielded 75/90 and 11/90 complete publications within 6 s under host pressure and neighbor table exhaustion. The reported C1 sample uses stable namespace neighbors and waits for initial discovery and subscriptions. The first full join with a FIFO queue delivered 117/120 by 240 s. The C5 measurement uses the same donor snapshots with per-record scheduling among concurrent replies.

## Constrained overlay trial

Run `YGGTAIL=/absolute/path/to/yggtail python3 stand/scenario.py weak --nodes 30 --overlay`. The last broker and its yggtail daemon share a cgroup with memory.max 67108864 and cpu.max 20000 100000. The host allows swapping. The 30 subscribers observed all 120 large records, then 90 smaller updates on separate topics. The driver verified that the constrained node still held at least 120 MiB of records after those updates.

| Metric | Observed |
|---|---:|
| Broker CPU during pilot | 1.53% of one core |
| Combined cgroup CPU | 4.17% of one core |
| Broker RSS before / after pilot | 45292 / 47868 KiB |
| Cgroup memory.peak | 67452928 bytes |
| Highest sampled memory.swap.current | 126996480 bytes |
| OOM kills | 0 |

The memory peak can briefly exceed memory.max under reclaim. Swap samples were taken at two-second intervals. This result shows that the workload finished with paging. It does not demonstrate that the workload fits in 64 MiB of physical memory. The plain stand also delivered all 120 large records with swap enabled. Only the overlay trial above kept all four large records per author through the measured pilot phase.
