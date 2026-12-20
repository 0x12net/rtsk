# Linux acceptance stand

Build both executables with `cargo build --release --workspace`. Run from the repository root with Python 3.12+, iproute2, nft, unshare, user namespaces and cgroup v2 (cpu and memory delegated). Tests generate real node credentials in private ignored directories under stand/runs. Keep them local and remove after use. Each invocation creates a new directory.

```sh
python3 stand/scenario_test.py
python3 stand/selftest.py
python3 stand/scenario.py delivery --nodes 3 --samples 1
python3 stand/scenario.py delivery --loss 5 --samples 40
python3 stand/scenario.py revoke --loss 5
python3 stand/scenario.py restart
cargo test --release -p rtsk-sim mixed_load_hour -- --ignored
YGGTAIL=/absolute/path/to/yggtail python3 stand/scenario.py delivery --overlay
```

The default is 30 network namespaces behind a bridge. Each has its own localhost MQTT broker and an independent MQTT 5 watcher. The scenario invokes admin, invite and join using private terminals, then appends local listen settings and an isolated bench user to the generated configurations. Underlay delay is 1–20 ms. Add `--overlay` for yggtail, which requires /dev/net/tun. The two-node overlay trial is in [OVERLAY](../docs/OVERLAY.md).

| Scenario | Checks |
|---|---|
| delivery | One publication per node every 10 s. Check complete arrival and 99% remote latency ≤100 ms at zero loss, or 99.9% complete within 6 s with loss. |
| subs | Reconnect and replay retained values. |
| partition | Split into halves for 600 s and require complete delivery, equal summary digests and identical author marks within 60 s of healing. |
| coldstart, restart | Stop the whole network gracefully or kill the last broker. Allow 10 s from launch through retained replay. The restart test isolates the crashed broker during replay, then heals the link and tests recovery from an older snapshot with a 60 s convergence deadline. |
| join | Populate --nodes initial authors with four nearly 1 MiB records each, staggered by 1.5 seconds. Admit one extra node on a 10 Mbit/s link. The four-minute timer runs from launch through replay and a replica size check. The new node must then publish successfully and the replicas must converge. |
| revoke | Within 10 s of loading the manifest require all serials to change and the excluded broker to reject a publication with PUBACK 0x87. Confirm that a new record reaches the remaining subscribers and stays outside the excluded node. |
| rotate | Distribute both root transitions and verify each serial within 10 s. |
| addrchange | Change the last broker address in plain mode, restart and publish. |
| lte | Delay 100–500 ms, loss 3%, 1 Mbit/s and a 60 s interruption. |
| weak | Load nearly 4 MiB per author. Bound the last cgroup to 20% CPU and 64 MiB (provisional, override bytes with MEMORY_MAX). This limit cannot hold 120 MiB of values. |

Use `stand/stand.py --run DIR status --json` while running. Logs and timestamps survive cleanup. Use `stand/stand.py --run DIR exec 1 -- python3 stand/clients/paho.py` or `... -- sh stand/clients/mosquitto.sh` for optional external MQTT probes. These require paho-mqtt v2 or mosquitto_sub respectively. The Rust probe has no external dependencies. `stand/stand.py --help` lists manual commands for fault injection.

The watcher verifies the payload tag and filler. Each receipt logs receive time, logical sample key, send time, actual MQTT topic and payload length. The runner checks the canonical author ID, topic and length, and counts first deliveries. Partition, old snapshot and join recovery also compare the control socket summary and per-author marks. These watermarks describe replication progress. They are not hashes of the record contents.

The default three samples per node are for smoke tests. With 30 nodes and 40 samples, delivery measures 1200 publications. Only the 5% independent loss trial checks C1. The accelerated simulator test runs one virtual hour with six nodes, overlapping network splits, restarts, CPU dips, losses, duplicate packets and large updates. It checks final values and convergence, excluding process memory and physical device endurance.

The harness configures static IPv4 neighbors in each non-NAT namespace because multiple full meshes otherwise exhaust the host's shared dynamic neighbor table. Splits use bridge-port pairs as well as IP pairs to include link-local overlay connections. Before workload generation the runner waits for the expected signed node statuses, live peers and MQTT subscriptions. Enrollment and discovery time are outside publication latency.

In the weak trial each author keeps four large records live. Its remaining 220 quota bytes hold one 99-byte sample and the record overhead. The pilot updates that fifth topic three times, ten seconds apart, and labels each sample separately. Verify that all subscribers received each update and that the measured node still holds at least four MiB per author. The weak node status reports memory and swap counters, including peaks where supported by the kernel. Missing peak counters do not establish that the run avoided swap.

Run `RTSK_SIM_HOURS=72 cargo test --release -p rtsk-sim --test scenarios mixed_load_hour -- --ignored` for the extended virtual run. To use the optional clients on a private three-process test, put mosquitto_sub and mosquitto_pub on PATH and run `python3 rtsk-node/tests/network.py "$PWD/target/release/rtsk" --external` with paho-mqtt 2 available. It checks QoS 2 publication, QoS 1 replay, binary correlation data, content type, expiry and delivery in both directions.

Run `python3 stand/endurance.py .local/stand-results/endurance-24h` with a fresh output directory for the 24-hour process test. Two local nodes exchange retained updates every ten seconds, take snapshots every minute and restart in turn every hour. Each restart checks replay from the other author. The runner saves periodic process counters in samples.jsonl and writes result.json after successful completion.

On an authorized ARM64 device with a native binary, `RTSK_BIN=/path/to/rtsk scripts/check-device.sh` exercises enrollment, replication, MQTT and revocation over loopback. The script needs Python 3 and temporary disk space.

## Small updates during catch-up

```sh
YGGTAIL=/absolute/path/to/yggtail python3 stand/scenario.py mixed --overlay --loss 0
YGGTAIL=/absolute/path/to/yggtail python3 stand/scenario.py mixed --overlay --loss 5
```

With the default 30 members, the last node and its overlay share a 384 MiB memory cap and 20% of a CPU core. Isolate this node while nodes 1–15 each publish two 1,048,400-byte records. Require all 29 connected subscribers to receive the complete set. Restore node 30 with a 10 Mbit/s ingress cap and apply the selected loss only to this ingress. All links have 1–20 ms delay. After the first recovered record, nodes 16–29 each publish three fresh 512-byte values on unique topics at ten-second intervals.

The report separates node 30 from the slowest receipt per publication across the other 29 subscribers. It also counts updates sent before node 30 finished receiving the bulk data. Latencies use first deliveries and nearest-rank percentiles. Missing values remain in the expected count and fail the trial. The 100 ms and six-second counts describe this mixed workload, separate from the C1 and C2 pilot criteria. Retx counts all brokers since startup, including the preparation and isolation phases.

## Tailscale delivery

Install the official Linux binaries `headscale`, `tailscale`, `tailscaled` and `openssl` on PATH. Tested with Headscale 0.29.8 and Tailscale 1.106.6. The last namespace hosts Headscale with a private certificate, temporary enrollment key and embedded DERP. Each broker uses its own Linux TUN interface and an address assigned by Headscale. This exercises native UDP and preserves source addresses. Tailscale's userspace-networking proxy mode has no kernel interface for RTSK to bind.

```sh
python3 stand/scenario.py delivery --nodes 3 --samples 1 --tailscale
STAND_RUN=$(mktemp -d) python3 stand/measure.py --tailscale
```

Keep the run directory private and remove it after inspection. It contains disposable credentials. The probe checks that received UDP datagrams come from the sender's advertised overlay IPv6 address.
