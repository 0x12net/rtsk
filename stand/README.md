# Linux acceptance stand

Build both executables with `cargo build --release --workspace`. Run from the repository root with Python 3.12+, iproute2, nft, unshare, user namespaces and cgroup v2 (cpu delegated). Tests generate real node credentials in private ignored directories under stand/runs. Keep them local and remove after use. Each invocation creates a new directory. STAND_RUNS names another place for them: from a git worktree the control socket paths under stand/runs exceed the limit of Linux (107 bytes), and a scenario stops with a message before it starts anything. Use a short private directory, for example `STAND_RUNS=~/.cache/rtsk-runs`.

```sh
python3 stand/scenario_test.py
python3 stand/selftest.py
python3 stand/scenario.py delivery --nodes 3 --samples 1
python3 stand/scenario.py delivery --loss 5 --samples 40
python3 stand/scenario.py revoke --loss 5
python3 stand/scenario.py partition
python3 stand/scenario.py restart
python3 stand/scenario.py join
python3 stand/scenario.py spoof
cargo test --release -p rtsk-sim mixed_load_hour -- --ignored
```

The default is 30 network namespaces behind a bridge. Each has its own localhost MQTT broker and an independent MQTT 5 watcher subscribed to `+/bench/#`, so every node subscribes to every publication. The scenario invokes admin, invite and join using private terminals, then appends local listen settings and an isolated bench user to the generated configurations. Link delay is 1–20 ms.

The manifest sets the sync period to `--sync` seconds, 10 by default, to keep runs short; the convergence bound of N members is then (2⌈(N − 1)/2⌉ + 1) × 10 s, 310 s for 30 and 50 s for 5 ([sync](../docs/PROTOCOL.md#sync)). Before any publication the runner waits until every node has a subscriber, no down peer, a completed sync and the status and `_sub` of every node, so each publication is pushed to every subscriber at once: a node writes its `_sub` only 10 s (SUB_START) after its start, and a publication before that reaches the others by sync alone.

| Scenario | Checks |
|---|---|
| delivery | One publication per node every 10 s. Check complete arrival and 99% remote latency ≤100 ms at zero loss (C2), or 99.9% complete at every subscriber within 6 s with loss (C1 with `--loss 5`). |
| subs | Reconnect and replay retained values. |
| partition | Split into halves for 600 s and require, within the convergence bound of healing, complete delivery to every subscriber (the down catch-up pushes each half's values) and equal tree roots (`summary`) with a completed sync on every node (C3; stand records live three days, so none is near expiry). |
| coldstart, restart | Stop the whole network gracefully or kill the last broker. Allow 10 s from launch through retained replay (C6). The restart test isolates the crashed broker during replay, then heals the link, publishes one more value on it and restarts it from the older snapshot: within the convergence bound it must complete its first sync, replay the newer own value the snapshot lacks and agree on the tree root with every node (C4). |
| join | Populate --nodes initial authors with four nearly 1 MiB records each, staggered by 1.5 seconds. Admit one extra node on a 10 Mbit/s link. The four-minute timer runs from launch through replay and a replica size check. The entrant gets the base by sync from its partners. It must then publish successfully to every subscriber within 60 s and the tree roots must agree within the convergence bound (C5, C10). |
| revoke | Within 10 s of loading the manifest at 5% loss (`--loss 5`) require the serial of every remaining member to change (C9). Confirm that a new record reaches the remaining subscribers and stays outside the removed node, which is not told and keeps its serial. Loading the removal on the removed node stops it. Readmit it with the same key through a new invite and `rtsk join`, and require it to receive the records. |
| rotate | Distribute both root transitions and verify each serial within 10 s. |
| addrchange | Change the last broker address, restart and publish. |
| mtu | The last node's interface and the routes of the others to it get an MTU of 1000 after start; every node publishes 1300-byte values. Check complete arrival within 60 s: datagrams to and from the last node are sized from the route MTU, the others stay whole. |
| lte | Delay 100–500 ms, loss 3%, 1 Mbit/s and a 60 s interruption. |
| spoof | Five members by default and an attacker namespace without a node on the same bridge. Capture datagrams between members on the bridge. Send every member but node 1, the control, forgeries of every type with a member's address and ID in a random session and in the captured one (REC, FRAG, ACK, a SYNC of each op OPEN, DESC, WANT, ROOT, NODE, FLAT and DONE, the unused type 5, a bad INIT, RESP and CONF), a wrong version, a truncated header and an INIT; every type under an unknown ID and an INIT in a member's name from the attacker's address (a spoofed INIT to a receiver that does not know the attacker); and every captured datagram addressed to it from its original source and from the attacker. Repeat during the pilot load, then kill the last node, restart it from a snapshot taken after the capture and attack once more: captured datagrams of its sessions are now of no current session. Require each node's drop counters (`mac`, `replay`, `member`, `format`, `version`, `session`, `sync`) to rise by exactly the datagrams it was sent plus the RESPs members reflect to its address (`replay`), the control's by those RESPs only (a wrong MAC is refused before a SYNC body is read, so `sync` stays put and type 5 is `format` whoever the sender), 99% remote latency ≤100 ms, tree roots equal to the control's within the convergence bound, unchanged values replayed to new subscribers, and at the attacker's address exactly one 78-byte RESP per INIT it sent in a member's name and nothing else. Lossless only: a replay of a datagram lost on the way would be its first delivery. |

The spoof attacker sends raw IPv4 packets with any source address from its namespace, and the capture reads a packet socket in the bridge namespace; both need only the capabilities of the stand's user namespace. Node status does not list routes. A replay is dropped before it can move a route, so the exact `replay` count shows that none moved, and a route moved to the attacker would bring it datagrams.

Use `stand/stand.py --run DIR status --json` while running. Logs and timestamps survive cleanup. Use `stand/stand.py --run DIR exec 1 -- python3 stand/clients/paho.py` or `... -- sh stand/clients/mosquitto.sh` for optional external MQTT probes. These require paho-mqtt v2 or mosquitto_sub respectively. The Rust probe has no external dependencies. `stand/stand.py --help` lists manual commands for fault injection.

The watcher verifies the payload tag and filler. Each receipt logs receive time, logical sample key, send time, actual MQTT topic and payload length. The runner checks the canonical author ID, topic and length, and counts first deliveries. Partition, old snapshot and join recovery also compare the control socket summary, the root of the node's hash tree.

The default three samples per node are for smoke tests. With 30 nodes and 40 samples, delivery measures 1200 publications. Only the 5% independent loss trial checks C1. The accelerated simulator test runs one virtual hour with six nodes, overlapping network splits, restarts, CPU dips, losses, duplicate packets and large updates. It checks final values and convergence.

The harness configures static IPv4 neighbors in each non-NAT namespace because multiple full meshes otherwise exhaust the host's shared dynamic neighbor table. Splits use bridge-port pairs as well as IP pairs to include link-local traffic. Before workload generation the runner waits for the expected signed node statuses, live peers and MQTT subscriptions. Enrollment and discovery time are outside publication latency.

Run `RTSK_SIM_HOURS=72 cargo test --release -p rtsk-sim --test scenarios mixed_load_hour -- --ignored` for the extended virtual run. To use the optional clients on a private three-process test, put mosquitto_sub and mosquitto_pub on PATH and run `python3 rtsk-node/tests/network.py "$PWD/target/release/rtsk" --external` with paho-mqtt 2 available. It checks QoS 2 publication, QoS 1 replay, binary correlation data, content type, expiry and delivery in both directions.

On an authorized ARM64 device with a native binary, `RTSK_BIN=/path/to/rtsk scripts/check-device.sh` exercises enrollment, replication, MQTT and revocation over loopback. The script needs Python 3 and temporary disk space.

## Small updates during catch-up

```sh
python3 stand/scenario.py mixed --loss 0
python3 stand/scenario.py mixed --loss 5
```

With the default 30 members, the last node is limited to 20% of a CPU core. Isolate this node while nodes 1–15 each publish two 1,048,400-byte records. Require all 29 connected subscribers to receive the complete set. Restore node 30 with a 10 Mbit/s ingress cap and apply the selected loss only to this ingress. All links have 1–20 ms delay. After the first recovered record, nodes 16–29 each publish three fresh 512-byte values on unique topics at ten-second intervals.

The report separates node 30 from the slowest receipt per publication across the other 29 subscribers. It also counts updates sent before node 30 finished receiving the bulk data. Latencies use first deliveries and nearest-rank percentiles. Missing values remain in the expected count and fail the trial. The 100 ms and six-second counts describe this mixed workload, separate from the C1 and C2 pilot criteria. Retx counts all brokers since startup, including the preparation and isolation phases.
