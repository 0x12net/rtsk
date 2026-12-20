# Linux acceptance stand

Build both executables with `cargo build --release --workspace`. Run from the repository root with Python 3.12+, iproute2, nft, unshare, user namespaces and cgroup v2 (cpu and memory delegated). Tests generate real node credentials in private ignored directories under stand/runs. Keep them local and remove after use. Each invocation creates a new directory.

```sh
python3 stand/selftest.py
python3 stand/scenario.py delivery --nodes 3 --samples 1
python3 stand/scenario.py delivery --loss 5 --samples 40
YGGTAIL=/absolute/path/to/yggtail python3 stand/scenario.py delivery --overlay
```

The default is 30 network namespaces behind a bridge. Each has its own localhost MQTT broker and an independent MQTT 5 watcher. The scenario invokes admin, invite and join using private terminals, then appends local listen settings and an isolated bench user to the generated configurations. Underlay delay is 1–20 ms. Add `--overlay` for yggtail, which requires /dev/net/tun. The two-node overlay trial is in [OVERLAY](../docs/OVERLAY.md).

| Scenario | Checks |
|---|---|
| delivery | One publication per node every 10 s. Check complete arrival and 99% remote latency ≤100 ms at zero loss, or 99.9% complete within 6 s with loss. |
| subs | Reconnect and replay retained values. |
| partition | Split into halves for 600 s and check delivered sets within 60 s of healing. |
| coldstart, restart | Stop the whole network gracefully or kill the last broker, restart, require retained replay, then restore an old snapshot on the crashed broker. |
| join | Populate --nodes initial authors with four nearly 1 MiB records each, staggered by 1.5 seconds. Admit one extra node on a 10 Mbit/s link. The four-minute timer begins at broker startup. |
| revoke | Remove the last node under load and check a subsequent publication stays outside it. |
| rotate | Distribute both root transitions and verify each serial within 10 s. |
| addrchange | Change the last broker address in plain mode, restart and publish. |
| lte | Delay 100–500 ms, loss 3%, 1 Mbit/s and a 60 s interruption. |
| weak | Load nearly 4 MiB per author. Bound the last cgroup to 20% CPU and 64 MiB (provisional, override bytes with MEMORY_MAX). This limit cannot hold 120 MiB of values. |

Use `stand/stand.py --run DIR status --json` while running. Logs and timestamps survive cleanup. Use `stand/stand.py --run DIR exec 1 -- python3 stand/clients/paho.py` or `... -- sh stand/clients/mosquitto.sh` for optional external MQTT probes. These require paho-mqtt v2 or mosquitto_sub respectively. The Rust probe has no external dependencies. `stand/stand.py --help` lists manual commands for fault injection.

A delivery set check covers the application data. It does not compare internal watermarks. Review broker logs and verify the sample count and workload before claiming a production criterion.

The harness configures static IPv4 neighbors in each non-NAT namespace because multiple full meshes otherwise exhaust the host's shared dynamic neighbor table. Splits use bridge-port pairs as well as IP pairs to include link-local overlay connections. Before workload generation the runner waits for the expected signed node statuses, live peers and MQTT subscriptions. Enrollment and discovery time are outside publication latency.

In the weak trial each author keeps four large records live. Its remaining 220 quota bytes hold one 99-byte sample and the record overhead. The pilot updates that fifth topic three times, ten seconds apart, and labels each sample separately. Verify that all subscribers received each update and that the measured node still holds at least four MiB per author. Check swap usage separately when interpreting memory.max.
