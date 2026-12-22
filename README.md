# rtsk

A Linux state broker for servers and IoT devices. Every node keeps the latest signed values and serves local MQTT 5.0 clients. Provide mutually reachable UDP endpoints. rtsk authenticates every datagram between members itself but does not encrypt: use a private network or an overlay that encrypts peer traffic when values must stay confidential. Configure the endpoints in rtsk and manage the network separately. Restrict MQTT to trusted local clients.

[Requirements](docs/REQUIREMENTS.md) · [Protocol](docs/PROTOCOL.md) · [MQTT](docs/MQTT.md) · [Verification and limits](docs/VALIDATION.md) · [Stand](stand/README.md)

Supported targets are Linux x86-64 and ARM64. The ARM64 binary has been cross-built. Physical ARM64 testing is outside the release scope.

## Build

Run `cargo build --release -p rtsk-node` and put `target/release/rtsk` on PATH. Run `scripts/check.sh` for local checks and add `--heavy` for simulator scenarios.

Fuzz a parser with `scripts/fuzz.sh <target> [seconds]` (cargo-fuzz and a nightly toolchain; ten minutes by default). The targets in `fuzz/` (its own workspace, outside `check.sh`) are `record`, `snapshot`, `manifest`, `mqtt` (the MQTT 5 codec), `ws` (WebSocket handshake and frames) and `datagram` (datagrams from a member into the node, under a session the harness opens, so they pass the MAC). The script writes seed corpora built like the unit test inputs into `fuzz/corpus/`; a crash leaves its input in `fuzz/artifacts/<target>/` and becomes a regression unit test in the owning crate.

Allow memory for the whole network database: every node keeps a full replica, up to 120 MiB of values with 30 authors at the 4 MiB quota, plus snapshot loading.

## Create a network

On the administrator host, replace the example addresses with reachable addresses, on the overlay if one encrypts the traffic.

```sh
rtsk admin init --network plant
rtsk admin add-node --name gateway --generate-key --tag controller --addr '[fd12::1]:7400'
rtsk admin add-node --name pump --generate-key --addr '[fd12::2]:7400'
rtsk admin accept-to pump --from tag:controller --paths 'cmd/+'
rtsk admin sign
rtsk admin invite --name gateway --bootstrap '[fd12::2]:7400' --out gateway.invite
rtsk admin invite --name pump --bootstrap '[fd12::1]:7400' --out pump.invite
```

Keep ./rtsk-admin private. Use --dir for another directory. Back up root-*.key, manifest.yaml, manifest.signed and keys/ on encrypted offline storage after changes. Preserve mode 0600 on keys. Transfer each invite privately and send its passphrase separately. Use at least eight characters. For low-memory enrollment use --log2n 12 through 14 with at least 16 characters. Default 16 requires about 64 MiB for scrypt.

For locally held keys run `rtsk keygen --key node.key` on the device and give the administrator the public key from `rtsk id --key node.key`. Use `--pubkey HEX` instead of --generate-key and pass `--key node.key` when joining.

## Join and run

On each host in a private working directory run `rtsk join pump.invite` with its own invite. Verify the network and name. Join preserves existing configs and keys; with an existing config it only replaces data/trust.json (see readmission below). Use `--config FILE` to select a different file. Relative paths resolve from the working directory. Use absolute paths if you will start the broker elsewhere. Remove the invite after use. Keep generated key, data and bootstrap settings; join writes the trusted roots and the manifest into data/trust.json. Run `rtsk passwd` and insert its output in place of HASH in rtsk.yaml. Example additional settings for pump:

```yaml
listen: ["[::]:7400"]
advertise: ["[fd12::2]:7400"]
snapshot_period: 5m
mqtt:
  listen: ["127.0.0.1:1883"]
  ws: ["127.0.0.1:8083"]
  max_connections: 256
  users:
    - name: sensor
      hash: 'HASH'
      publish: ["{self}/sensors/#"]
      subscribe: ["+/_to/{self}/cmd/#"]
log: {level: info, format: text}
```

Use concrete bootstrap and advertised addresses. Omit advertise for automatic selection: every interface address of a wildcard listener except loopback and link-local, the first 8 in interface order (a warning names the rest). There is no MTU setting: datagrams to each address are sized from the MTU of the kernel's route there (576–65000), probed again every 30 s and after a send fails as too large; every node accepts datagrams up to 65000 bytes. Run `rtsk check`, then `rtsk run`. Check `rtsk status` from the same directory. Logs go to stderr. Use json format for merging by timestamp with scripts/merge-logs.py. Stop with SIGINT or SIGTERM and allow 25 seconds for the snapshot. The data directory holds trust.json (the trusted roots and the accepted manifest, replaced whole on every newer manifest; if it is missing or damaged the node does not start, run `rtsk join` again), snapshot, seq (the sequence reservation) and control.sock. Sessions with peers live in memory only: a node that lost its data directory but kept its key is let in again at once. Preserve seq on restarts: a node without seq (also a fresh one) writes only after its first complete sync, which compares its own records, or after one sync period while it has no confirmed session with any member, and then continues 2^32 above the highest own sequence it holds or its peers return.

Keep the system clock synchronized (NTP or similar): rtsk runs no time sync of its own. While the clock is below the build time or the time of the last snapshot, the node signs nothing (MQTT reason 0x80), expires nothing, logs an error every 10 s and `rtsk status` shows `"clock": "behind"`; it resumes once the clock passes that time. A clock that ran ahead leaves its time in the snapshot: to resume at once, stop the node, delete `snapshot` from the data directory (its contents come back by sync) and start it again.

### Verify replication

Use an MQTT 5 client and an account with appropriate permissions. On pump, subscribe to `+/_to/<pump-id>/cmd/#`. On gateway, grant an application user publish access to `pump/cmd/#` and publish a retained value to `pump/cmd/start`. Gateway signs it as its own request `_to/<pump-id>/cmd/start`; the pump's subscribers receive `<gateway-id>/_to/<pump-id>/cmd/start` because the rule above allows gateway for that path. The pump's application acts on it and publishes the result on a pump topic itself ([request and response](docs/MQTT.md#request-and-response-example)). A path the rule does not allow is refused on gateway with 0x87. A publisher acknowledgement on gateway only confirms local acceptance.

### Delivery and the sync period

Every node keeps every record, but a write is pushed at once only to the members whose MQTT clients subscribe to its topic. Each node narrows each subscription to the user's subscribe rights and announces the union of the resulting filters, persistent sessions included, as its record `_sub`: first 10 s after its start, then 1 s after the union changes. A node that gains a filter gets from each author its current records that match, at most once per sync period. Requests (`_to/<B>/...`) always go to B, and statuses and subscriptions to every member. The other members get a write by the periodic sync: each node compares a hash tree of its base with the next member of the ID ring that is up, every fourth time with a random member, and both exchange what the other lacks. A write that misses every push reaches every node within 2⌈(N − 1)/2⌉ + 1 sync periods (31 for 30 members), typically about two thirds of that. So subscribe on the nodes that need a topic fresh, and before its values change: a client that subscribes later gets at once the values its own node holds, which for a topic nobody on that node subscribed to may be up to that bound old.

The sync period is `sync` in manifest.yaml, in whole seconds from 10 to 3600, 60 when absent. To change it, edit manifest.yaml, sign and distribute; each node applies it from its next sync time. A shorter period converges faster and costs each node one tree comparison with a partner per period, about 1.3 KB with 30 members when the trees are equal ([pilot traffic](docs/REQUIREMENTS.md#pilot-traffic)).

## Maintain membership

After each edit run `rtsk admin sign`, copy rtsk-admin/manifest.signed to one current member and run `rtsk manifest load manifest.signed` there. Check the manifest serial in each member's _node status.

- To add a member repeat add-node, sign and distribute, then issue its invite with a reachable existing bootstrap and join it.
- To revoke a device run `rtsk admin remove-node pump`, sign and distribute. Removal clears direct references to its name or ID from rules. Members drop the device at once and tell it nothing: it keeps running on its old manifest, isolated, and its writes reach only its own MQTT clients. Load the new manifest on it too (`rtsk manifest load`) if it is reachable: it saves the manifest and stops with exit code 3 ("not a member, run rtsk join"), and it does not start again with that manifest. If an overlay carries the traffic, revoke the device's overlay access too.
- To readmit a removed device with its key run `rtsk admin add-node --name pump --pubkey HEX --addr ...`, where HEX comes from `rtsk id --key node.key` on the device (a key generated with --generate-key stays in rtsk-admin/keys and the new invite carries it again), sign, distribute and issue a new invite. On the device stop rtsk, run `rtsk join` with the new invite in the same directory and start rtsk again: join keeps rtsk.yaml, node.key and data and replaces only data/trust.json.
- To replace a device key revoke the old identity and add the replacement with a fresh key. If reusing the name, archive its old keys/NAME.key offline before using --generate-key again. Recreate its rules and join into a fresh directory.
- To rotate roots run `rtsk admin add-root` and sign with `--root rtsk-admin/root-1.key`. Distribute and verify every node has both roots (each node keeps the roots of its latest manifest in data/trust.json). Then run `rtsk admin remove-root OLD_PUBLIC_KEY`, sign with the new root and distribute again. Re-enroll nodes that missed the first step.
- To move to another network or overlay bring up both networks, add new addresses to manifest.yaml, sign and distribute. Update advertise, bootstrap and listen on each host and restart one at a time. Verify reachability and matching serials before removing old endpoints and retiring the old network.

### Restore the administrator directory

Restore the entire backup on a private host, including the latest signed manifest. Verify the public keys with `rtsk id --key rtsk-admin/root-1.key` and compare them with the trusted roots on a member. Check the new signed serial against the largest serial reported by the nodes before distribution. Keep an offline copy of each active root until every member has installed its replacement.

## Cross-build for Linux ARM64

The supported Linux architectures are x86-64 and ARM64 (AArch64).

```sh
rustup target add aarch64-unknown-linux-musl
RUSTFLAGS="-C linker=rust-lld" cargo build --release --target aarch64-unknown-linux-musl -p rtsk-core -p rtsk-node --features blake3/pure
```

### Local build identification

Run `scripts/build.sh` on Linux x86-64 or `scripts/build.sh arm64` for the cross-build above. Both use Cargo.lock, print the compiler version and checksums and embed the Git revision in the node. A dirty worktree adds the suffix `-dirty`. Ordinary Cargo builds without RTSK_REVISION omit the revision. The scripts also embed the commit time as RTSK_BUILD_TIME, the earliest system clock the node accepts; ordinary Cargo builds have no such floor. To compare builds, use the same clean commit, Rust toolchain, target, paths and linker.

### Upgrades

Upgrade every node of the network at once. Nodes of different protocol versions drop each other's datagrams (`version` in the counters of `rtsk status`) and exchange nothing until all run the same one. There is no release yet, so builds of different commits may differ in the protocol without a new version number: run one commit everywhere. Stop each node, replace the binary, keep the data directory and start it again. Records written meanwhile reach the others by sync.

### Recovery and diagnostics

A join writes the configuration last. If interrupted before that point, rerun the same command with the same invitation. The key and trust file must match exactly. Existing configurations are never overwritten: with one in place join checks that the key it names is the invite's, replaces data/trust.json from the invite whatever serial it held and changes nothing else; the node must be stopped. The destination filesystem must support hard links within a directory.

`rtsk status` includes local diagnostics: counters, down peers, uptime, records, bytes and members, which the published _node status (addresses, version and manifest serial) does not carry. The node ID, summary (the root of the hash tree that sync compares), `synced` (a sync the node started has completed) and resource fields are available over the control socket. Compare actual topic values as well when verifying a restore.

- `resources` reports process RSS, high-water RSS and swap in KiB where Linux exposes them, queued UDP datagrams, outgoing replication work and fragment assembly bytes.
- `snapshot` reports whether a write is active, successful completion time in Unix milliseconds, elapsed milliseconds and errors since startup. Times are null until the first successful save in the current process.
- `diag` holds local counters such as drops by reason. A publish acknowledgement at the sender confirms only that the request was signed; whether the target's application acted on it shows only in its own reply.
