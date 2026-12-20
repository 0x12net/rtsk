# rtsk

A Linux state broker for servers and IoT devices. Every node keeps the latest signed values and serves local MQTT 5.0 clients. Provide mutually reachable UDP endpoints. rtsk authenticates every datagram between members itself but does not encrypt: use a private network or an overlay that encrypts peer traffic when values must stay confidential. Configure the endpoints in rtsk and manage the network separately. Restrict MQTT to trusted local clients.

[Requirements](docs/REQUIREMENTS.md) · [Protocol](docs/PROTOCOL.md) · [MQTT](docs/MQTT.md) · [Verification and limits](docs/VALIDATION.md) · [Stand](stand/README.md)

Supported targets are Linux x86-64 and ARM64. The ARM64 binary has been cross-built. Physical ARM64 testing is outside the release scope.

## Build

Run `cargo build --release -p rtsk-node` and put `target/release/rtsk` on PATH. Run `scripts/check.sh` for local checks and add `--heavy` for simulator scenarios.

Allow room for the whole network database and snapshot loading. A full 30-author replica exceeds 64 MiB even before starting an overlay. See [memory measurements](docs/VALIDATION.md#memory-and-cpu).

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

On each host in a private working directory run `rtsk join pump.invite` with its own invite. Verify the network and name. Join preserves existing configs and keys. Use `--config FILE` to select a different file. Relative paths resolve from the working directory. Use absolute paths if you will start the broker elsewhere. Remove the invite after use. Keep generated key, data, root_keys and bootstrap settings. Run `rtsk passwd` and insert its output in place of HASH in rtsk.yaml. Example additional settings for pump:

```yaml
listen: ["[::]:7400"]
advertise: ["[fd12::2]:7400"]
prefer: ["fd00::/8"]
mtu: 1200
snapshot_period: 5m
mqtt:
  listen: ["127.0.0.1:1883"]
  ws: ["127.0.0.1:8083"]
  max_connections: 256
  users:
    - name: sensor
      hash: 'HASH'
      publish: ["{self}/sensors/#"]
      subscribe: ["{self}/cmd/#"]
log: {level: info, format: text}
```

Use concrete bootstrap and advertised addresses. Omit advertise for automatic selection. MTU is the largest UDP payload this node sends and is published in its status (576–65000); each peer is sent at most the smaller of both values, and every node accepts datagrams up to 65000 bytes. Run `rtsk check`, then `rtsk run`. Check `rtsk status` from the same directory. Logs go to stderr. Use json format for merging by timestamp with scripts/merge-logs.py. Stop with SIGINT or SIGTERM and allow 25 seconds for the snapshot. The data directory holds manifest, trusted-roots.json, snapshot (which also keeps the highest epoch seen of each member), seq (the sequence reservation), epoch (the datagram epoch of the last start) and control.sock. Preserve data including seq and epoch on restarts: a node that lost its epoch relies on its clock having passed the old one, and until then peers refuse its datagrams as replays.

### Verify replication

Use an MQTT 5 client and an account with appropriate permissions. On pump, subscribe to `+/cmd/#` using the pump node ID in place of `+` for a single-device subscription. On gateway, grant an application user publish access to `pump/cmd/#` and publish a retained value to `pump/cmd/start`. With the rule above the pump signs its own value. Its subscribers receive `<pump-id>/cmd/start` with an `rtsk-source` user property. A publisher acknowledgement on gateway only confirms local acceptance.

## Maintain membership

After each edit run `rtsk admin sign`, copy rtsk-admin/manifest.signed to one current member and run `rtsk manifest load manifest.signed` there. Check the manifest serial in each member's _node status.

- To add a member repeat add-node, sign and distribute, then issue its invite with a reachable existing bootstrap and join it.
- To revoke a device run `rtsk admin remove-node pump`, sign and distribute. Removal clears direct references to its name or ID from rules. If an overlay carries the traffic, revoke the device's overlay access too.
- To replace a device key revoke the old identity and add the replacement with a fresh key. If reusing the name, archive its old keys/NAME.key offline before using --generate-key again. Recreate its rules and join into a fresh directory.
- To rotate roots run `rtsk admin add-root` and sign with `--root rtsk-admin/root-1.key`. Distribute and verify every node has both roots. Then run `rtsk admin remove-root OLD_PUBLIC_KEY`, sign with the new root and distribute again. Re-enroll nodes that missed the first step.
- To move to another network or overlay bring up both networks, add new addresses to manifest.yaml, sign and distribute. Update advertise, bootstrap, listen and prefer on each host and restart one at a time. Verify reachability and matching serials before removing old endpoints and retiring the old network.

### Restore the administrator directory

Restore the entire backup on a private host, including the latest signed manifest. Verify the public keys with `rtsk id --key rtsk-admin/root-1.key` and compare them with the trusted roots on a member. Check the new signed serial against the largest serial reported by the nodes before distribution. Keep an offline copy of each active root until every member has installed its replacement.

## Cross-build for Linux ARM64

The supported Linux architectures are x86-64 and ARM64 (AArch64).

```sh
rustup target add aarch64-unknown-linux-musl
RUSTFLAGS="-C linker=rust-lld" cargo build --release --target aarch64-unknown-linux-musl -p rtsk-core -p rtsk-node --features blake3/pure
```

### Local build identification

Run `scripts/build.sh` on Linux x86-64 or `scripts/build.sh arm64` for the cross-build above. Both use Cargo.lock, print the compiler version and checksums and embed the Git revision in the node. A dirty worktree adds the suffix `-dirty`. Ordinary Cargo builds without RTSK_REVISION omit the revision. To compare builds, use the same clean commit, Rust toolchain, target, paths and linker.

### Recovery and diagnostics

A join writes the configuration last. If interrupted before that point, rerun the same command with the same invitation. The key and signed manifest must match exactly. Existing configurations are never overwritten. The destination filesystem must support hard links within a directory.

`rtsk status` includes local diagnostics. The node ID, summary, per-author marks and resource fields are available over the control socket. The summary describes replication progress. Compare actual topic values as well when verifying a restore.

- `resources` reports process RSS, high-water RSS and swap in KiB where Linux exposes them, queued UDP datagrams, outgoing replication work, fragment assembly bytes and the number of P4 decisions.
- `snapshot` reports whether a write is active, successful completion time in Unix milliseconds, elapsed milliseconds and errors since startup. Times are null until the first successful save in the current process.
- `diag` splits remote write refusals into `to.denied.acl`, `to.denied.quota` and other reason codes. These counters are local observations. A publish acknowledgement at the sender does not confirm remote execution.
