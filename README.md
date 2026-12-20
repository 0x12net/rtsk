# rtsk

A Linux state broker for servers and IoT devices. Every node keeps the latest signed values and serves local MQTT 5.0 clients. Run UDP over yggtail or Tailscale. The overlay must encrypt traffic and authenticate source addresses. Restrict MQTT to trusted local clients.

[Requirements](docs/REQUIREMENTS.md) · [Protocol](docs/PROTOCOL.md) · [MQTT](docs/MQTT.md)

## Build

Run `cargo build --release -p rtsk-node` and put `target/release/rtsk` on PATH. Run `scripts/check.sh` for local checks and add `--heavy` for simulator scenarios.

## Create a network

On the administrator host, replace the example addresses with reachable overlay addresses.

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

On each host in a private working directory run `rtsk join pump.invite` with its own invite. Verify the network and name. Join preserves existing configs and keys. Use --config to select a different file. Remove the invite after use. Keep generated key, data, root_keys and bootstrap settings. Run `rtsk passwd` and insert its output in place of HASH in rtsk.yaml. Example additional settings for pump:

```yaml
listen: ["[::]:7400"]
advertise: ["[fd12::2]:7400"]
prefer: ["fd00::/8"]
mtu: 1200
plain_network: false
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

Use concrete bootstrap and advertised addresses. Omit advertise for automatic selection. MTU is the UDP payload limit (576–65000). Reserve plain_network for isolated tests. Run `rtsk check`, then `rtsk run`. Check `rtsk status` from the same directory. Logs go to stderr. Use json format for merging by timestamp with scripts/merge-logs.py. Stop with SIGINT or SIGTERM and allow 25 seconds for the snapshot. Preserve data including seq on restarts.

## Maintain membership

After each edit run `rtsk admin sign`, copy rtsk-admin/manifest.signed to one current member and run `rtsk manifest load manifest.signed` there. Check the manifest serial in each member's _node status.

- To add a member repeat add-node, sign and distribute, then issue its invite with a reachable existing bootstrap and join it.
- To revoke it remove references to its name or ID in rules, run `rtsk admin remove-node pump`, sign and distribute. Revoke overlay access too.
- To replace a device key revoke the old identity and add the replacement with a fresh key. Recreate its rules and join into a fresh directory.
- To rotate roots run `rtsk admin add-root` and sign with `--root rtsk-admin/root-1.key`. Distribute and verify every node has both roots. Then run `rtsk admin remove-root OLD_PUBLIC_KEY`, sign with the new root and distribute again. Re-enroll nodes that missed the first step.
- To change overlay bring up both networks, add new addresses to manifest.yaml, sign and distribute. Update advertise, bootstrap, listen and prefer on each host and restart one at a time. Verify reachability and matching serials before removing old endpoints and retiring the old overlay.

### Cross builds

Install both ARM targets with rustup. Run the following for each target.

```sh
for target in aarch64-unknown-linux-musl armv7-unknown-linux-musleabihf; do
    rustup target add "$target"
    RUSTFLAGS="-C linker=rust-lld" cargo build --target "$target" -p rtsk-node
done
```

MIPS requires a matching musl sysroot and linker. Install nightly with rust-src and set CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_LINKER to the cross compiler driver. Run `cargo +nightly build -Zbuild-std=std,panic_abort --target mipsel-unknown-linux-musl -p rtsk-node`.
