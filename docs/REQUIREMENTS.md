# Replicated state

Linux nodes keep a full copy of current values. Each node serves local [MQTT clients](MQTT.md). rtsk authenticates every datagram between members with a MAC under the keys of a session that a handshake makes from both members' keys and fresh nonces, and a counter against replay, so the source address identifies nobody, members may roam and no replay state is kept on disk ([datagram authentication](PROTOCOL.md#datagram-authentication)). The protocol does not encrypt: an overlay or a private network adds confidentiality only. The pilot targets 2–30 nodes at up to one change per ten seconds per node. The same deterministic core consumes timed events in simulation and production. Disk, sockets, randomness and clocks belong to the host: it gives the core a monotonic time (CLOCK_BOOTTIME) for every protocol timer and Unix seconds of the system clock only where a record lifetime is signed or compared, so a step of the system clock moves no timer. rtsk runs no time sync of its own: it relies on the system clock, which the operator keeps synchronized; members' clocks may differ by up to CLOCK_SKEW (60 s).

## Authority

An Ed25519 public key is 32 bytes (64 hex digits). Its ID is the first 16 bytes of BLAKE3(public key), printed as lowercase hex. A root signs membership and never acts as a node. A member signs only its own records. See [formats and exchanges](PROTOCOL.md).

Accept a manifest only from a trusted root (drop reason `root`): the trust file in the data directory holds the trusted roots, the accepted manifest and its serial and record hash as the rollback floor; `rtsk join` writes it from the invite. Verify the signature and schema (`manifest`). Require increasing serial (`stale`). For different bytes at equal serial the smaller record hash wins. The same check applies to a manifest from the network and from `manifest-load`. Install the new roots, purge removed roots' manifests, purge departed authors' records, watermarks and peer state. Replace the trust file at once by atomic replacement, its roots becoming the manifest's `root_keys`, push to all members, update named subscriptions and publish status. Log network and serial at info.

A removed member gets nothing: members drop its pair key and peer state at once and its datagrams without reply (`member`), so it is isolated and keeps its old manifest until the operator loads the new one on it. A node that installs a manifest without itself saves it and exits with code 3 ("not a member, run rtsk join"); it does not start with such a manifest. The operator readmits it by adding its key again and running `rtsk join` with a new invite; its key, snapshot and seq file stay.

## Records and lifetime

A topic is `/<author>/<path>`. The path has 1–16 slash-separated nonempty levels, at most 255 bytes total. Each level is 1–64 case-sensitive ASCII letters, digits, dots, underscores or hyphens. Dot and double dot are ordinary levels. A leading underscore on the first level reserves service paths. The prefix `_to/<id>/` is outside the limits on the target path.

Keep one shared byte buffer per record, indexed by author and path and also by sequence within author. Check in order:

1. Format and lengths (`format`), author membership or trusted root for a manifest (`member`).
2. Same topic, sequence and hash (`dup`, skip signature verification). Otherwise verify signature (`sig`).
3. Only manifests live forever (`format`). Reject expiry more than TTL_MAX (30 days) plus CLOCK_SKEW (60 s) ahead (`future`) or at or before now (`expired`).
4. Require newer version (`stale`). Larger sequence wins. For an absent topic, a record of another author at or below its watermark is stale unless another topic holds that sequence. On equal sequence with different bytes retain the smaller hash and log and count a clone. An incoming own sequence at or above the next counter advances it past that sequence and signals a clone, except inside the startup window of a node without its seq file ([persistence](PROTOCOL.md#local-persistence-and-control)).
5. Per author allow QUOTA_TOPICS (256) and QUOTA_BYTES (4 MiB) including requests. Reserve RESERVE_TOPICS (16) separately for node services (`quota`). Apply manifest rules above.

Default APP_TTL is three days. Every GC_PERIOD (10 s), remove expired records. Each local topic tracks the greatest expiry of superseded versions as shadow_until. At expiry, if this exceeds the current expiry, issue a tombstone. Tombstones last APP_TTL.

The clock floor is the later of the build time and the wall time saved in the snapshot. While the system clock is below it the node signs nothing (MQTT reason 0x80, `clock: behind` in the local status), runs no GC and logs an error each GC_PERIOD. Records it refuses as `future` meanwhile raise no mark, so repair brings them once the clock passes the floor.

## Remote writes (P4)

For a write from A to B, A signs its own record `_to/<B>/<path>`, the request, which replicates and counts in A's quota like any record of A. Service targets are forbidden. B signs nothing for it: B's application receives the request (topic `<A>/_to/<B>/<path>`, so the author names the sender), acts on it and publishes any result on its own topics. The `accept_to` rules of B in the current manifest decide which requests reach applications. No rule means deny. A rule needs a matching selector and target path. Selectors are *, member ID, name or tag:NAME; a selector that parses as an ID is resolved as an ID before names. A whole level + matches one level and final # matches zero or more. A's node refuses a write B's rules do not allow, signing nothing. The broker of every node delivers a request only while the target's rules allow its author for its path, checked on every delivery including retained replay and resumed retries, so a manifest that drops a rule stops delivery of requests already held, and one that adds a rule offers the requests it now allows to current subscriptions.

## Acceptance targets

| ID | Test |
|---|---|
| C1 | 30 nodes, pilot, 5% loss, 99.9% of updates everywhere within 6 s and all after repair |
| C2 | No loss, link delay up to 20 ms, remote subscriber p99 at most 100 ms |
| C3 | After 10 minutes apart summaries agree within 60 s |
| C4 | Restart with current, old or missing state recovers own data, preserves new writes and converges within 60 s |
| C5 | Empty member obtains 30 × 4 MiB in 4 minutes at 10 Mbit/s |
| C6 | Snapshot values available to subscribers within 10 s |
| C8 | Unauthorized senders and addresses cannot mutate replicated state |
| C9 | At 5% loss manifest effective everywhere reachable and revoked member isolated within 10 s |
| C10 | Invite enables sync and writes without peer configuration edits |
| C11 | After four days away match current records within 60 s including deletions |

## Pilot traffic

The command `cargo run --release -p rtsk-sim --example load` measures
outgoing UDP payload bytes per node over one simulated minute after five
seconds of warm-up. Seed 43, 30 nodes, 5% independent loss, delay from 1
to 20 ms, 128-byte values, six publications per node. Counts include retries; sessions are made during
the warm-up, so INIT, RESP and CONF stay at zero.

|Node|REC|FRAG|ACK|SUM|SUMFULL|WANT|DONE|INIT|RESP|CONF|Total|
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|0|59598|0|11340|1798|14208|148|86|0|0|0|87178|
|1|59383|0|11070|3596|14256|0|430|0|0|0|88735|
|2|59944|0|11340|3596|12768|296|344|0|0|0|88288|
|3|61850|0|11394|3596|13944|148|516|0|0|0|91448|
|4|60517|0|11124|1798|13632|0|258|0|0|0|87329|
|5|59994|0|11502|1798|11856|296|86|0|0|0|85532|
|6|58770|0|11340|1798|11448|222|86|0|0|0|83664|
|7|61312|0|11394|1798|13584|0|430|0|0|0|88518|
|8|60680|0|11502|3596|13320|296|172|0|0|0|89566|
|9|62467|0|11394|1798|14544|148|430|0|0|0|90781|
|10|60091|0|11556|1798|11544|370|172|0|0|0|85531|
|11|61456|0|11286|3596|12504|0|430|0|0|0|89272|
|12|59479|0|11286|3596|13944|148|86|0|0|0|88539|
|13|59547|0|11556|1798|12912|222|430|0|0|0|86465|
|14|58467|0|11934|3596|13896|370|86|0|0|0|88349|
|15|60446|0|11718|3596|13728|296|86|0|0|0|89870|
|16|58987|0|11394|1798|12984|148|86|0|0|0|85397|
|17|59927|0|11232|3596|12240|74|0|0|0|0|87069|
|18|59692|0|11664|3596|12312|296|258|0|0|0|87818|
|19|60537|0|11502|1798|15000|74|344|0|0|0|89255|
|20|56845|0|10908|1798|11664|0|86|0|0|0|81301|
|21|60516|0|10962|3596|17280|0|172|0|0|0|92526|
|22|60374|0|11286|1798|13152|296|172|0|0|0|87078|
|23|58845|0|11178|1798|11280|148|86|0|0|0|83335|
|24|58161|0|11718|3596|13656|296|172|0|0|0|87599|
|25|61528|0|11556|3596|13896|222|172|0|0|0|90970|
|26|59713|0|11394|3596|14112|296|344|0|0|0|89455|
|27|58539|0|11448|3596|17760|0|258|0|0|0|91601|
|28|59927|0|11286|1798|17928|0|86|0|0|0|91025|
|29|62282|0|11286|1798|14520|222|86|0|0|0|90194|

## Remote write refusals and replay

Only the sender's node refuses a remote write, when it is published: B's rules (MQTT 0x87) or A's quota (0x97). B keeps no state per request and sends nothing back, so a successful publish confirms only that A signed the request. A request is a replicated value like any other: B's application may receive it again (a retained replay, a new session, a restart of either node) and does not receive versions superseded before it read them. Deduplicate by sender and Correlation Data and use idempotent operations such as desired state.
