# Replicated state

Linux nodes keep a full copy of current values. Each node serves local [MQTT clients](MQTT.md). rtsk authenticates every datagram between members with a MAC under the keys of a session that a handshake makes from both members' keys and fresh nonces, and a counter against replay, so the source address identifies nobody, members may roam and no replay state is kept on disk ([datagram authentication](PROTOCOL.md#datagram-authentication)). The protocol does not encrypt: an overlay or a private network adds confidentiality only. The pilot targets 2–30 nodes at up to one change per ten seconds per node. The same deterministic core consumes timed events in simulation and production. Disk, sockets, randomness and clocks belong to the host: it gives the core a monotonic time (CLOCK_BOOTTIME) for every protocol timer and Unix seconds of the system clock only where a record lifetime is signed or compared, so a step of the system clock moves no timer. rtsk runs no time sync of its own: it relies on the system clock, which the operator keeps synchronized; members' clocks may differ by up to CLOCK_SKEW (60 s).

## Authority

An Ed25519 public key is 32 bytes (64 hex digits). Its ID is the first 16 bytes of BLAKE3(public key), printed as lowercase hex. A root signs membership and never acts as a node. A member signs only its own records. See [formats and exchanges](PROTOCOL.md).

Accept a manifest only from a trusted root (drop reason `root`): the trust file in the data directory holds the trusted roots, the accepted manifest and its serial and record hash as the rollback floor; `rtsk join` writes it from the invite. Verify the signature and schema (`manifest`). Require increasing serial (`stale`). For different bytes at equal serial the smaller record hash wins. The same check applies to a manifest from the network and from `manifest-load`. Install the new roots, purge removed roots' manifests, purge departed authors' records and peer state. Replace the trust file at once by atomic replacement, its roots becoming the manifest's `root_keys`, update named subscriptions and publish status. Log network and serial at info. A manifest reaches the members by [push and sync](PROTOCOL.md#push): the loading node sends it to every member, no node forwards a pushed manifest, and a sync hands it to the partner.

A removed member gets nothing: members drop its pair key and peer state at once and its datagrams without reply (`member`), so it is isolated and keeps its old manifest until the operator loads the new one on it. A node that installs a manifest without itself saves it and exits with code 3 ("not a member, run rtsk join"); it does not start with such a manifest. The operator readmits it by adding its key again and running `rtsk join` with a new invite; its key, snapshot and seq file stay.

## Records and lifetime

A topic is `/<author>/<path>`. The path has 1–16 slash-separated nonempty levels, at most 255 bytes total. Each level is 1–64 case-sensitive ASCII letters, digits, dots, underscores or hyphens. Dot and double dot are ordinary levels. A leading underscore on the first level reserves service paths. The prefix `_to/<id>/` is outside the limits on the target path.

Keep one shared byte buffer per record, indexed by author and path and also by sequence within author. Check in order:

1. Format and lengths (`format`), author membership or trusted root for a manifest (`member`).
2. Same topic, sequence and hash (`dup`, skip signature verification). Otherwise verify signature (`sig`).
3. Only manifests live forever (`format`). Reject expiry more than TTL_MAX (30 days) plus CLOCK_SKEW (60 s) ahead (`future`) or at or before now (`expired`).
4. Require newer version (`stale`). Larger sequence wins. On equal sequence with different bytes retain the smaller hash and log and count a clone. An incoming own sequence at or above the next counter advances it past that sequence and signals a clone, except while a node without its seq file waits for its own records ([persistence](PROTOCOL.md#local-persistence-and-control)).
5. Per author allow QUOTA_TOPICS (256) topics with live values, QUOTA_TOMBSTONES (1024) tombstones and QUOTA_BYTES (4 MiB) for both, including requests; past a limit an own write gets MQTT 0x97 and a received record is refused as `quota`. Reserve RESERVE_TOPICS (16) separately for node services (`quota`). Apply manifest rules above.

Default APP_TTL is three days. Every GC_PERIOD (10 s), remove expired records. A record leaves the [tree](PROTOCOL.md#hash-tree) TREE_MARGIN before its expiry and MQTT delivery at its expiry, but stays in the base until TREE_MARGIN + CLOCK_SKEW after its expiry (kept, also in the snapshot), so that the ordinary sequence rule refuses its older versions as `stale`. A kept record counts toward no quota, is no current record for catch-ups and is never sent. Each own topic tracks the greatest expiry of its superseded versions as shadow_until. When an own record expires and its shadow_until is later, the author issues a tombstone; while the tombstone is refused locally (its quota, a pending sequence reservation), the author keeps shadow_until and tries again at each GC. A tombstone expires at the later of now + APP_TTL and the latest expiry among the versions it supersedes, the current one and shadow_until.

So the newest version of a topic outlives every older one, and a deletion outlives what it deletes even if its author later loses its data. This matters because sync returns any record held anywhere to every node that holds no newer version of its topic: an older version cannot come back at a node while that node holds a newer one. The tombstone that follows a shorter-lived replacement is signed at its expiry and reaches each node by push or sync, while every node still holds the expired replacement for TREE_MARGIN + CLOCK_SKEW; an older version can come back only at a node that the tombstone has not reached by then, until it does, which takes at most the convergence bound for a node that subscribes to nothing matching. Tombstones count toward QUOTA_TOMBSTONES and not QUOTA_TOPICS, so the longer ones do not take topic slots. Limit: when an own record that superseded a longer-lived one expires while its author is down, the older version comes back from a node that still holds it until the author's tombstone follows on its return; if the author has lost its data, and with it shadow_until, until the older version expires. An author holding QUOTA_TOMBSTONES live tombstones signs neither a deletion nor a GC tombstone until one of them expires, and meanwhile an older version can come back the same way.

The clock floor is the later of the build time and the wall time saved in the snapshot. While the system clock is below it the node signs nothing (MQTT reason 0x80, `clock: behind` in the local status), runs no GC and logs an error each GC_PERIOD. Records it refuses as `future` meanwhile stay in its refusal memory for one sync period at a time, so sync brings them once its clock accepts them.

## Delivery by interest

Every node keeps a full copy of the base, and applications read only their own node. A node pushes each own new record at once only to the members that subscribe to it: each node announces the union of its MQTT clients' subscription filters as its record `_sub`, a request also goes to its target, and status and subscriptions go to every member. Received records are never forwarded. Everything else arrives by a periodic sync: each node compares a hash tree of its base with the next member of the ID ring that is up, every fourth time with a random member, and both exchange the records the other lacks ([push and sync](PROTOCOL.md#push)). The manifest field `sync` sets the period: 10–3600 s, 60 by default.

Latency targets (C1, C2) apply to subscribers; a record that misses every push reaches the others within the [convergence bound](PROTOCOL.md#sync), at most about N sync periods and typically about 2N/3. Why: pushing every write to every member costs N − 1 copies of each write while most members read few topics; the full copy keeps reads local and the base whole when any member is lost; a sync of equal bases costs one exchange per node and period.

## Remote writes (P4)

For a write from A to B, A signs its own record `_to/<B>/<path>`, the request, which replicates and counts in A's quota like any record of A. Service targets are forbidden. B signs nothing for it: B's application receives the request (topic `<A>/_to/<B>/<path>`, so the author names the sender), acts on it and publishes any result on its own topics. The `accept_to` rules of B in the current manifest decide which requests reach applications. No rule means deny. A rule needs a matching selector and target path. Selectors are *, member ID, name or tag:NAME; a selector that parses as an ID is resolved as an ID before names. A whole level + matches one level and final # matches zero or more. A's node refuses a write B's rules do not allow, signing nothing. The broker of every node delivers a request only while the target's rules allow its author for its path, checked on every delivery including retained replay and resumed retries, so a manifest that drops a rule stops delivery of requests already held, and one that adds a rule offers the requests it now allows to current subscriptions.

## Acceptance targets

| ID | Test |
|---|---|
| C1 | 30 nodes, pilot, 5% loss, 99.9% of updates at every node with a matching subscription within 6 s, every update at every node within the [convergence bound](PROTOCOL.md#sync) (31 sync periods for 30 nodes) |

| C2 | No loss, link delay up to 20 ms, a subscriber on another node receives within 100 ms at p99 |
| C3 | After 10 minutes apart, within the convergence bound of the reconnection the trees of all nodes, recomputed at one common time, are equal apart from records within TREE_MARGIN + CLOCK_SKEW of expiry |
| C4 | Restart with current, old or missing state: after its first complete sync the node holds its own records and every record its partner holds, and its new writes supersede its earlier ones |
| C5 | Empty member obtains 30 × 4 MiB in 4 minutes at 10 Mbit/s |
| C6 | Snapshot values available to subscribers within 10 s |
| C8 | Unauthorized senders and addresses cannot mutate replicated state |
| C9 | At 5% loss a manifest loaded on one node is effective at every member that node reaches, and the revoked member is isolated, within 10 s |
| C10 | Invite enables sync and writes without peer configuration edits |
| C11 | After four days away, the first complete sync after the return leaves the node with the current records its partner holds, deletions included |

## Pilot traffic

The command `cargo run --release -p rtsk-sim --example load` measures
outgoing UDP payload bytes per node over one simulated minute, after
SUB_START + 2 s so that every `_sub` has spread. Seed 43, 30 nodes, 5%
independent loss, delay from 1 to 20 ms, the default sync period (60 s),
128-byte values, six publications per node on one own topic. Counts include
retries; sessions are made before the minute, so INIT, RESP and CONF stay at
zero. In the first table every node subscribes to `#`, so every write is
pushed to all 29 other members and the syncs mostly compare trees:

|Node|REC|FRAG|ACK|SYNC|INIT|RESP|CONF|Total|
|---|---:|---:|---:|---:|---:|---:|---:|---:|
|0|55272|0|9774|1264|0|0|0|66310|
|1|57624|0|9774|0|0|0|0|67398|
|2|56154|0|10044|1127|0|0|0|67325|
|3|57036|0|10260|1264|0|0|0|68560|
|4|57036|0|9882|2391|0|0|0|69309|
|5|56448|0|9882|2254|0|0|0|68584|
|6|55566|0|9990|1380|0|0|0|66936|
|7|57918|0|9720|137|0|0|0|67775|
|8|56742|0|9990|1380|0|0|0|68112|
|9|56742|0|9774|0|0|0|0|66516|
|10|57036|0|10422|1264|0|0|0|68722|
|11|57036|0|9936|1343|0|0|0|68315|
|12|57918|0|9828|0|0|0|0|67746|
|13|56742|0|9990|195|0|0|0|66927|
|14|57036|0|9612|1127|0|0|0|67775|
|15|54978|0|9882|1264|0|0|0|66124|
|16|54390|0|9882|0|0|0|0|64272|
|17|54978|0|10044|1127|0|0|0|66149|
|18|54978|0|9828|217|0|0|0|65023|
|19|57036|0|9882|137|0|0|0|67055|
|20|55566|0|9936|1127|0|0|0|66629|
|21|55272|0|9828|137|0|0|0|65237|
|22|56448|0|9936|137|0|0|0|66521|
|23|55272|0|10422|1322|0|0|0|67016|
|24|56448|0|9774|137|0|0|0|66359|
|25|57624|0|9990|1127|0|0|0|68741|
|26|56154|0|10152|1264|0|0|0|67570|
|27|56742|0|9882|0|0|0|0|66624|
|28|56448|0|9882|1344|0|0|0|67674|
|29|56448|0|9828|2391|0|0|0|68667|
|All|1691088|0|298026|26857|0|0|0|2015971|

With one subscriber per topic (node i + 1 subscribes to the topic of node
i, node 0 to that of node 29), each write is pushed to one member and
reaches the other 28 by sync, part of it after the minute:

|Nodes|REC|FRAG|ACK|SYNC|INIT|RESP|CONF|Total|
|---|---:|---:|---:|---:|---:|---:|---:|---:|
|All|90552|0|21174|58205|0|0|0|169931|

## Remote write refusals and replay

Only the sender's node refuses a remote write, when it is published: B's rules (MQTT 0x87) or A's quota (0x97). B keeps no state per request and sends nothing back, so a successful publish confirms only that A signed the request. A request is a replicated value like any other: B's application may receive it again (a retained replay, a new session, a restart of either node) and does not receive versions superseded before it read them. Deduplicate by sender and Correlation Data and use idempotent operations such as desired state.
