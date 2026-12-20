# Replicated state

Linux nodes on a private authenticated overlay keep a full copy of current values. Each node serves local [MQTT clients](MQTT.md). The overlay encrypts peer traffic and authenticates source addresses. Only tests may use plain networking. The pilot targets 2–30 nodes at up to one change per ten seconds per node. The same deterministic core consumes timed events in simulation and production. Disk, sockets, randomness and clocks belong to the host.

## Authority

An Ed25519 public key is 32 bytes (64 hex digits). Its ID is the first 16 bytes of BLAKE3(public key), printed as lowercase hex. A root signs membership and never acts as a node. A member signs only its own records. See [formats and exchanges](PROTOCOL.md).

Accept a manifest only from a configured root initially, then from a current root (drop reason `root`). Verify the signature and schema (`manifest`). Require increasing serial (`stale`). For different bytes at equal serial the smaller record hash wins. Install the new roots, purge removed roots' manifests, purge departed authors' records, watermarks and peer state. Persist immediately by atomic replacement, push to all members, send once to removed peers at their last addresses, update named subscriptions and publish status. Log network and serial at info.

An excluded node retains only manifests and its sequence counter, clears watermarks, stops writing, logs membership errors and probes last peers and bootstrap addresses with periodic SUM. It accepts only manifests and rejoins with an empty base.

## Records and lifetime

A topic is `/<author>/<path>`. The path has 1–16 slash-separated nonempty levels, at most 255 bytes total. Each level is 1–64 case-sensitive ASCII letters, digits, dots, underscores or hyphens. Dot and double dot are ordinary levels. A leading underscore on the first level reserves service paths. The prefix `_to/<id>/` is outside the limits on the target path.

Keep one shared byte buffer per record, indexed by author and path and also by sequence within author. Check in order:

1. Format and lengths (`format`), author membership or trusted root for a manifest (`member`).
2. Same topic, sequence and hash (`dup`, skip signature verification). Otherwise verify signature (`sig`).
3. Only manifests live forever (`format`). Reject expiry more than TTL_MAX (30 days) plus CLOCK_SKEW (60 s) ahead (`future`) or at or before now (`expired`).
4. Require newer version (`stale`). Larger sequence wins. For an absent topic, a record of another author at or below its watermark is stale unless another topic holds that sequence. On equal sequence with different bytes retain the smaller hash and log and count a clone. An incoming own sequence at or above the next counter advances it past that sequence and signals a clone.
5. Per author allow QUOTA_TOPICS (256) and QUOTA_BYTES (4 MiB) including requests. Reserve RESERVE_TOPICS (16) separately for node services (`quota`). Apply manifest rules above.

Default APP_TTL is three days. Every GC_PERIOD (10 s), remove expired records. Each local topic tracks the greatest expiry of superseded versions as shadow_until. At expiry, if this exceeds the current expiry, issue a tombstone. Tombstones last APP_TTL.

## Remote writes (P4)

For a write from A to B, A publishes its own `_to/<B>/<path>`. Service targets are forbidden. B ignores tombstones and checks each newer request once per (A, path), recording its sequence in applied even on denial (increment to.denied). No rule means deny. A rule needs a matching selector and target path. Selectors are *, member ID, name or tag:NAME. A whole level + matches one level and final # matches zero or more. On success B signs a local version with the request value, expiry, retain, properties and source (A, request sequence). On restart supplement applied from restored local sources. Defer processing until the startup window closes: every reachable member has answered own recovery or START_WAIT (5 s) has elapsed.

## Acceptance targets

C7 and C8 are excluded from release acceptance. Their original definitions are retained below for reference.

| ID | Test |
|---|---|
| C1 | 30 nodes, pilot, 5% loss, 99.9% of updates everywhere within 6 s and all after repair |
| C2 | No loss, link delay up to 20 ms, remote subscriber p99 at most 100 ms |
| C3 | After 10 minutes apart summaries agree within 60 s |
| C4 | Restart with current, old or missing state recovers own data, preserves new writes and converges within 60 s |
| C5 | Empty member obtains 30 × 4 MiB in 4 minutes at 10 Mbit/s |
| C6 | Snapshot values available to subscribers within 10 s |
| C7 | Full base plus overlay fits device budget, pilot node CPU below 10% of one core |
| C8 | Unauthorized senders and addresses cannot mutate replicated state |
| C9 | At 5% loss manifest effective everywhere reachable and revoked member isolated within 10 s |
| C10 | Invite enables sync and writes without peer configuration edits |
| C11 | After four days away match current records within 60 s including deletions |

## Pilot traffic

The command `cargo run --release -p rtsk-sim --example load` measures
outgoing UDP payload bytes per node over one simulated minute after five
seconds of warm-up. Seed 43, 30 nodes, 5% independent loss, delay from 1
to 20 ms, 128-byte values, six publications per node. Counts include retries.

|Node|REC|FRAG|ACK|SUM|SUMFULL|WANT|DONE|Total|
|---|---:|---:|---:|---:|---:|---:|---:|---:|
|0|64870|0|6210|2280|3072|0|0|76432|
|1|63858|0|6360|2204|5376|0|0|77798|
|2|63390|0|6390|2204|4608|0|0|76592|
|3|64188|0|6450|2204|4608|0|0|77450|
|4|62964|0|6420|2204|1536|0|0|73124|
|5|64656|0|6240|2204|3072|100|0|76272|
|6|63762|0|6270|2204|3840|0|186|76262|
|7|65172|0|6480|2204|8448|0|0|82304|
|8|63858|0|6330|2204|4608|0|0|77000|
|9|64932|0|6450|2204|4608|0|0|78194|
|10|65962|0|6210|2204|3840|0|0|78216|
|11|65300|0|6270|2204|1536|0|0|75310|
|12|65533|0|6420|2204|5376|0|0|79533|
|13|64172|0|6450|2204|3072|0|62|75960|
|14|66526|0|6630|1102|3840|0|62|78160|
|15|63608|0|6420|2204|2304|0|0|74536|
|16|66477|0|6240|2204|3840|0|0|78761|
|17|65116|0|6600|1102|3840|0|0|76658|
|18|63228|0|6270|2204|3840|50|0|75592|
|19|65631|0|6390|2204|4608|0|0|78833|
|20|66244|0|6420|2204|3072|0|0|77940|
|21|65778|0|6450|2204|4608|0|0|79040|
|22|63792|0|6390|2204|6144|0|0|78530|
|23|64405|0|6330|2204|2304|50|0|75293|
|24|62946|0|6360|2204|6912|0|0|78422|
|25|64931|0|6390|2204|3072|0|62|76659|
|26|64638|0|6300|2204|3072|0|0|76214|
|27|65300|0|6240|2204|3840|0|0|77584|
|28|64356|0|6300|2204|3840|50|0|76750|
|29|65018|0|6390|1102|3840|0|0|76350|

## Remote write refusals and replay

A quota refusal on the target is final for that request, like an ACL denial. Only waiting for a durable sequence grant requires retrying the write automatically. Once a snapshot contains the decision, freeing quota and restarting from that snapshot cannot reapply the request. A crash before a snapshot or restoring an older backup can lose decisions. Use idempotent application operations.

GC removes a decision only when the request has disappeared and the author's watermark covers its sequence. The node rejects an absent remote request at or below that watermark as stale. If sequence gaps hold two topic quotas of decisions for one sender, new paths wait for GC instead of displacing replay guards.
