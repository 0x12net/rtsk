# Replicated state

Linux nodes keep a full copy of current values. Each node serves local [MQTT clients](MQTT.md). rtsk authenticates every datagram between members with a pair MAC, a counter and an epoch against replay, so the source address identifies nobody and members may roam ([datagram authentication](PROTOCOL.md#datagram-authentication)). The protocol does not encrypt: an overlay or a private network adds confidentiality only. The pilot targets 2–30 nodes at up to one change per ten seconds per node. The same deterministic core consumes timed events in simulation and production. Disk, sockets, randomness and clocks belong to the host.

## Authority

An Ed25519 public key is 32 bytes (64 hex digits). Its ID is the first 16 bytes of BLAKE3(public key), printed as lowercase hex. A root signs membership and never acts as a node. A member signs only its own records. See [formats and exchanges](PROTOCOL.md).

Accept a manifest only from a configured root initially, then from a current root (drop reason `root`). Verify the signature and schema (`manifest`). Require increasing serial (`stale`). For different bytes at equal serial the smaller record hash wins. Install the new roots, purge removed roots' manifests, purge departed authors' records, watermarks and peer state. Persist immediately by atomic replacement, push to all members, deliver it to each removed member at its last route under the previous pair key with the usual retries, update named subscriptions and publish status. Log network and serial at info.

An excluded node retains only manifests and its sequence counter, clears watermarks, stops writing, logs membership errors and probes last peers with periodic SUM and bootstrap addresses with HELLO. Members do not answer it. It accepts only manifests, from authenticated REC and FRAG of members of its stored manifest, acknowledges them and rejoins with an empty base when a manifest names it again. A removed member that restarts while its removal is pending gets the manifest again, once. One that stays offline until every member's retries run out is not told: it keeps the old manifest and writing locally, members drop its datagrams without reply and it logs them as down, until the operator loads the new manifest on it.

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

C7 is excluded from release acceptance. Its original definition is retained below for reference.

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

|Node|REC|FRAG|ACK|SUM|SUMFULL|WANT|DONE|HELLO|Total|
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|0|74971|0|14016|3596|24600|2220|946|0|120349|
|1|134327|0|14850|3596|32016|2220|8428|0|195437|
|2|90262|0|13404|3596|25056|2220|2924|0|137462|
|3|91098|0|13992|3596|26472|2220|2838|0|140216|
|4|94370|0|13608|3596|30720|2220|3268|0|147782|
|5|105355|0|13578|3596|33192|2220|5074|0|163015|
|6|72457|0|13674|3596|22656|2220|688|0|115291|
|7|78275|0|13938|3596|20856|2294|688|0|119647|
|8|72149|0|13302|1798|19656|2146|430|0|109481|
|9|103363|0|13572|3596|22992|2220|4558|0|150301|
|10|131275|0|15180|3596|31440|2294|8256|0|192041|
|11|101332|0|14742|3596|30672|2368|4214|0|156924|
|12|100751|0|13518|3596|31992|2146|4042|0|156045|
|13|104770|0|13194|3596|29256|2146|4644|0|157606|
|14|95042|0|14634|3596|35448|2220|3182|0|154122|
|15|75526|0|13296|1798|21024|2146|688|0|114478|
|16|79841|0|14058|3596|23736|2220|1118|0|124569|
|17|120763|0|14472|3596|28488|2294|7052|0|176665|
|18|79168|0|13146|1798|19152|2146|774|0|116184|
|19|110009|0|14526|3596|32736|2294|5418|0|168579|
|20|83802|0|13902|3596|29328|2146|1720|0|134494|
|21|75497|0|13398|3596|18096|2146|602|0|113335|
|22|79718|0|13614|3596|22776|2368|1118|0|123190|
|23|98825|0|13296|3596|28104|2220|4042|0|150083|
|24|76630|0|13830|3596|30192|2220|860|0|127328|
|25|76848|0|12912|1798|21504|2146|774|0|115982|
|26|79691|0|13242|1798|22800|2146|1290|0|120967|
|27|80984|0|13470|3596|26136|2220|1806|0|128212|
|28|74701|0|13032|3596|20304|2220|602|0|114455|
|29|75949|0|13824|3596|28608|2294|602|0|124873|

## Remote write refusals and replay

A quota refusal on the target is final for that request, like an ACL denial. Only waiting for a durable sequence grant requires retrying the write automatically. Once a snapshot contains the decision, freeing quota and restarting from that snapshot cannot reapply the request. A crash before a snapshot or restoring an older backup can lose decisions. Use idempotent application operations.

GC removes a decision only when the request has disappeared and the author's watermark covers its sequence. The node rejects an absent remote request at or below that watermark as stale. If sequence gaps hold two topic quotas of decisions for one sender, new paths wait for GC instead of displacing replay guards.
