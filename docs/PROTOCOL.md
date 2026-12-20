# Protocol v1

All integers are unsigned big-endian. IDs and truncated BLAKE3 digests are 16 raw bytes. Times in records are Unix seconds.

## Record

In order, with widths in bytes:

```
format:1 (=1) flags:1 author:16 seq:8 prev:8 expires_at:8
path_len:2 path:path_len value_len:4 value:value_len
props_len:2 props:props_len sig:64
```

Flags bit 0 means deleted, bit 1 retained, others zero. Sequence is positive. prev names the author's preceding sequence or zero initially. Path is UTF-8 without the author prefix. VALUE_MAX is 1 MiB and MAX_RECORD adds 64 KiB. Ed25519 signs ASCII `rtsk-record-v1` followed by everything before sig. Hash the entire signed record. Properties are TLVs with type u8, length u16 and data, at most PROPS_MAX (1024 bytes) combined. See [MQTT](MQTT.md) for types.

## Membership and enrollment

A root signs path `_manifest`, seq equal to serial, prev, flags and expiry zero, no properties. Value is JSON up to MANIFEST_MAX (64 KiB). Reject unknown fields.

```json
{"v":1,"network":"plant","serial":1,"root_keys":["<public key>"],
 "nodes":[{"key":"<public key>","name":"pump","tags":["machine"],
 "addr":["[fd12::1]:7400"],"accept_to":[{"from":["tag:controller"],"paths":["cmd/+"]}]}]}
```

Network, member names and tags match `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`. Require 1–8 distinct roots including signer, 1–250 nodes with unique names and unique keys disjoint from roots. Optional per node are up to 32 tags, 8 concrete IP:port endpoints and 32 rules. Each rule contains 1–32 selectors and 1–32 patterns as in [P4](REQUIREMENTS.md#remote-writes-p4).

Invite JSON has v=1, kdf={alg:scrypt,log2n:16,r:8,p:1}, salt, nonce and ct. INVITE_SCRYPT accepts log2n 12–16 with fixed r and p. Use scrypt(passphrase,salt) for the XChaCha20-Poly1305 key. Authenticate `rtsk-invite-v1` followed by log2n, r, p. Plaintext JSON contains v=1, name, root_keys, bootstrap, base64 manifest record and optionally key (hex seed). Verify manifest against roots, name against members and local or included seed against that member's key.

## UDP

Each datagram starts with PROTO (1 byte, value 1), type (1), sender (16), random startup epoch (4). Reject other versions. Epoch change resets pair state including IDs, retransmits, receive window and assemblies. Body extends to datagram end.

| Type | Body in order |
|---|---|
| 1 REC | msg_id:4 want_id:4 one or more (length:4 record:length) |
| 2 FRAG | msg_id:4 want_id:4 hash:16 total:4 offset:4 data |
| 3 ACK | zero or more (first:4 count:2) credit:2 |
| 4 SUM | summary digest:16 |
| 5 SUMFULL | page:1 pages:1 repeated (author:16 watermark:8) |
| 6 WANT | want_id:4 author:16 from:8 |
| 7 DONE | msg_id:4 want_id:4 author:16 from:8 to:8 |

### Peer checks and status

Drop outsiders (member), returning only the current manifest without ACK or retry at most once per address per MANIFEST_REPLY (60 s). Require the source in the sender's manifest addresses or current _node, or bootstrap if neither is known. Never accept another member's address. A new address requires REC with the sender's valid signed _node listing it. Otherwise drop (addr).

Publish _node JSON at startup, every NODE_PERIOD (60 s), on address change and manifest change. Include addr, proto, version, manifest serial, at (reject beyond CLOCK_SKEW), uptime, records, bytes, members, down IDs and diag counters (drop by reason, retx, clone, to.denied, emsgsize and MQTT). Send own status to bootstrap too at startup and address change. Use advertised endpoints or listen endpoints, expanding wildcard binds every ADDR_CHECK (30 s) to preferred interfaces or all except loopback and link-local. Prefer _node addresses before manifest entries, stably ranked by configured CIDRs. Skip failed endpoints until new status or ADDR_RETRY (60 s). Probe in turn if all failed.

### Delivery

REC, FRAG and DONE carry per-direction IDs starting at one. Zero bypasses reliability. Direct writes use want_id zero. Push own writes immediately to live peers, replacing unsent older versions. Only manifests propagate further outside repair. Split oversized records at MTU minus headers. Assemble by sender and hash, verifying size and digest. Limit to REASSEMBLY_PER_PEER (4), REASSEMBLY_MAX (32 MiB total), REASSEMBLY_TIMEOUT (30 s).

Track contiguous IDs and INPUT_QUEUE (1024) following IDs. Ignore later IDs without ACK. ACK duplicates again without reprocessing. ACK within ACK_DELAY (20 ms) or after ACK_EVERY (8 packets), advertising free queue slots. Limit outstanding packets by credit and congestion window (CWND_INIT 4, CWND_MIN 2, CWND_MAX 256). Increase by one per lossless RTT and halve on timeout. Estimate RTT from first sends only. Start at RTO_INIT (500 ms), then clamp srtt + 4 × rttvar to RTO_MIN (200 ms) through RTO_MAX (3 s). Retry before new traffic, doubling up to RTO_MAX. After RETRIES (6) retries mark down, clear queue and cancel streams. A valid packet restores contact and triggers SUM.

### Repair

For each author track watermark w of complete state. When prev equals w, advance to seq and follow stored successors. Duplicates, expired and stale authenticated records participate. Send SUM to every member including down peers at startup and every SUM_PERIOD (30 s ±20%). Hash concatenated summary pairs in author order including roots. Mismatch elicits SUMFULL. Process pages independently and infer omitted authors at zero only once complete.

Request larger marks from the lowest srtt peer, roots first, WANT_PARALLEL (4) concurrent streams. Start at local w. Responder freezes to at current w, streams current records in (from,to] in sequence order skipping superseded entries, then sends DONE after all ACKs. If w ≥ from advance to max(w,to) and follow successors. Cancel after WANT_TIMEOUT (10 s) idle and retry next cycle.

For nonroots with missing status or at older than STALE_AFTER (2 days), request from zero. On completion purge records through to absent from stream, counting duplicates as present. For own recovery request once from startup watermark when peer advertises more. Retry cancellation on next SUMFULL.

## Local persistence and control

Snapshot contains ASCII RTSKSNAP, version byte 1, counted author marks, counted length-prefixed records (own records followed by shadow_until:8), applied table and final BLAKE3 checksum (32 bytes). Counts and record lengths use four bytes. Verify checksum, structure, membership and manifest signature. Trust previously verified records and defer expiry to GC. On corruption log error and use empty state. Choose newest valid disk or snapshot manifest. Require a manifest to start.

Start sequence at saved exclusive bound or, if absent, max(highest local sequence + 1, Unix milliseconds). Persist and fsync a raised bound in SEQ_BLOCK steps (1024) before issuing any sequence beyond the reservation.

Control uses one line per Unix stream on control.sock (0600). Requests are `status` or `manifest-load BASE64`. Replies are `ok`, `ok JSON` for status, or `err MESSAGE`.

Pages use zero-based numbering. Treat missing authors as zero once every page has arrived. Accept DONE only for the outstanding peer, author and starting mark, with no incomplete records. A verified record can raise the upper bound from an earlier summary. Reassemble out of order using a byte buffer and coverage bitmap, charging both to the memory limit. On recovery from down, resend already numbered packets to fill gaps in the receive window. Unsent jobs are discarded on down.

A bootstrap endpoint with no known member mapping also receives the initial signed status with message number zero. Only the sender's own status and root-signed manifests can use this unacknowledged route. Accept a change to an unknown endpoint only after checking the sender's signed status.

Snapshot records begin with the active signed manifest. Each applied entry contains source ID, path length (u16), UTF-8 path and source sequence (u64). Selector strings that parse as an ID are resolved as IDs before names.

The seq file is an ASCII decimal exclusive upper bound with a newline. After manifest replacement persist the trusted root keys in trusted-roots.json as a JSON array of hex strings. On subsequent starts the node uses these roots for local verification. A fresh data directory starts with the configured keys.

Invitation salt is 16 bytes and nonce is 24 bytes. Encode these fields and ciphertext including the authentication tag in standard padded base64. The final three associated-data fields are one byte each. Refuse a passphrase shorter than 8 characters or, below log2n 15, shorter than 16.

When several WANT replies share a peer queue, rotate streams after complete records. Preserve the sequence order within each stream and the ACK barrier before its DONE.

A matching SUM can also establish that the peer's mark for this node exceeds its startup watermark. This matters after restoring an old snapshot. A new status record can advance both marks while the peer still holds an intervening publication. Run the same startup WANT in this case.

The node takes a consistent snapshot view by copying metadata and sharing immutable record buffers. A worker serializes that view in author and sequence order, hashes it and syncs the temporary file before atomic replacement. Startup decodes one record at a time. The restored database is used only after the final checksum and end of input are verified.
