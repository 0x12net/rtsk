# Application interface

Use MQTT 5.0 over TCP or binary WebSocket at /mqtt (subprotocol mqtt). Level 4 receives CONNACK 0x01 and disconnect. Keep both ports private. Credentials travel in clear text. Authenticate every connection with username and password. Empty user lists deny everyone. Use unique nonempty names and Argon2id PHC hashes with memory cost up to 64 MiB; the settings refuse a larger one. Limit concurrent checks to four outside the core and check an equivalent hash for unknown users. After a failed login, refuse logins from that client address with 0x86 for 1 s, doubling up to 30 s, before checking the password. A successful login or 300 s without failures resets the pause. Close a refused connection at once. Local clients share the loopback address, so one client with a wrong password also delays the others. Allow 10 s through CONNECT including handshake, 60 s for stalled writes and 1.5 keepalive intervals of inactivity.

Sessions are in memory per user and client ID. A session contributes only the part of each subscription its user may receive. For example, a user allowed only `gw/temp/#` who subscribes to `#` contributes `gw/temp/#`. The node publishes the union of these filters to every member as its record `_sub`, so that authors push matching records to it at once ([subscriptions](PROTOCOL.md#subscriptions)). A new connection for the same pair replaces the old one. Honor Clean Start, Session Expiry, Receive Maximum, Maximum Packet Size, Topic Alias, Subscription Identifier, No Local, Retain As Published and Retain Handling. Will delivery is local. Shared subscriptions and enhanced authentication are unavailable.

## Topics and rights

Use `<node_id or name>/<path>` without a leading slash. Resolve manifest names when subscribing and again after each manifest change. Deliver using the ID even for name filters. Clients with local topic matching should subscribe by ID. See [path syntax](REQUIREMENTS.md#records-and-lifetime).

Each user may have publish and subscribe lists. An omitted list grants everything, an empty one grants nothing. Use `{self}` for the local ID, + for one level and terminal # for zero or more. Service paths require an explicit first path level. Check publishing rights before converting remote targets into [P4](REQUIREMENTS.md#remote-writes-p4) requests. A publication to `<B>/<path>` with B another member becomes the own request `_to/<B>/<path>`; it gets 0x87 unless B's `accept_to` allows this node for that path. Requests are service paths: a subscriber names them explicitly, for example `+/_to/{self}/cmd/#` in a rights list and `+/_to/<own id>/cmd/#` as a filter, and receives `<sender id>/_to/<target id>/<path>`. A subscription must intersect a permitted filter. Check every outgoing value including retained and resumed delivery against current rights and, for a request, against the target's current `accept_to`.

## Delivery

Accept QoS 0, 1 and 2 and deliver at most QoS 1. A successful publish acknowledges local acceptance only. Subscribers receive saved changes immediately. Each topic stores its latest value. Retained live values also reach new subscribers. An empty retained publication deletes a value. Message Expiry Interval determines lifetime up to 30 days, default three days. Send remaining seconds on delivery.

Maximum Packet Size is 1 MiB + 1 KiB + 64 KiB. Publish failures include 0x87 (ACL denial, a target that is not a member, or a remote target whose `accept_to` does not allow the write), 0x90 (invalid or service topic), 0x95 (value above 1 MiB or encoded properties above 1 KiB) and 0x97 (quota).

| Record TLV | Property |
|---|---|
| 1 | Payload Format Indicator |
| 2 | Content Type |
| 3 | Response Topic |
| 4 | Correlation Data |
| 5 | User Property string pair, repeatable |

Local and remote publications have the same 1024 bytes of encoded properties. A zero Message Expiry Interval acknowledges immediate expiry without storing a new value or consuming a sequence number. An empty retained publication still deletes the topic.

## Session details

A Will is restricted to the local namespace. Schedule it for the earlier of Will Delay and Session Expiry. A resumed session cancels the pending Will. Wills use a separate local cache of 256 topics. Signed retained values take precedence during replay. Record type 5 encodes two UTF-8 strings, each preceded by its two-byte length.

When Payload Format Indicator is 1, the broker validates UTF-8 for incoming publications and Wills. Invalid text gets 0x99. Binary payloads remain opaque. For common publication errors PUBACK and PUBREC include a short Reason String if Request Problem Information allows it and the response fits the client's packet limit.

Unsent changes coalesce by topic. Once a QoS 1 packet is sent, the session holds the original value by reference until PUBACK. On resume, eligible unacknowledged packets go first in send order with DUP, the original packet ID and the remaining lifetime. The broker checks current rights and packet size again and rebuilds connection-specific aliases. Expired, unauthorized or oversized retries are discarded. The in-flight window is at most 256 packets and respects Receive Maximum. The session pauses further QoS 1 sends when their combined payloads and saved properties would exceed one maximum packet. Sessions do not survive a broker restart.

## Optional application conventions

Applications choose their own topics and encodings. RTSK forwards bytes and properties without interpreting schemas. For example, publish a retained temperature of 23.5 on `<id>/temp/value` using either encoding below.

| Content Type | Payload Format Indicator | Payload |
|---|---|---|
| application/json | 1 | UTF-8 text `23.5` |
| application/cbor | 0 | Hex bytes `f9 4d e0` |

Publish stable metadata once per change on `<id>/temp/meta`, for example retained JSON `{"unit":"Cel"}`. Refresh before expiry if needed.

Pending updates on the same topic can coalesce, even without RETAIN. Use desired state such as "set running" instead of "toggle". For events that must all be processed, keep a durable application log and publish its latest offset.

### Request and response example

Let A be a gateway and B a pump. Substitute their canonical node IDs. Restrict A's MQTT account to publishing requests and subscribing to replies. Give B's worker the opposite rights. On B allow A via `accept_to` only for `cmd/running`. Reserve the reply path for the worker.

1. A subscribes to `B/reply/A/running` before publishing JSON `true` to `B/cmd/running` with QoS 1, RETAIN off and Message Expiry Interval 10 seconds. A's node signs it as A's request `_to/B/cmd/running`, or refuses it with 0x87 without the rule. Set Response Topic to `B/reply/A/running` and Correlation Data to a unique binary request ID. Keep one request outstanding per command topic.
2. B's worker subscribes to `+/_to/B/cmd/#` and receives `A/_to/B/cmd/running`; the first level names the sender, and B's broker delivers it only while the rule allows A. Require the exact reply path above for that sender. Deduplicate by sender and request ID across retries. After checking the actual pump state, publish the result, for example `{"running":true}`, with the same Correlation Data, RETAIN off and a short expiry. B owns the reply topic, so ordinary replication delivers the result without a reverse P4 grant.
3. A matches the reply topic and request ID. A timeout leaves the outcome unknown. Check current state before retrying with the same ID and enforce the original deadline.

Applications implement this exchange. The broker does not execute commands or generate responses.
