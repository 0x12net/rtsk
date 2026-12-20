# Application interface

Use MQTT 5.0 over TCP or binary WebSocket at /mqtt (subprotocol mqtt). Level 4 receives CONNACK 0x01 and disconnect. Keep both ports private. Credentials travel in clear text. Authenticate every connection with username and password. Empty user lists deny everyone. Use unique nonempty names and Argon2id PHC hashes. Limit concurrent checks to four outside the core and check an equivalent hash for unknown users. Allow 10 s through CONNECT including handshake, 60 s for stalled writes and 1.5 keepalive intervals of inactivity.

Sessions are in memory per user and client ID. A new connection for the same pair replaces the old one. Honor Clean Start, Session Expiry, Receive Maximum, Maximum Packet Size, Topic Alias, Subscription Identifier, No Local, Retain As Published and Retain Handling. Will delivery is local. Shared subscriptions and enhanced authentication are unavailable.

## Topics and rights

Use `<node_id or name>/<path>` without a leading slash. Resolve manifest names when subscribing and again after each manifest change. Deliver using the ID even for name filters. Clients with local topic matching should subscribe by ID. See [path syntax](REQUIREMENTS.md#records-and-lifetime).

Each user may have publish and subscribe lists. An omitted list grants everything, an empty one grants nothing. Use `{self}` for the local ID, + for one level and terminal # for zero or more. Service paths require an explicit first path level. Check publishing rights before converting remote targets into [P4](REQUIREMENTS.md#remote-writes-p4). A subscription must intersect a permitted filter. Check every outgoing value including retained and resumed delivery against current rights.

## Delivery

Accept QoS 0, 1 and 2 and deliver at most QoS 1. A successful publish acknowledges local acceptance only. Subscribers receive saved changes immediately. Each topic stores its latest value. Retained live values also reach new subscribers. An empty retained publication deletes a value. Message Expiry Interval determines lifetime up to 30 days, default three days. Send remaining seconds on delivery.

Maximum Packet Size is 1 MiB + 1 KiB + 64 KiB. Publish failures include 0x87 (ACL denial or excluded node), 0x90 (invalid or service topic), 0x95 (value above 1 MiB or encoded properties above 1 KiB) and 0x97 (quota).

| Record TLV | Property |
|---|---|
| 1 | Payload Format Indicator |
| 2 | Content Type |
| 3 | Response Topic |
| 4 | Correlation Data |
| 5 | User Property string pair, repeatable |
| 6 | P4 source, 16-byte author and 8-byte request sequence, delivered as User Property `rtsk-source` with value `<node_id>:<seq>` |

## Session details

A Will is restricted to the local namespace. Schedule it for the earlier of Will Delay and Session Expiry. A resumed session cancels the pending Will. Wills use a separate local cache of 256 topics. Signed retained values take precedence during replay. Record type 5 encodes two UTF-8 strings, each preceded by its two-byte length. The property name `rtsk-source` is reserved for the broker.
