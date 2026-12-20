# Network transport

Each node needs a reachable UDP endpoint. rtsk authenticates every datagram between members itself ([datagram authentication](PROTOCOL.md#datagram-authentication)): the network does not have to authenticate peers or bind source addresses, and members may change addresses. The protocol does not encrypt, so values, record metadata and membership are readable on the path. Where they must stay confidential, run rtsk over a private network or an overlay that encrypts traffic between peers. Such an overlay adds confidentiality only.

## Overlay transport measurements

Two overlay configurations were measured on the same host in separate network namespaces. Each trial sent 2000 UDP datagrams of 512 bytes at 5 ms intervals. Loss was injected below the transport at the receiver. CPU scheduling contributes to these one-way latency measurements.

| Configuration | Injected loss | Received | Median (ms) | p99 (ms) |
|---|---:|---:|---:|---:|
| First | 0% | 2000 | 0.54 | 4.15 |
| First | 5% | 2000 | 0.46 | 531.35 |
| Second (native TUN) | 0% | 2000 | 0.447 | 1.356 |
| Second (native TUN) | 5% | 1901 | 0.373 | 1.532 |

Broker-level measurements are recorded in [Verification and limits](VALIDATION.md).
